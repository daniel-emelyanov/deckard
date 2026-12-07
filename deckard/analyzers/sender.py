"""Sender rules: the From display name, address and domain, and Reply-To.

A forwarded message has two senders: whoever forwarded it (From) and the original sender
(ParsedEmail.forwarded). Each rule checks both and reports the first match; the evidence field of
the original sender starts with "forwarded.". Checking the original can only add findings.
"""

import re
import unicodedata

from deckard.analyzers import ev
from deckard.brands import (
    approved_for,
    decode_idna,
    find_brand,
    homoglyph_skeleton,
    leet_variants,
    registered_domain,
    typosquat_of,
)
from deckard.models import (
    AnalyzerName,
    Evidence,
    ParsedEmail,
    ParsedSender,
    Rule,
    RuleResult,
    Severity,
    matched,
    not_applicable,
    not_matched,
    undetermined,
)

ANALYZER = AnalyzerName.SENDER

EMAIL_IN_TEXT = re.compile(r"[\w.+-]+@[\w-]+(\.[\w-]+)+")
SPACED_LETTERS = re.compile(r"(?:\b\w\b[\s._*-]+){2,}\b\w\b")  # "P A Y P A L", "p.a.y.p.a.l"


class NA(str):
    """A check's answer meaning "does not apply to this sender"; the text is the reason."""


def _evaluate(email: ParsedEmail, check, need_address: bool = True) -> RuleResult:
    """Run check(sender, prefix) on the From sender and on the forwarded original sender.

    check returns Evidence (match), None (checked, no match) or NA(reason). The rule is MATCHED
    if any sender matches, NOT_MATCHED if any sender was checked, else NOT_APPLICABLE; with no
    usable sender at all it is UNDETERMINED, as before.
    """
    candidates: list[tuple[ParsedSender, str]] = []
    missing = None
    if email.sender is None:
        missing = email.unavailable.get("sender", "sender unavailable")
    elif need_address and not email.sender.domain:
        missing = "From address could not be parsed"
    else:
        candidates.append((email.sender, ""))
    original = email.forwarded.sender if email.forwarded else None
    if original is not None and (original.domain or not need_address):
        candidates.append((original, "forwarded."))
    if not candidates:
        return undetermined(missing)

    checked, reasons = False, []
    for sender, prefix in candidates:
        answer = check(sender, prefix)
        if isinstance(answer, NA):
            reasons.append(str(answer))
        elif answer is not None:
            return matched(answer)
        else:
            checked = True
    return not_matched() if checked else not_applicable(reasons[0])


def _reg(sender: ParsedSender) -> str | None:
    return registered_domain(sender.domain)


def _where(sender: ParsedSender) -> str:
    return _reg(sender) or sender.domain or "no sender address"


def brand_impersonation(email: ParsedEmail) -> RuleResult:
    def check(s: ParsedSender, prefix: str) -> Evidence | None:
        reg = _reg(s)
        places = [("display_name", s.display_name)]
        if s.address:
            places.append(("address", s.address.split("@")[0]))
        if s.domain:
            places.append(("domain", decode_idna(s.domain)))
        for field, text in places:
            brand = find_brand(text)
            if brand and not approved_for(brand, reg):
                return ev(prefix + field, text, f"mentions brand '{brand}' but sends from {_where(s)}")
        return None
    # A brand name with no usable address ("Facebook <>") is itself a finding.
    return _evaluate(email, check, need_address=False)


def display_name_mismatch(email: ParsedEmail) -> RuleResult:
    def check(s: ParsedSender, prefix: str):
        if not s.display_name:
            return NA("no display name")
        brand = find_brand(s.display_name)
        if brand and not approved_for(brand, _reg(s)):
            return ev(prefix + "display_name", s.display_name, f"display name says '{brand}', address domain is {_where(s)}")
        return None
    return _evaluate(email, check, need_address=False)


def embedded_address(email: ParsedEmail) -> RuleResult:
    def check(s: ParsedSender, prefix: str):
        if not s.display_name:
            return NA("no display name")
        m = EMAIL_IN_TEXT.search(s.display_name)
        if m and m.group(0).lower() != s.address.lower():
            return ev(prefix + "display_name", s.display_name, f"shows {m.group(0)} but the real address is {s.address}")
        return None
    return _evaluate(email, check)


def character_substitution(email: ParsedEmail) -> RuleResult:
    def check(s: ParsedSender, prefix: str):
        for field, text in [("display_name", s.display_name), ("domain", s.domain)]:
            if not text or find_brand(text):
                continue  # nothing hidden if the brand is already readable
            for variant in leet_variants(text):
                brand = find_brand(variant)
                if brand and not approved_for(brand, _reg(s)):
                    return ev(prefix + field, text, f"reads as '{variant}' after undoing character substitution")
        return None
    return _evaluate(email, check)


def character_spacing(email: ParsedEmail) -> RuleResult:
    def check(s: ParsedSender, prefix: str):
        if not s.display_name:
            return NA("no display name")
        for m in SPACED_LETTERS.finditer(s.display_name):
            joined = re.sub(r"[\s._*-]+", "", m.group(0))
            brand = find_brand(joined)
            if brand and not approved_for(brand, _reg(s)):
                return ev(prefix + "display_name", s.display_name, f"spaced letters spell '{joined}'")
        return None
    return _evaluate(email, check, need_address=False)


def reply_to_mismatch(email: ParsedEmail) -> RuleResult:
    def check(s: ParsedSender, prefix: str):
        if not s.reply_to_addresses:
            return NA("no Reply-To header")
        reg = _reg(s)
        for addr in s.reply_to_addresses:
            other = registered_domain(addr.rsplit("@", 1)[-1])
            if other != reg:
                return ev(prefix + "reply_to", addr, f"replies go to {other}, sender domain is {reg}")
        return None
    return _evaluate(email, check)


def typosquatting(email: ParsedEmail) -> RuleResult:
    def check(s: ParsedSender, prefix: str):
        near = typosquat_of(_reg(s))
        if near:
            return ev(prefix + "domain", s.domain, f"close to brand domain {near[0]} (edit distance {near[1]})")
        return None
    return _evaluate(email, check)


def unicode_homoglyphs(email: ParsedEmail) -> RuleResult:
    def check(s: ParsedSender, prefix: str):
        places = [("display_name", s.display_name), ("domain", decode_idna(s.domain) if s.domain else None)]
        for field, text in places:
            if not text or text.isascii() or find_brand(text):
                continue  # pure non-Latin names are fine; only a hidden brand counts
            skeleton = homoglyph_skeleton(text)
            brand = find_brand(skeleton)
            if brand:
                return ev(prefix + field, text, f"lookalike characters read as '{skeleton}'")
        return None
    return _evaluate(email, check, need_address=False)


def deceptive_subdomain(email: ParsedEmail) -> RuleResult:
    def check(s: ParsedSender, prefix: str):
        reg = _reg(s)
        if not reg or s.domain == reg:
            return NA("sender domain has no subdomain")
        subdomain = s.domain[: -len(reg)].rstrip(".")
        brand = find_brand(subdomain)
        if brand and not approved_for(brand, reg):
            return ev(prefix + "domain", s.domain, f"brand '{brand}' in subdomain of unrelated domain {reg}")
        return None
    return _evaluate(email, check)


def invisible_characters(email: ParsedEmail) -> RuleResult:
    def check(s: ParsedSender, prefix: str):
        for field, text in [("display_name", s.display_name), ("address", s.address)]:
            hidden = [c for c in text or "" if unicodedata.category(c) in ("Cf", "Cc")]
            if hidden:
                codes = ", ".join(f"U+{ord(c):04X}" for c in hidden[:5])
                return ev(prefix + field, codes, "invisible or control characters")
        return None
    return _evaluate(email, check, need_address=False)


RULES = [
    Rule("SND-001", "Brand Impersonation", Severity.HIGH, "Sender mentions a known brand but the domain is not approved for it.", brand_impersonation),
    Rule("SND-002", "Display Name Mismatch", Severity.MEDIUM, "Display name claims a brand that does not fit the address.", display_name_mismatch),
    Rule("SND-003", "Embedded Email Address", Severity.HIGH, "Display name contains a different email address.", embedded_address),
    Rule("SND-004", "Character Substitution", Severity.HIGH, "Digits or symbols replace letters to imitate a brand (M1CR0S0FT).", character_substitution),
    Rule("SND-005", "Character Spacing", Severity.LOW, "Odd spacing hides a brand name (P A Y P A L).", character_spacing),
    Rule("SND-006", "Reply-To Mismatch", Severity.LOW, "Replies go to a different domain than the sender's.", reply_to_mismatch),
    Rule("SND-007", "Domain Typosquatting", Severity.HIGH, "Sender domain is a near miss of a brand domain.", typosquatting),
    Rule("SND-008", "Unicode Homoglyphs", Severity.HIGH, "Lookalike Unicode characters imitate a brand.", unicode_homoglyphs),
    Rule("SND-009", "Deceptive Subdomain", Severity.HIGH, "Brand name in a subdomain of an unrelated domain.", deceptive_subdomain),
    Rule("SND-010", "Invisible Characters", Severity.MEDIUM, "Zero-width or control characters in the sender.", invisible_characters),
]
