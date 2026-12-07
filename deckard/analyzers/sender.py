"""Sender rules: the From display name, address and domain, and Reply-To."""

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
from deckard.models import AnalyzerName, ParsedEmail, Rule, RuleResult, Severity, matched, not_applicable, not_matched, undetermined

ANALYZER = AnalyzerName.SENDER

EMAIL_IN_TEXT = re.compile(r"[\w.+-]+@[\w-]+(\.[\w-]+)+")
SPACED_LETTERS = re.compile(r"(?:\b\w\b[\s._*-]+){2,}\b\w\b")  # "P A Y P A L", "p.a.y.p.a.l"


def _sender(email: ParsedEmail, need_address: bool = True):
    """(sender, None) or (None, UNDETERMINED result) when the data is missing."""
    if email.sender is None:
        return None, undetermined(email.unavailable.get("sender", "sender unavailable"))
    if need_address and not email.sender.domain:
        return None, undetermined("From address could not be parsed")
    return email.sender, None


def _reg(sender) -> str | None:
    return registered_domain(sender.domain)


def brand_impersonation(email: ParsedEmail) -> RuleResult:
    s, early = _sender(email)
    if early:
        return early
    reg = _reg(s)
    places = [("display_name", s.display_name), ("address", s.address.split("@")[0]), ("domain", decode_idna(s.domain))]
    for field, text in places:
        brand = find_brand(text)
        if brand and not approved_for(brand, reg):
            return matched(ev(field, text, f"mentions brand '{brand}' but sends from {reg}"))
    return not_matched()


def display_name_mismatch(email: ParsedEmail) -> RuleResult:
    s, early = _sender(email)
    if early:
        return early
    if not s.display_name:
        return not_applicable("no display name")
    brand = find_brand(s.display_name)
    if brand and not approved_for(brand, _reg(s)):
        return matched(ev("display_name", s.display_name, f"display name says '{brand}', address domain is {_reg(s)}"))
    return not_matched()


def embedded_address(email: ParsedEmail) -> RuleResult:
    s, early = _sender(email)
    if early:
        return early
    if not s.display_name:
        return not_applicable("no display name")
    m = EMAIL_IN_TEXT.search(s.display_name)
    if m and m.group(0).lower() != s.address.lower():
        return matched(ev("display_name", s.display_name, f"shows {m.group(0)} but the real address is {s.address}"))
    return not_matched()


def character_substitution(email: ParsedEmail) -> RuleResult:
    s, early = _sender(email)
    if early:
        return early
    for field, text in [("display_name", s.display_name), ("domain", s.domain)]:
        if not text or find_brand(text):
            continue  # nothing hidden if the brand is already readable
        for variant in leet_variants(text):
            brand = find_brand(variant)
            if brand and not approved_for(brand, _reg(s)):
                return matched(ev(field, text, f"reads as '{variant}' after undoing character substitution"))
    return not_matched()


def character_spacing(email: ParsedEmail) -> RuleResult:
    s, early = _sender(email, need_address=False)
    if early:
        return early
    if not s.display_name:
        return not_applicable("no display name")
    for m in SPACED_LETTERS.finditer(s.display_name):
        joined = re.sub(r"[\s._*-]+", "", m.group(0))
        brand = find_brand(joined)
        if brand and not approved_for(brand, _reg(s)):
            return matched(ev("display_name", s.display_name, f"spaced letters spell '{joined}'"))
    return not_matched()


def reply_to_mismatch(email: ParsedEmail) -> RuleResult:
    s, early = _sender(email)
    if early:
        return early
    if not s.reply_to_addresses:
        return not_applicable("no Reply-To header")
    reg = _reg(s)
    for addr in s.reply_to_addresses:
        other = registered_domain(addr.rsplit("@", 1)[-1])
        if other != reg:
            return matched(ev("reply_to", addr, f"replies go to {other}, sender domain is {reg}"))
    return not_matched()


def typosquatting(email: ParsedEmail) -> RuleResult:
    s, early = _sender(email)
    if early:
        return early
    near = typosquat_of(_reg(s))
    if near:
        return matched(ev("domain", s.domain, f"close to brand domain {near[0]} (edit distance {near[1]})"))
    return not_matched()


def unicode_homoglyphs(email: ParsedEmail) -> RuleResult:
    s, early = _sender(email, need_address=False)
    if early:
        return early
    places = [("display_name", s.display_name), ("domain", decode_idna(s.domain) if s.domain else None)]
    for field, text in places:
        if not text or text.isascii() or find_brand(text):
            continue  # pure non-Latin names are fine; only a hidden brand counts
        skeleton = homoglyph_skeleton(text)
        brand = find_brand(skeleton)
        if brand:
            return matched(ev(field, text, f"lookalike characters read as '{skeleton}'"))
    return not_matched()


def deceptive_subdomain(email: ParsedEmail) -> RuleResult:
    s, early = _sender(email)
    if early:
        return early
    reg = _reg(s)
    if not reg or s.domain == reg:
        return not_applicable("sender domain has no subdomain")
    subdomain = s.domain[: -len(reg)].rstrip(".")
    brand = find_brand(subdomain)
    if brand and not approved_for(brand, reg):
        return matched(ev("domain", s.domain, f"brand '{brand}' in subdomain of unrelated domain {reg}"))
    return not_matched()


def invisible_characters(email: ParsedEmail) -> RuleResult:
    s, early = _sender(email, need_address=False)
    if early:
        return early
    for field, text in [("display_name", s.display_name), ("address", s.address)]:
        hidden = [c for c in text or "" if unicodedata.category(c) in ("Cf", "Cc")]
        if hidden:
            codes = ", ".join(f"U+{ord(c):04X}" for c in hidden[:5])
            return matched(ev(field, codes, "invisible or control characters"))
    return not_matched()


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
