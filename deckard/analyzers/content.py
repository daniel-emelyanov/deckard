"""Content rules: wording in the subject and body. Patterns live in data/content_patterns.json."""

import re
import string

from deckard.analyzers import ev
from deckard.brands import LEET_MAPS
from deckard.data_files import config, load
from deckard.models import AnalyzerName, ParsedEmail, Rule, RuleResult, Severity, matched, not_applicable, not_matched, undetermined

ANALYZER = AnalyzerName.CONTENT

SPACED_WORD = re.compile(r"\b(?:[a-z0-9@$]\s){3,}[a-z0-9@$]\b", re.IGNORECASE)  # "p a s s w o r d"
SEPARATED_LETTERS = re.compile(r"\w[._*-]\w[._*-]\w")  # "p.a.s.s" or "v-e-r-i-f-y"
LEET_CHARS = set("013457@$|!")
I_L_SWAP = str.maketrans("Il", "lI")


def _text(email: ParsedEmail):
    """(normalized text, None) or (None, result) when there is nothing to read.

    The HTML text is added only if it differs from the plain text, so the same
    wording is not read twice (matters for the ratio rules).
    """
    c = email.content
    if c is None:
        return None, undetermined(email.unavailable.get("content", "content unavailable"))
    parts = [c.subject or "", c.body_text or ""]
    if c.body_html_text and " ".join(c.body_html_text.split()) != " ".join((c.body_text or "").split()):
        parts.append(c.body_html_text)
    text = " ".join(" ".join(parts).split())
    if not text:
        return None, not_applicable("no subject or body text")
    return text, None


def _patterns(rule_id: str):
    def check(email: ParsedEmail) -> RuleResult:
        text, early = _text(email)
        if early:
            return early
        hits = []
        for pattern in load("content_patterns")[rule_id]:
            m = re.search(pattern, text, re.IGNORECASE)
            if m:
                hits.append(ev("text", m.group(0), "matched phrase"))
        return matched(*hits) if hits else not_matched()
    return check


def excessive_capitalization(email: ParsedEmail) -> RuleResult:
    text, early = _text(email)
    if early:
        return early
    letters = [c for c in text if c.isalpha()]
    cfg = config()
    if len(letters) < cfg["caps_min_letters"]:
        return not_applicable(f"fewer than {cfg['caps_min_letters']} letters")
    ratio = sum(1 for c in letters if c.isupper()) / len(letters)
    if ratio >= cfg["caps_ratio"]:
        return matched(ev("text", f"{ratio:.0%} uppercase", f"limit {cfg['caps_ratio']:.0%}"))
    return not_matched()


def excessive_punctuation(email: ParsedEmail) -> RuleResult:
    text, early = _text(email)
    if early:
        return early
    cfg = config()
    count = text.count("!")
    run = re.search(r"[!?]{%d,}" % cfg["punctuation_run_length"], text)
    if count >= cfg["exclamation_count"] or run:
        found = run.group(0) if run else f"{count} exclamation marks"
        return matched(ev("text", found, "excessive ! or ?"))
    return not_matched()


def obfuscated_keywords(email: ParsedEmail) -> RuleResult:
    """A keyword appears only after undoing substitutions (pa$$w0rd) or spacing (p a s s)."""
    text, early = _text(email)
    if early:
        return early
    keywords = set(load("content_patterns")["CNT-010_keywords"])
    candidates = [m.group(0) for m in SPACED_WORD.finditer(text)]
    # A plain word only counts if it carries a substitution character or letter-by-letter
    # separators; otherwise ordinary "sign-in" or "log-in" would look obfuscated.
    for word in text.split():
        plain = word.lower().strip(string.punctuation)
        if any(ch in LEET_CHARS for ch in plain) or SEPARATED_LETTERS.search(plain):
            candidates.append(word)
    for raw in candidates:
        plain = raw.lower().strip(string.punctuation)
        for leet in LEET_MAPS:
            norm = re.sub(r"[^a-z]", "", plain.translate(leet))
            if norm in keywords and norm != plain:
                return matched(ev("text", raw, f"reads as '{norm}'"))
    confusable = confusable_keyword(text)
    if confusable:
        return matched(ev("text", confusable[0], f"capital I and small l swapped, reads as '{confusable[1]}'"))
    return not_matched()


def confusable_keyword(text: str) -> tuple[str, str] | None:
    """A word that becomes a keyword when a capital I and a small l are swapped ("Iog" -> log,
    "lD" -> ID). Only words with a capital letter are tried, and only a swap that turns the word
    into a listed keyword counts, so "Idea", "Iowa" or a plain "ld" are not touched."""
    keywords = set(load("content_patterns")["CNT-010_confusable_keywords"])
    for word in re.findall(r"[A-Za-z]+", text):
        if word.islower() or ("I" not in word and "l" not in word):
            continue  # an all-lowercase word like "ld" is ordinary text, not a disguise
        for swapped in (word.replace("I", "l"), word.replace("l", "I"), word.translate(I_L_SWAP)):
            if swapped != word and swapped.lower() != word.lower() and swapped.lower() in keywords:
                return word, swapped.lower()
    return None


RULES = [
    Rule("CNT-001", "Urgency", Severity.LOW, "Pressure to act quickly.", _patterns("CNT-001")),
    Rule("CNT-002", "Fear & Threats", Severity.MEDIUM, "Threats of suspension, loss or legal action.", _patterns("CNT-002")),
    Rule("CNT-003", "Credential Request", Severity.HIGH, "Asks to enter or confirm passwords or login details.", _patterns("CNT-003")),
    Rule("CNT-004", "Financial Request", Severity.MEDIUM, "Asks for payment, transfers, gift cards or crypto.", _patterns("CNT-004")),
    Rule("CNT-005", "Reward & Enticement", Severity.LOW, "Promises prizes, refunds or gifts.", _patterns("CNT-005")),
    Rule("CNT-006", "Secrecy", Severity.LOW, "Asks to keep the request secret.", _patterns("CNT-006")),
    Rule("CNT-007", "Authority", Severity.LOW, "Invokes executives, IT, or authorities.", _patterns("CNT-007")),
    Rule("CNT-008", "Excessive Capitalization", Severity.LOW, "Large share of uppercase letters.", excessive_capitalization),
    Rule("CNT-009", "Excessive Punctuation", Severity.LOW, "Many exclamation marks or runs like !!!.", excessive_punctuation),
    Rule("CNT-010", "Obfuscated Keywords", Severity.MEDIUM, "Sensitive keyword hidden by substitution or spacing.", obfuscated_keywords),
    Rule("CNT-011", "Sensitive Information Request", Severity.HIGH, "Asks for SSN, card numbers, date of birth and similar.", _patterns("CNT-011")),
]
