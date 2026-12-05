"""Attachment rules. Metadata only: file name, extension, declared type. Bytes are never read."""

import re
import unicodedata

from deckard.analyzers import ev
from deckard.data_files import load
from deckard.models import AnalyzerName, ParsedEmail, Rule, RuleResult, Severity, matched, not_applicable, not_matched, undetermined

ANALYZER = AnalyzerName.ATTACHMENT

# Bidirectional overrides/isolates (U+202A-202E, U+2066-2069) can show "exe.pdf" as "fdp.exe".
BIDI = {chr(c) for c in list(range(0x202A, 0x202F)) + list(range(0x2066, 0x206A))}


def _attachments(email: ParsedEmail):
    if email.attachments is None:
        return None, undetermined(email.unavailable.get("attachments", "attachments unavailable"))
    if not email.attachments:
        return None, not_applicable("no attachments")
    return email.attachments, None


def _extensions(filename: str) -> list[str]:
    """'invoice.pdf.exe' -> ['pdf', 'exe']."""
    name = filename.strip().rstrip(". ")
    return [p.lower().strip() for p in name.split(".")[1:]]


def _by_extension(email: ParsedEmail, list_name: str, description: str) -> RuleResult:
    files, early = _attachments(email)
    if early:
        return early
    bad = set(load("extensions")[list_name])
    hits = [ev("filename", a.filename, description) for a in files if a.extension in bad]
    return matched(*hits) if hits else not_matched()


def dangerous_extension(email: ParsedEmail) -> RuleResult:
    return _by_extension(email, "dangerous", "executable or script file type")


def double_extension(email: ParsedEmail) -> RuleResult:
    files, early = _attachments(email)
    if early:
        return early
    data = load("extensions")
    hits = []
    for a in files:
        exts = _extensions(a.filename or "")
        if len(exts) >= 2 and exts[-1] in data["dangerous"] and exts[-2] in data["harmless_decoy"]:
            hits.append(ev("filename", a.filename, f"looks like .{exts[-2]} but is .{exts[-1]}"))
    return matched(*hits) if hits else not_matched()


def mime_mismatch(email: ParsedEmail) -> RuleResult:
    files, early = _attachments(email)
    if early:
        return early
    known = load("extensions")["mime_types"]
    comparable = [a for a in files if a.extension in known and a.content_type]
    if not comparable:
        return not_applicable("no attachment with a known extension to compare")
    hits = []
    for a in comparable:
        declared = a.content_type.lower()
        if declared != "application/octet-stream" and declared not in known[a.extension]:
            hits.append(ev("filename", f"{a.filename} ({declared})", f".{a.extension} declared as {declared}"))
    return matched(*hits) if hits else not_matched()


def suspicious_archive(email: ParsedEmail) -> RuleResult:
    return _by_extension(email, "archive", "archive or disk image can hide its content from scanners")


def macro_document(email: ParsedEmail) -> RuleResult:
    files, early = _attachments(email)
    if early:
        return early
    macro = set(load("extensions")["macro"])
    hits = [
        ev("filename", a.filename, "macro-enabled Office document")
        for a in files
        if a.extension in macro or "macroenabled" in (a.content_type or "").lower()
    ]
    return matched(*hits) if hits else not_matched()


def filename_obfuscation(email: ParsedEmail) -> RuleResult:
    files, early = _attachments(email)
    if early:
        return early
    hits = []
    for a in files:
        name = a.filename or ""
        if any(c in BIDI for c in name):
            hits.append(ev("filename", repr(name), "direction override character reverses how the name is shown"))
        elif any(unicodedata.category(c) in ("Cf", "Cc") for c in name):
            hits.append(ev("filename", repr(name), "invisible or control characters"))
        elif re.search(r"\s{3,}\S*\.\w+$", name) or name != name.rstrip(". "):
            hits.append(ev("filename", repr(name), "padding spaces or trailing dots hide the real extension"))
    return matched(*hits) if hits else not_matched()


RULES = [
    Rule("ATT-001", "Dangerous File Extension", Severity.HIGH, "Attachment is an executable or script type.", dangerous_extension),
    Rule("ATT-002", "Double Extension", Severity.CRITICAL, "Harmless-looking extension before a dangerous one.", double_extension),
    Rule("ATT-003", "MIME Type Mismatch", Severity.MEDIUM, "Extension contradicts the declared content type.", mime_mismatch),
    Rule("ATT-004", "Suspicious Archive", Severity.LOW, "Archive or disk image attachment.", suspicious_archive),
    Rule("ATT-005", "Macro-Enabled Document", Severity.MEDIUM, "Office document that can run macros.", macro_document),
    Rule("ATT-006", "Filename Obfuscation", Severity.HIGH, "Odd spacing or direction/invisible characters in the name.", filename_obfuscation),
]
