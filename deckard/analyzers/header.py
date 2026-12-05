"""Header rules: structure and consistency of the RFC 5322 header block."""

import re
from datetime import datetime, timedelta, timezone

from deckard.analyzers import ev
from deckard.data_files import config
from deckard.models import AnalyzerName, ParsedEmail, Rule, RuleResult, Severity, matched, not_applicable, not_matched, undetermined
from deckard.parser import received_timestamp

ANALYZER = AnalyzerName.HEADER

# RFC 5322 section 3.6: fields that may appear at most once. Received may repeat.
SINGLE_INSTANCE = ["date", "from", "sender", "reply-to", "to", "cc", "bcc", "message-id", "in-reply-to", "references", "subject"]
MESSAGE_ID = re.compile(r"^<[^<>@\s]+@[^<>@\s]+>$")


def _headers(email: ParsedEmail):
    if email.headers is None:
        return None, undetermined(email.unavailable.get("headers", "headers unavailable"))
    return email.headers, None


def _names(headers) -> list[str]:
    return [name.lower() for name, _ in headers.raw_headers]


def missing_required(email: ParsedEmail) -> RuleResult:
    h, early = _headers(email)
    if early:
        return early
    missing = [n for n in ("From", "Date") if n.lower() not in _names(h)]
    if missing:
        return matched(ev("headers", ", ".join(missing), "required header missing"))
    return not_matched()


def duplicate_headers(email: ParsedEmail) -> RuleResult:
    h, early = _headers(email)
    if early:
        return early
    names = _names(h)
    dupes = [n for n in SINGLE_INSTANCE if names.count(n) > 1]
    if dupes:
        return matched(ev("headers", ", ".join(f"{n} x{names.count(n)}" for n in dupes), "header must appear only once"))
    return not_matched()


def malformed_headers(email: ParsedEmail) -> RuleResult:
    h, early = _headers(email)
    if early:
        return early
    if h.parsing_defects:
        return matched(ev("parsing_defects", ", ".join(sorted(set(h.parsing_defects))), "header syntax defects"))
    return not_matched()


def missing_message_id(email: ParsedEmail) -> RuleResult:
    h, early = _headers(email)
    if early:
        return early
    if h.message_id is None:
        return matched(ev("message_id", "(absent)", "no Message-ID header"))
    return not_matched()


def invalid_message_id(email: ParsedEmail) -> RuleResult:
    h, early = _headers(email)
    if early:
        return early
    if h.message_id is None:
        return not_applicable("no Message-ID header")
    if not MESSAGE_ID.match(h.message_id.strip()):
        return matched(ev("message_id", h.message_id, "not of the form <left@right>"))
    return not_matched()


def timestamp_anomaly(email: ParsedEmail) -> RuleResult:
    h, early = _headers(email)
    if early:
        return early
    if h.message_date_raw is None:
        return not_applicable("no Date header")
    if h.message_date is None:
        return undetermined("Date header could not be parsed")
    tolerance = timedelta(hours=config()["timestamp_future_tolerance_hours"])
    reference, label = (h.received_at, "first Received time") if h.received_at else (datetime.now(timezone.utc), "scan time")
    if h.message_date > reference + tolerance:
        return matched(ev("date", h.message_date_raw, f"Date is later than the {label} by more than {tolerance}"))
    return not_matched()


def received_chain_anomaly(email: ParsedEmail) -> RuleResult:
    """Received headers are prepended, so times should not grow from top to bottom."""
    h, early = _headers(email)
    if early:
        return early
    if not h.received_headers:
        return not_applicable("no Received headers")
    times = [received_timestamp(r) for r in h.received_headers]
    for index, t in enumerate(times):
        if t is None:
            return matched(ev("received", f"hop {index + 1} of {len(times)}", "Received header without a valid date"))
    tolerance = timedelta(minutes=config()["received_order_tolerance_minutes"])
    for index in range(len(times) - 1):
        newer, older = times[index], times[index + 1]
        if newer < older - tolerance:
            return matched(ev("received", f"hop {index + 1}: {newer.isoformat()} < hop {index + 2}: {older.isoformat()}", "hops out of chronological order"))
    return not_matched()


def mime_structure_anomaly(email: ParsedEmail) -> RuleResult:
    h, early = _headers(email)
    if early:
        return early
    if h.mime_defects:
        return matched(ev("mime_defects", ", ".join(sorted(set(h.mime_defects))), "broken MIME structure"))
    if h.content_type and h.content_type.lower().startswith("multipart/") and h.mime_version is None:
        return matched(ev("content_type", h.content_type, "multipart message without MIME-Version"))
    return not_matched()


RULES = [
    Rule("HDR-001", "Missing Required Headers", Severity.MEDIUM, "From or Date header is missing.", missing_required),
    Rule("HDR-002", "Duplicate Headers", Severity.MEDIUM, "A header allowed once appears several times.", duplicate_headers),
    Rule("HDR-003", "Malformed Headers", Severity.LOW, "Header syntax is invalid (legacy syntax is allowed).", malformed_headers),
    Rule("HDR-004", "Missing Message-ID", Severity.LOW, "No Message-ID header.", missing_message_id),
    Rule("HDR-005", "Invalid Message-ID", Severity.LOW, "Message-ID is present but malformed.", invalid_message_id),
    Rule("HDR-006", "Timestamp Anomaly", Severity.LOW, "Date header is far in the future relative to delivery.", timestamp_anomaly),
    Rule("HDR-007", "Received Chain Anomaly", Severity.LOW, "Received headers are malformed or out of order.", received_chain_anomaly),
    Rule("HDR-008", "MIME Structure Anomaly", Severity.MEDIUM, "Multipart structure is broken (e.g. no boundary).", mime_structure_anomaly),
]
