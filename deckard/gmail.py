"""Server side of the Gmail add-on: turn the add-on's request into a ParsedEmail, and the
report into the small summary the Gmail card shows.

Two input modes (docs/DECISIONS.md G1, G2):
- raw_mime:     the original message ("Show original"), parsed by the normal parser.
                Same pipeline as an uploaded .eml.
- gmail_fields: fallback when Gmail does not give the add-on the original MIME. Only what Gmail
                returned is used (From, Reply-To, Subject, plain and HTML body). Headers,
                authentication results and attachments are marked unavailable, so their rules
                are UNDETERMINED and data sufficiency is at most LIMITED. Nothing is invented.
"""

from deckard.engine import analyze, matched_in_order
from deckard.links import collect_urls, html_to_text
from deckard.models import (
    AnalysisStatus,
    DetectionReport,
    ParsedContent,
    ParsedEmail,
)
from deckard.parser import parse_email, sender_from_values

RAW_MIME = "raw_mime"
GMAIL_FIELDS = "gmail_fields"
RAW_CONTENT_TYPE = "message/rfc822"
FIELD_NAMES = ("subject", "from", "reply_to", "plain_body", "html_body")
REDUCED_REASON = "not available: Gmail did not give the add-on the original message (reduced input)"
MAX_FINDINGS = 3


def parse_fields(fields: dict) -> ParsedEmail:
    """Gmail-provided fields -> ParsedEmail. Missing sections are marked, never filled in."""
    email = ParsedEmail(sender=None, authentication=None, headers=None, content=None, urls=None, attachments=None)
    for section in ("headers", "authentication", "attachments"):
        email.unavailable[section] = REDUCED_REASON

    from_value = fields.get("from") or ""
    if from_value.strip():
        reply_to = [fields["reply_to"]] if fields.get("reply_to") else []
        email.sender = sender_from_values([from_value], reply_to)
    else:
        email.unavailable["sender"] = "Gmail returned no From value"

    plain = fields.get("plain_body") or None
    html_text, anchors = html_to_text(fields["html_body"]) if fields.get("html_body") else (None, [])
    subject = fields.get("subject")
    email.content = ParsedContent(subject=subject, body_text=plain, body_html_text=html_text)
    email.urls = collect_urls([plain or "", subject or ""], anchors, html_text)
    return email


def validate_fields(data) -> dict:
    """The JSON body of a gmail_fields request: an object of known string fields only."""
    if not isinstance(data, dict) or not data:
        raise ValueError("expected a JSON object")
    unknown = set(data) - set(FIELD_NAMES)
    if unknown:
        raise ValueError("unknown fields")
    if any(not isinstance(v, str) for v in data.values()):
        raise ValueError("every field must be a string")
    return data


def scan(body: bytes, content_type: str, parsed_json=None) -> tuple[DetectionReport, str]:
    """Run the normal detection pipeline on either input mode."""
    if content_type == RAW_CONTENT_TYPE:
        return analyze(parse_email(body)), RAW_MIME
    return analyze(parse_fields(validate_fields(parsed_json))), GMAIL_FIELDS


def card_summary(report: DetectionReport, input_mode: str) -> dict:
    """What the Gmail card shows. Verdict and score are passed through unchanged."""
    risk = report.risk_assessment
    findings = [
        {"rule_id": e.rule_id, "rule_name": e.rule_name, "severity": e.severity.value,
         "analyzer": analyzer, "weight": weight}
        for analyzer, e, weight in matched_in_order(report)[:MAX_FINDINGS]
    ]
    return {
        "scan_id": report.metadata.scan_id,
        "verdict": risk.verdict.value,
        "risk_level": risk.risk_level.value,
        "score": risk.score,
        "decision_method": risk.decision_method.value,
        "triggering_rule_ids": risk.triggering_rule_ids,
        "data_sufficiency": risk.data_sufficiency.value,
        "input_mode": input_mode,
        "matched_count": report.analysis_summary.matched,
        "findings": findings,
        # Analyzers that could not decide every rule: shown in the card as limited coverage.
        "limited_analyzers": [r.analyzer_name.value for r in report.analyzer_results
                              if r.status != AnalysisStatus.COMPLETED],
        "report_path": f"/report/{report.metadata.scan_id}",
    }
