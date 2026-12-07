"""All dataclasses and enums used by Deckard.

Convention for parsed data: None = absent, "" = present but empty, [] = checked and found nothing.
A whole section that could not be extracted (or does not exist, e.g. headers of a plain-text file)
is None and its reason is stored in ParsedEmail.unavailable[section].
"""

from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum


class StrEnum(str, Enum):
    """Enum whose value is the lowercase name; serializes as a plain string."""

    def __str__(self) -> str:
        return self.value


class RuleStatus(StrEnum):
    MATCHED = "matched"
    NOT_MATCHED = "not_matched"
    NOT_APPLICABLE = "not_applicable"
    UNDETERMINED = "undetermined"
    ERROR = "error"


VALID_STATUSES = {RuleStatus.MATCHED, RuleStatus.NOT_MATCHED, RuleStatus.NOT_APPLICABLE}


class Severity(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class AnalyzerName(StrEnum):
    SENDER = "sender"
    AUTHENTICATION = "authentication"
    HEADER = "header"
    CONTENT = "content"
    URL = "url"
    ATTACHMENT = "attachment"


class AnalysisStatus(StrEnum):
    """Used for both a single analyzer and the whole analysis."""

    COMPLETED = "completed"
    PARTIAL = "partial"
    FAILED = "failed"


AnalyzerStatus = AnalysisStatus


class RiskLevel(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Verdict(StrEnum):
    LIKELY_LEGITIMATE = "likely_legitimate"
    SUSPICIOUS = "suspicious"
    PHISHING = "phishing"


class DecisionMethod(StrEnum):
    WEIGHTED_SCORING = "weighted_scoring"
    CRITICAL_OVERRIDE = "critical_override"


class DataSufficiency(StrEnum):
    SUFFICIENT = "sufficient"
    LIMITED = "limited"
    INSUFFICIENT = "insufficient"


# ---------------------------------------------------------------- parsed email


@dataclass
class ParsedSender:
    display_name: str | None
    address: str | None
    domain: str | None
    reply_to_addresses: list[str] = field(default_factory=list)


@dataclass
class ParsedAuthentication:
    """Results from the one trusted Authentication-Results header.

    None for a method = the trusted header has no result for it.
    """

    authserv_id: str | None
    spf_results: list[str] | None
    dkim_results: list[str] | None
    dmarc_results: list[str] | None


@dataclass
class ParsedHeaders:
    raw_headers: list[tuple[str, str]]
    message_id: str | None
    message_date: datetime | None
    message_date_raw: str | None
    received_headers: list[str]
    received_at: datetime | None
    mime_version: str | None
    content_type: str | None
    parsing_defects: list[str] = field(default_factory=list)
    mime_defects: list[str] = field(default_factory=list)


@dataclass
class ParsedContent:
    subject: str | None
    body_text: str | None
    body_html_text: str | None


@dataclass
class ParsedURL:
    raw_url: str
    display_text: str | None
    hostname: str | None
    registered_domain: str | None


@dataclass
class ParsedAttachment:
    filename: str | None
    extension: str | None
    content_type: str | None
    content_disposition: str | None


@dataclass
class ParsedForward:
    """The original message inside a forward.

    source: "attachment" (a message/rfc822 part) or "inline" (a quoted header block in the body).
    Inline data is plain text that anyone can type, so it may only add findings, never remove them.
    """

    source: str
    sender: ParsedSender | None
    subject: str | None


@dataclass
class ParsedEmail:
    sender: ParsedSender | None
    authentication: ParsedAuthentication | None
    headers: ParsedHeaders | None
    content: ParsedContent | None
    urls: list[ParsedURL] | None
    attachments: list[ParsedAttachment] | None
    # section name -> why it is None (plain text input, or an extraction error)
    unavailable: dict[str, str] = field(default_factory=dict)
    # Addresses of mailto: links in the body. None = content unavailable.
    mailto_addresses: list[str] | None = None
    # The forwarded original, when this message is a forward. None = not a forward.
    forwarded: ParsedForward | None = None


# ---------------------------------------------------------------- results


@dataclass
class Evidence:
    field: str
    value: str
    description: str


@dataclass
class RuleResult:
    """What a rule function returns. The engine adds id, name, severity."""

    status: RuleStatus
    evidence: list[Evidence] = field(default_factory=list)
    reason: str | None = None


@dataclass
class RuleEvaluation:
    rule_id: str
    rule_name: str
    status: RuleStatus
    severity: Severity
    description: str
    evidence: list[Evidence] = field(default_factory=list)
    reason: str | None = None


@dataclass
class AnalyzerResult:
    analyzer_name: AnalyzerName
    status: AnalysisStatus
    execution_time_ms: float
    rule_evaluations: list[RuleEvaluation]
    error_message: str | None = None


@dataclass
class RiskAssessment:
    score: int
    risk_level: RiskLevel
    verdict: Verdict
    decision_method: DecisionMethod
    triggering_rule_ids: list[str]
    data_sufficiency: DataSufficiency
    explanation: str


@dataclass
class ScanMetadata:
    scan_id: str
    timestamp: datetime
    engine_version: str
    ruleset_version: str
    scoring_version: str
    execution_time_ms: float


@dataclass
class EmailSummary:
    message_id: str | None
    sender: str | None
    subject: str | None


@dataclass
class AnalysisSummary:
    status: AnalysisStatus
    total_rules: int
    matched: int
    not_matched: int
    not_applicable: int
    undetermined: int
    error: int


@dataclass
class DetectionReport:
    metadata: ScanMetadata
    email_summary: EmailSummary
    analysis_summary: AnalysisSummary
    risk_assessment: RiskAssessment
    analyzer_results: list[AnalyzerResult]


# ---------------------------------------------------------------- rule definition


@dataclass(frozen=True)
class Rule:
    """A rule = metadata + one check function (ParsedEmail -> RuleResult).

    Weights are not here on purpose: they belong to the scoring policy.
    """

    rule_id: str
    name: str
    severity: Severity
    description: str
    check: Callable[[ParsedEmail], RuleResult]


# ---------------------------------------------------------------- helpers for rules


def matched(*evidence: Evidence) -> RuleResult:
    return RuleResult(RuleStatus.MATCHED, list(evidence))


def not_matched() -> RuleResult:
    return RuleResult(RuleStatus.NOT_MATCHED)


def not_applicable(reason: str) -> RuleResult:
    return RuleResult(RuleStatus.NOT_APPLICABLE, reason=reason)


def undetermined(reason: str) -> RuleResult:
    return RuleResult(RuleStatus.UNDETERMINED, reason=reason)


def status_of(statuses: list[RuleStatus]) -> AnalysisStatus:
    """All valid -> COMPLETED, some valid -> PARTIAL, none valid -> FAILED."""
    valid = sum(1 for s in statuses if s in VALID_STATUSES)
    if statuses and valid == len(statuses):
        return AnalysisStatus.COMPLETED
    if valid > 0:
        return AnalysisStatus.PARTIAL
    return AnalysisStatus.FAILED
