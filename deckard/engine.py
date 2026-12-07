"""Runs every rule of every analyzer, catches rule errors, and builds the DetectionReport."""

import logging
import time
import uuid
from dataclasses import asdict
from datetime import datetime, timezone
from enum import Enum

from deckard.analyzers import attachment, authentication, content, header, sender, url
from deckard.models import (
    AnalysisStatus,
    AnalysisSummary,
    AnalyzerName,
    AnalyzerResult,
    DataSufficiency,
    DecisionMethod,
    DetectionReport,
    EmailSummary,
    Evidence,
    ParsedEmail,
    RiskAssessment,
    RiskLevel,
    RuleEvaluation,
    RuleStatus,
    ScanMetadata,
    Severity,
    Verdict,
    status_of,
)
from deckard.parser import parse_email
from deckard.scoring import DEFAULT_POLICY, assess_risk, validate_policy

log = logging.getLogger("deckard")

ENGINE_VERSION = "1.1.0"
RULESET_VERSION = "2.0"

# Added to the explanation of a forwarded message: the original sender's details were checked
# too, but authentication and header results describe the last hop (the forward), not the original.
FORWARD_NOTE = {
    "attachment": (" This is a forward with the original message attached: sender rules also checked the"
                   " original sender, but authentication and header results describe the forward."),
    "inline": (" This is a forward: sender rules also checked the original sender quoted in the body,"
               " but authentication and header results describe the forward, not the original message."
               " Scan the original message (Show original) for a full check."),
}

ANALYZERS = [sender, authentication, header, content, url, attachment]

ALL_RULE_IDS = [rule.rule_id for module in ANALYZERS for rule in module.RULES]
validate_policy(DEFAULT_POLICY, ALL_RULE_IDS)  # fail fast at import if rules and weights disagree


def run_analyzer(module, email: ParsedEmail) -> AnalyzerResult:
    start = time.perf_counter()
    evaluations, errors = [], []
    for rule in module.RULES:
        try:
            result = rule.check(email)
        except Exception as exc:  # one broken rule must not stop the others
            # Only the exception type is kept: messages may echo hostile email content.
            errors.append(f"{rule.rule_id}: {type(exc).__name__}")
            evaluations.append(RuleEvaluation(
                rule.rule_id, rule.name, RuleStatus.ERROR, rule.severity, rule.description,
                reason=f"rule raised {type(exc).__name__}",
            ))
            continue
        evaluations.append(RuleEvaluation(
            rule.rule_id, rule.name, result.status, rule.severity, rule.description,
            evidence=result.evidence, reason=result.reason,
        ))
    if errors:  # rule id + exception type only, never the message
        log.error("analyzer_failure", extra={"fields": {"analyzer": module.ANALYZER.value, "errors": errors}})
    return AnalyzerResult(
        analyzer_name=module.ANALYZER,
        status=status_of([e.status for e in evaluations]),
        execution_time_ms=round((time.perf_counter() - start) * 1000, 3),
        rule_evaluations=evaluations,
        error_message="; ".join(errors) or None,
    )


def analyze(email: ParsedEmail) -> DetectionReport:
    start = time.perf_counter()
    results = [run_analyzer(module, email) for module in ANALYZERS]
    evaluations = [e for r in results for e in r.rule_evaluations]
    statuses = [e.status for e in evaluations]

    summary = AnalysisSummary(
        status=status_of(statuses),
        total_rules=len(evaluations),
        matched=statuses.count(RuleStatus.MATCHED),
        not_matched=statuses.count(RuleStatus.NOT_MATCHED),
        not_applicable=statuses.count(RuleStatus.NOT_APPLICABLE),
        undetermined=statuses.count(RuleStatus.UNDETERMINED),
        error=statuses.count(RuleStatus.ERROR),
    )
    metadata = ScanMetadata(
        scan_id=str(uuid.uuid4()),
        timestamp=datetime.now(timezone.utc),
        engine_version=ENGINE_VERSION,
        ruleset_version=RULESET_VERSION,
        scoring_version=DEFAULT_POLICY.version,
        execution_time_ms=round((time.perf_counter() - start) * 1000, 3),
    )
    risk = assess_risk(evaluations)
    if email.forwarded is not None:
        risk.explanation += FORWARD_NOTE[email.forwarded.source]
    return DetectionReport(metadata, email_summary(email), summary, risk, results)


def scan_bytes(data: bytes) -> DetectionReport:
    return analyze(parse_email(data))


def matched_in_order(report: DetectionReport, policy=DEFAULT_POLICY) -> list[tuple[str, RuleEvaluation, int]]:
    """Matched rules as (analyzer, evaluation, weight): a critical-override rule first, then by
    score contribution, largest first; stable (ruleset order) within ties. Used by the web report
    and the Gmail card, so both list findings in the same order."""
    risk = report.risk_assessment
    overrides = set(risk.triggering_rule_ids) if risk.decision_method == DecisionMethod.CRITICAL_OVERRIDE else set()
    found = [
        (r.analyzer_name.value, e, policy.weights[e.rule_id])
        for r in report.analyzer_results for e in r.rule_evaluations if e.status == RuleStatus.MATCHED
    ]
    found.sort(key=lambda m: (m[1].rule_id not in overrides, -m[2]))
    return found


def email_summary(email: ParsedEmail) -> EmailSummary:
    return EmailSummary(
        message_id=email.headers.message_id if email.headers else None,
        sender=email.sender.address if email.sender else None,
        subject=email.content.subject if email.content else None,
    )


def report_to_dict(report: DetectionReport) -> dict:
    """JSON-safe dict: enums -> their string value, datetimes -> ISO 8601."""
    return _plain(asdict(report))


def _plain(value):
    if isinstance(value, dict):
        return {k: _plain(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_plain(v) for v in value]
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, datetime):
        return value.isoformat()
    return value


def report_from_dict(data: dict) -> DetectionReport:
    """Inverse of report_to_dict, for reports read back from history storage."""
    meta, risk = data["metadata"], data["risk_assessment"]
    return DetectionReport(
        metadata=ScanMetadata(meta["scan_id"], datetime.fromisoformat(meta["timestamp"]), meta["engine_version"],
                              meta["ruleset_version"], meta["scoring_version"], meta["execution_time_ms"]),
        email_summary=EmailSummary(**data["email_summary"]),
        analysis_summary=AnalysisSummary(**{**data["analysis_summary"],
                                            "status": AnalysisStatus(data["analysis_summary"]["status"])}),
        risk_assessment=RiskAssessment(
            risk["score"], RiskLevel(risk["risk_level"]), Verdict(risk["verdict"]),
            DecisionMethod(risk["decision_method"]), list(risk["triggering_rule_ids"]),
            DataSufficiency(risk["data_sufficiency"]), risk["explanation"],
        ),
        analyzer_results=[
            AnalyzerResult(
                AnalyzerName(r["analyzer_name"]), AnalysisStatus(r["status"]), r["execution_time_ms"],
                [RuleEvaluation(e["rule_id"], e["rule_name"], RuleStatus(e["status"]), Severity(e["severity"]),
                                e["description"], [Evidence(**ev) for ev in e["evidence"]], e["reason"])
                 for e in r["rule_evaluations"]],
                r["error_message"],
            )
            for r in data["analyzer_results"]
        ],
    )
