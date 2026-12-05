"""Command line: python -m deckard FILE [--json]

Prints whether the email is likely phishing and lists the detected indicators.
"""

import argparse
import json
import sys
from pathlib import Path

from deckard.data_files import config
from deckard.engine import report_to_dict, scan_bytes
from deckard.models import DataSufficiency, DetectionReport, RuleStatus
from deckard.scoring import DEFAULT_POLICY


def format_report(report: DetectionReport) -> str:
    risk = report.risk_assessment
    lines = [
        f"Verdict:    {risk.verdict.value.upper().replace('_', ' ')}",
        f"Risk level: {risk.risk_level.value.upper()}  (score {risk.score}/100, {risk.decision_method.value})",
        f"Sender:     {report.email_summary.sender or '-'}",
        f"Subject:    {report.email_summary.subject or '-'}",
        f"Data:       {risk.data_sufficiency.value}",
    ]
    if risk.data_sufficiency != DataSufficiency.SUFFICIENT:
        lines.append("WARNING: some checks could not run, so the result is based on limited data.")
    lines.append("")
    found = [
        (r.analyzer_name.value, e)
        for r in report.analyzer_results
        for e in r.rule_evaluations
        if e.status == RuleStatus.MATCHED
    ]
    if not found:
        lines.append("No indicators detected.")
    else:
        lines.append(f"Detected indicators ({len(found)}):")
        for analyzer, e in found:
            weight = DEFAULT_POLICY.weights[e.rule_id]
            lines.append(f"  [{e.rule_id}] {e.rule_name} (+{weight}, {e.severity.value})")
            for item in e.evidence:
                lines.append(f"      {item.field}: {item.value} - {item.description}")
    s = report.analysis_summary
    lines.append("")
    lines.append(
        f"Rules: {s.total_rules} total, {s.matched} matched, {s.not_matched} not matched, "
        f"{s.not_applicable} n/a, {s.undetermined} undetermined, {s.error} error"
    )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="deckard", description="Scan an email text file for phishing indicators.")
    parser.add_argument("file", help="email file (.txt or .eml)")
    parser.add_argument("--json", action="store_true", help="print the full report as JSON")
    args = parser.parse_args(argv)
    # Email text can contain any character; never crash on a narrow console encoding.
    sys.stdout.reconfigure(errors="backslashreplace")

    path = Path(args.file)
    if not path.is_file():
        print(f"error: {path} is not a file", file=sys.stderr)
        return 2
    limit = config()["max_upload_bytes"]
    if path.stat().st_size > limit:
        print(f"error: file is larger than {limit} bytes", file=sys.stderr)
        return 2

    report = scan_bytes(path.read_bytes())
    if args.json:
        print(json.dumps(report_to_dict(report), indent=2, ensure_ascii=False))
    else:
        print(format_report(report))
    return 0
