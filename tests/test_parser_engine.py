from deckard import engine
from deckard.engine import ALL_RULE_IDS, analyze, report_to_dict, scan_bytes
from deckard.models import AnalysisStatus, DataSufficiency, RiskLevel, Rule, RuleStatus, Severity, Verdict
from tests.conftest import TRUSTED_AUTH, eml, parse, rule

# ---------------------------------------------------------------- parser


def test_plain_text_has_no_header_sections():
    p = parse(b"Hello, please read http://198.51.100.1/x today.")
    assert p.sender is None and p.headers is None and p.authentication is None
    assert "plain text" in p.unavailable["sender"]
    assert p.content.body_text.startswith("Hello")
    assert p.attachments == []
    assert [u.hostname for u in p.urls] == ["198.51.100.1"]


def test_message_sender_and_reply_to():
    p = parse(eml(["From: \"Shop News\" <News@Shop.Example>", "Reply-To: other@reply.example"]))
    assert p.sender.display_name == "Shop News"
    assert p.sender.domain == "shop.example"
    assert p.sender.reply_to_addresses == ["other@reply.example"]


def test_multiple_from_mailboxes_uses_first():
    p = parse(eml(["From: a@first.example, b@second.example"]))
    assert p.sender.address == "a@first.example"


def test_unparseable_from_keeps_section_without_address():
    p = parse(eml(["From: just some words"]))
    assert p.sender is not None and p.sender.address is None


def test_only_topmost_trusted_authentication_results_is_used():
    forged_below = "Authentication-Results: mx.google.com; spf=pass; dkim=pass; dmarc=pass"
    real_top = "Authentication-Results: mx.google.com; spf=fail; dkim=none; dmarc=fail"
    p = parse(eml([real_top, forged_below]))
    assert p.authentication.spf_results == ["fail"]
    assert p.authentication.dmarc_results == ["fail"]


def test_untrusted_authentication_results_is_ignored():
    p = parse(eml(["Authentication-Results: attacker.example; spf=pass; dkim=pass; dmarc=pass"]))
    assert p.authentication is None
    assert "not from a trusted server" in p.unavailable["authentication"]


def test_html_anchor_keeps_display_text_and_urls_are_not_fetched():
    body = '<html><a href="http://203.0.113.5/a">https://bank.example/login</a></html>'
    p = parse(eml(["Content-Type: text/html"], body))
    assert p.urls[0].display_text == "https://bank.example/login"
    assert p.urls[0].hostname == "203.0.113.5"
    assert p.urls[0].registered_domain is None  # IP has no registered domain


def test_registered_domain_uses_public_suffix_list():
    p = parse(b"see https://login.secure.example.co.uk/x")
    assert p.urls[0].registered_domain == "example.co.uk"


def test_attachment_metadata_only():
    body = (
        "--B\r\nContent-Type: text/plain\r\n\r\nhi\r\n"
        "--B\r\nContent-Type: application/pdf\r\nContent-Disposition: attachment; filename=\"Report.PDF\"\r\n\r\nJVBERi0=\r\n--B--\r\n"
    )
    p = parse(eml(["MIME-Version: 1.0", "Content-Type: multipart/mixed; boundary=\"B\""], body))
    assert len(p.attachments) == 1
    a = p.attachments[0]
    assert (a.filename, a.extension, a.content_type, a.content_disposition) == ("Report.PDF", "pdf", "application/pdf", "attachment")
    assert not hasattr(a, "payload")


def test_binary_garbage_does_not_crash():
    report = scan_bytes(bytes(range(256)) * 50)
    assert report.analysis_summary.total_rules == len(ALL_RULE_IDS) == 49


# ---------------------------------------------------------------- engine


def test_all_rules_always_reported(sample):
    for name in ["benign.eml", "phishing.eml", "suspicious.eml", "plain.txt", "malformed.eml", "empty.txt"]:
        report = scan_bytes(sample(name))
        ids = [e.rule_id for r in report.analyzer_results for e in r.rule_evaluations]
        assert sorted(ids) == sorted(ALL_RULE_IDS) and len(ids) == 49


def test_rule_exception_becomes_error_and_others_still_run(monkeypatch):
    def boom(email):
        raise RuntimeError("secret body text must not leak")

    broken = Rule("SND-001", "Brand Impersonation", Severity.HIGH, "x", boom)
    monkeypatch.setattr(engine.sender, "RULES", [broken] + engine.sender.RULES[1:])
    report = scan_bytes(eml())
    evaluation = rule(report, "SND-001")
    assert evaluation.status == RuleStatus.ERROR
    assert "secret" not in (evaluation.reason or "")
    sender_result = report.analyzer_results[0]
    assert sender_result.status == AnalysisStatus.PARTIAL
    assert "RuntimeError" in sender_result.error_message
    assert rule(report, "SND-002").status != RuleStatus.ERROR
    assert report.risk_assessment.data_sufficiency == DataSufficiency.LIMITED


def test_plain_text_sender_rules_undetermined_not_matched(sample):
    report = scan_bytes(sample("plain.txt"))
    for r in report.analyzer_results:
        if r.analyzer_name.value in ("sender", "authentication", "header"):
            assert all(e.status == RuleStatus.UNDETERMINED for e in r.rule_evaluations)
            assert r.status == AnalysisStatus.FAILED
    assert report.risk_assessment.data_sufficiency == DataSufficiency.LIMITED


def test_report_serializes_to_plain_json_types():
    import json
    data = report_to_dict(scan_bytes(eml([TRUSTED_AUTH])))
    text = json.dumps(data)
    assert data["risk_assessment"]["verdict"] == "likely_legitimate"
    assert "metadata" in data and "T" in data["metadata"]["timestamp"]
    assert text


# ---------------------------------------------------------------- scenarios


def test_scenario_benign(sample):
    risk = scan_bytes(sample("benign.eml")).risk_assessment
    assert (risk.score, risk.verdict, risk.data_sufficiency) == (0, Verdict.LIKELY_LEGITIMATE, DataSufficiency.SUFFICIENT)


def test_scenario_suspicious(sample):
    # Microsoft impersonation + Reply-To elsewhere + credential request + archive: with the
    # thresholds calibrated on real phishing (score 13 >= 12) this sample is now PHISHING / HIGH.
    risk = scan_bytes(sample("suspicious.eml")).risk_assessment
    assert risk.verdict == Verdict.PHISHING and risk.risk_level == RiskLevel.HIGH


def test_scenario_phishing(sample):
    risk = scan_bytes(sample("phishing.eml")).risk_assessment
    assert risk.verdict == Verdict.PHISHING
    assert {"AUTH-003", "ATT-002", "SND-007", "URL-002"} <= set(risk.triggering_rule_ids)


def test_scenario_plain_text(sample):
    report = scan_bytes(sample("plain.txt"))
    assert report.risk_assessment.data_sufficiency == DataSufficiency.LIMITED
    assert rule(report, "URL-005").status == RuleStatus.MATCHED


def test_scenario_malformed(sample):
    report = scan_bytes(sample("malformed.eml"))
    for rule_id in ["HDR-002", "HDR-005", "HDR-006", "HDR-008"]:
        assert rule(report, rule_id).status == RuleStatus.MATCHED, rule_id


def test_scenario_empty(sample):
    risk = scan_bytes(sample("empty.txt")).risk_assessment
    assert (risk.score, risk.risk_level, risk.data_sufficiency) == (0, RiskLevel.LOW, DataSufficiency.INSUFFICIENT)


def test_url001_override_end_to_end():
    risk = scan_bytes(b"Download here: http://known-bad.test/file").risk_assessment
    assert risk.risk_level == RiskLevel.CRITICAL and risk.triggering_rule_ids == ["URL-001"]
