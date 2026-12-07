import pytest
from fastapi.testclient import TestClient

from deckard.data_files import config
from tests.conftest import eml


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("DECKARD_DB_PATH", str(tmp_path / "test.db"))
    from deckard.web import app
    with TestClient(app) as c:
        yield c


def upload(client, data: bytes, name: str = "mail.eml", url: str = "/api/scan"):
    return client.post(url, files={"file": (name, data, "application/octet-stream")})


def test_health(client):
    r = client.get("/health")
    assert r.status_code == 200 and r.json()["status"] == "ok"


def test_index_has_upload_form_and_security_headers(client):
    r = client.get("/")
    assert r.status_code == 200 and 'type="file"' in r.text
    assert "default-src 'none'" in r.headers["content-security-policy"]
    assert r.headers["x-content-type-options"] == "nosniff"


def test_api_scan_returns_report_and_saves_history(client, sample):
    r = upload(client, sample("phishing.eml"))
    assert r.status_code == 200
    body = r.json()
    assert body["report"]["risk_assessment"]["verdict"] == "phishing"
    assert len([e for a in body["report"]["analyzer_results"] for e in a["rule_evaluations"]]) == 48
    scans = client.get("/api/history").json()["scans"]
    assert len(scans) == 1 and scans[0]["sender"] == "service@paypa1.com"


def test_sender_history_counts_previous_scans(client, sample):
    upload(client, sample("phishing.eml"))
    second = upload(client, sample("phishing.eml")).json()
    assert second["sender_history"] == {"previous_scans": 1, "previous_flagged": 1}


def test_rejects_wrong_extension(client):
    assert upload(client, b"x", name="mail.html").status_code == 400
    assert upload(client, b"x", name="mail.exe", url="/scan").status_code == 400


def test_rejects_too_large(client):
    big = b"a" * (config()["max_upload_bytes"] + 1)
    assert upload(client, big, name="big.txt").status_code == 413


def test_html_result_escapes_email_content_and_has_no_email_links(client):
    data = eml(
        ["Subject: <script>alert(1)</script>", "Content-Type: text/html"],
        '<a href="http://203.0.113.7/steal">https://www.paypal.com</a><img src=x onerror=alert(2)>',
    )
    r = upload(client, data, url="/scan")
    assert r.status_code == 200
    assert "<script>alert(1)</script>" not in r.text
    assert "&lt;script&gt;" in r.text
    assert 'href="http://203.0.113.7' not in r.text
    assert "onerror=alert(2)>" not in r.text


def test_insufficient_data_warning_shown(client, sample):
    r = upload(client, sample("plain.txt"), name="plain.txt", url="/scan")
    assert "Data sufficiency: LIMITED" in r.text


def test_history_page(client, sample):
    upload(client, sample("benign.eml"))
    r = client.get("/history")
    assert r.status_code == 200 and "news@contoso-books.example" in r.text


# ---------------------------------------------------------------- presentation (UI redesign)


def test_csp_allows_only_own_scripts_and_images(client):
    csp = client.get("/").headers["content-security-policy"]
    assert "script-src 'self'" in csp and "img-src 'self'" in csp
    assert "unsafe-inline" not in csp and "unsafe-eval" not in csp


def test_pages_have_no_inline_script_or_style(client, sample):
    pages = [client.get("/").text, client.get("/history").text,
             upload(client, sample("phishing.eml"), url="/scan").text]
    for html in pages:
        assert "<script>" not in html and "style=" not in html and "<style" not in html


def test_report_shows_real_score_and_all_48_rules(client, sample):
    html = upload(client, sample("phishing.eml"), url="/scan").text
    assert 'stroke-dasharray="46 100"' in html  # gauge uses the real score (46 for this sample)
    assert html.count('class="st st-') == 48
    assert "tone-critical" in html


def test_report_marks_insufficient_data_as_not_a_verdict(client, sample):
    html = upload(client, sample("empty.txt"), name="empty.txt", url="/scan").text
    assert "Insufficient data" in html and "tone-unknown" in html
    assert "Data sufficiency: INSUFFICIENT" in html


def test_report_shows_critical_override(client):
    html = upload(client, eml(body="Go to http://login-update.test/verify now"), url="/scan").text
    assert "Critical override." in html and "URL-001" in html


def test_analyzer_view_never_shows_missing_data_as_clean(sample):
    from deckard.engine import scan_bytes
    from deckard.web import analyzer_view

    plain = {r.analyzer_name.value: analyzer_view(r).state for r in scan_bytes(sample("plain.txt")).analyzer_results}
    assert plain["sender"] == "unavailable" and plain["attachment"] == "nothing"
    benign = {r.analyzer_name.value: analyzer_view(r).state for r in scan_bytes(sample("benign.eml")).analyzer_results}
    assert benign["authentication"] == "clear"


def test_history_empty_state(client):
    assert "No scans yet" in client.get("/history").text
