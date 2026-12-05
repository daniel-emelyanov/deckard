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
