"""Server side of the Gmail add-on: auth, size limits, both input modes, ownership of reports
and history, and that the existing anonymous upload flow is unchanged. Synthetic data only."""

import json
import logging
import sqlite3
import uuid

import pytest
from fastapi.testclient import TestClient

from deckard import auth
from deckard.data_files import config
from deckard.engine import scan_bytes
from deckard.logs import JsonFormatter
from tests.conftest import eml

OWNER_KEY = "owner-key-for-tests-0123456789"
ADDON_KEY = "addon-key-for-tests-0123456789"
BEARER = {"Authorization": f"Bearer {ADDON_KEY}"}
RAW = {"Content-Type": "message/rfc822"}


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("DECKARD_DB_PATH", str(tmp_path / "test.db"))
    monkeypatch.setenv("DECKARD_OWNER_KEY", OWNER_KEY)
    monkeypatch.setenv("DECKARD_ADDON_KEY", ADDON_KEY)
    monkeypatch.setenv("DECKARD_COOKIE_SECURE", "0")  # TestClient talks plain http
    return tmp_path


@pytest.fixture
def client(env):
    from deckard.web import app
    with TestClient(app) as c:
        yield c


@pytest.fixture
def owner(env):
    """A second, signed-in browser."""
    from deckard.web import app
    with TestClient(app) as c:
        r = c.post("/login", data={"key": OWNER_KEY, "next": "/history"}, follow_redirects=False)
        assert r.status_code == 303
        yield c


def gmail_scan(client, body: bytes, headers=None):
    return client.post("/api/gmail/scan", content=body, headers={**BEARER, **RAW, **(headers or {})})


# ---------------------------------------------------------------- add-on authentication


def test_rejects_missing_and_wrong_key_and_saves_nothing(client, owner, sample):
    data = sample("phishing.eml")
    assert client.post("/api/gmail/scan", content=data, headers=RAW).status_code == 401
    assert gmail_scan(client, data, {"Authorization": "Bearer wrong-key-wrong-key-123"}).status_code == 401
    assert gmail_scan(client, data, {"Authorization": f"Basic {ADDON_KEY}"}).status_code == 401
    # the owner's sign-in key is not an add-on key
    assert gmail_scan(client, data, {"Authorization": f"Bearer {OWNER_KEY}"}).status_code == 401
    assert owner.get("/api/history").json()["scans"] == []


def test_fails_closed_when_server_keys_missing(tmp_path, monkeypatch, sample):
    monkeypatch.setenv("DECKARD_DB_PATH", str(tmp_path / "t.db"))
    monkeypatch.delenv("DECKARD_OWNER_KEY", raising=False)
    monkeypatch.setenv("DECKARD_ADDON_KEY", ADDON_KEY)
    from deckard.web import app
    with TestClient(app) as c:
        r = gmail_scan(c, sample("phishing.eml"))
        assert r.status_code == 503 and r.json()["error"] == "not_configured"
        assert c.get("/login").status_code == 503
        assert c.post("/login", data={"key": "anything-long-enough"}).status_code == 503
    monkeypatch.setenv("DECKARD_OWNER_KEY", "short")  # too short counts as missing
    assert not auth.addon_configured()


# ---------------------------------------------------------------- raw MIME (same pipeline as upload)


def test_raw_mime_uses_same_pipeline_and_returns_card_summary(client, sample):
    data = sample("phishing.eml")
    expected = scan_bytes(data).risk_assessment
    r = gmail_scan(client, data)
    assert r.status_code == 200
    s = r.json()
    assert (s["verdict"], s["risk_level"], s["score"]) == (expected.verdict.value, expected.risk_level.value, expected.score)
    assert s["input_mode"] == "raw_mime" and s["report_path"] == f"/report/{s['scan_id']}"
    assert uuid.UUID(s["scan_id"])
    ids = [f["rule_id"] for f in s["findings"]]
    assert 1 <= len(ids) <= 3 and len(set(ids)) == len(ids)
    weights = [f["weight"] for f in s["findings"]]
    assert weights == sorted(weights, reverse=True)


def test_critical_override_rule_comes_first_and_verdict_is_kept(client):
    data = eml(["Reply-To: other@elsewhere.example"],
               body="URGENT: verify your password at http://login-update.test/verify or http://192.0.2.5/x")
    s = gmail_scan(client, data).json()
    assert s["decision_method"] == "critical_override" and s["verdict"] == "phishing" and s["risk_level"] == "critical"
    assert s["findings"][0]["rule_id"] == "URL-001"
    assert s["score"] == scan_bytes(data).risk_assessment.score  # score passed through, not forced


def test_fewer_findings_when_fewer_matched(client, sample):
    s = gmail_scan(client, sample("benign.eml")).json()
    assert s["verdict"] == "likely_legitimate" and len(s["findings"]) == s["matched_count"] <= 3


def test_oversized_message_rejected_before_parsing(client):
    big = b"Subject: x\r\n\r\n" + b"a" * config()["max_upload_bytes"]
    r = gmail_scan(client, big)
    assert r.status_code == 413


def test_oversized_chunked_body_without_length_is_rejected(client):
    limit = config()["max_upload_bytes"]

    def chunks():  # an iterator makes the client send chunked transfer, no Content-Length
        for _ in range(limit // 65536 + 2):
            yield b"a" * 65536

    r = client.post("/api/gmail/scan", content=chunks(), headers={**BEARER, **RAW})
    assert r.status_code == 413 and r.json()["error"] == "too_large"


def test_rejects_bad_type_empty_and_bad_fields(client):
    assert gmail_scan(client, b"x", {"Content-Type": "text/html"}).status_code == 415
    assert gmail_scan(client, b"  ").status_code == 400
    js = {"Content-Type": "application/json"}
    assert gmail_scan(client, b"{not json", js).status_code == 400
    assert gmail_scan(client, json.dumps({"headers": "X: y"}).encode(), js).status_code == 400
    assert gmail_scan(client, json.dumps({"subject": 5}).encode(), js).status_code == 400


# ---------------------------------------------------------------- reduced input (no original MIME)


FIELDS = {
    "subject": "Your account is suspended",
    "from": "PayPal Security <service@paypa1.com>",
    "reply_to": "help@other-domain.example",
    "plain_body": "Verify your password now: http://192.0.2.10/login",
    "html_body": '<a href="http://192.0.2.10/login">https://www.paypal.com</a>',
}


def test_gmail_fields_marks_missing_signals_and_never_looks_complete(client, owner):
    r = gmail_scan(client, json.dumps(FIELDS).encode(), {"Content-Type": "application/json"})
    assert r.status_code == 200
    s = r.json()
    assert s["input_mode"] == "gmail_fields" and s["data_sufficiency"] == "limited"
    assert {"authentication", "header", "attachment"} <= set(s["limited_analyzers"])
    html = owner.get(s["report_path"]).text
    assert "Limited coverage: Gmail reduced input." in html and "reduced input" in html
    from deckard.gmail import parse_fields
    from deckard.engine import analyze
    report = analyze(parse_fields(FIELDS))
    by_id = {e.rule_id: e for r in report.analyzer_results for e in r.rule_evaluations}
    for rule_id in ("AUTH-003", "HDR-001", "ATT-001"):
        assert by_id[rule_id].status.value == "undetermined" and "reduced input" in by_id[rule_id].reason
    assert by_id["SND-007"].status.value == "matched"  # sender rules still run on Gmail's From value
    assert by_id["URL-002"].status.value == "matched"


# ---------------------------------------------------------------- report link and history ownership


def test_report_link_requires_owner_session(client, owner, sample):
    s = gmail_scan(client, sample("phishing.eml")).json()
    path = s["report_path"]
    r = client.get(path, follow_redirects=False)  # anonymous browser
    assert r.status_code == 303 and r.headers["location"] == f"/login?next={path}"
    r = owner.get(path)
    assert r.status_code == 200 and s["scan_id"] in r.text and "Gmail add-on" in r.text
    assert f'stroke-dasharray="{s["score"]} 100"' in r.text  # the exact stored scan
    assert r.headers["cache-control"] == "no-store"


def test_sign_in_redirects_back_to_the_report(client, sample):
    s = gmail_scan(client, sample("phishing.eml")).json()
    r = client.post("/login", data={"key": OWNER_KEY, "next": s["report_path"]}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == s["report_path"]
    assert "httponly" in r.headers["set-cookie"].lower() and "samesite=lax" in r.headers["set-cookie"].lower()
    assert s["scan_id"] in client.get(s["report_path"]).text


def test_unknown_foreign_and_malformed_ids_are_404(client, owner, sample):
    assert owner.get(f"/report/{uuid.uuid4()}").status_code == 404
    assert owner.get("/report/not-a-uuid").status_code == 404
    # an anonymous upload has no stored report, so its id is not a report locator
    upload = client.post("/api/scan", files={"file": ("m.eml", sample("benign.eml"))}).json()
    assert owner.get(f"/report/{upload['report']['metadata']['scan_id']}").status_code == 404


def test_report_of_another_owner_is_404(client, owner, sample, monkeypatch):
    s = gmail_scan(client, sample("phishing.eml")).json()
    monkeypatch.setenv("DECKARD_OWNER_ID", "someone-else")  # same key, different owner binding
    assert owner.get(s["report_path"], follow_redirects=False).status_code == 303  # old session invalid
    owner.post("/login", data={"key": OWNER_KEY}, follow_redirects=False)
    assert owner.get(s["report_path"]).status_code == 404
    assert owner.get("/api/history").json()["scans"] == []


def test_history_is_split_by_owner(client, owner, sample):
    s = gmail_scan(client, sample("phishing.eml")).json()
    client.post("/api/scan", files={"file": ("benign.eml", sample("benign.eml"))})  # anonymous upload
    mine = owner.get("/api/history").json()["scans"]
    assert [x["scan_id"] for x in mine] == [s["scan_id"]] and mine[0]["source"] == "gmail"
    public = client.get("/api/history").json()["scans"]
    assert s["scan_id"] not in [x["scan_id"] for x in public] and len(public) == 1
    page = owner.get("/history").text
    assert f'href="/report/{s["scan_id"]}"' in page and "Gmail" in page
    assert s["scan_id"] not in client.get("/history").text


def test_signed_in_upload_is_saved_with_a_permanent_link(owner, sample):
    html = owner.post("/scan", files={"file": ("phishing.eml", sample("phishing.eml"))}).text
    assert "Saved to your history" in html
    scan_id = owner.get("/api/history").json()["scans"][0]["scan_id"]
    assert owner.get(f"/report/{scan_id}").status_code == 200


def test_sender_history_is_per_owner(client, owner, sample):
    client.post("/api/scan", files={"file": ("p.eml", sample("phishing.eml"))})  # anonymous
    gmail_scan(client, sample("phishing.eml"))
    second = owner.post("/api/scan", files={"file": ("p.eml", sample("phishing.eml"))}).json()
    assert second["sender_history"] == {"previous_scans": 1, "previous_flagged": 1}


# ---------------------------------------------------------------- sessions


def test_login_rejects_wrong_key_and_open_redirects(client):
    assert client.post("/login", data={"key": "x" * 30}).status_code == 401
    for target in ("//evil.example/x", "https://evil.example/", "/\\evil.example", "report"):
        r = client.post("/login", data={"key": OWNER_KEY, "next": target}, follow_redirects=False)
        assert r.headers["location"] == "/"


def test_session_cookie_cannot_be_forged_or_reused_after_expiry(env):
    good = auth.make_session("owner", now=1000)
    assert auth.read_session(good, now=1001) == "owner"
    assert auth.read_session(good, now=1000 + auth.SESSION_SECONDS + 1) is None
    owner, expires, sig = good.split("|")
    assert auth.read_session(f"admin|{expires}|{sig}", now=1001) is None
    assert auth.read_session(f"{owner}|{int(expires) + 99}|{sig}", now=1001) is None
    assert auth.read_session("garbage", now=1001) is None


def test_logout_ends_access(owner, sample):
    owner.post("/logout", follow_redirects=False)
    assert owner.get("/api/history").json()["scans"] == []


# ---------------------------------------------------------------- privacy


def test_message_body_is_neither_stored_nor_logged(client, env, caplog):
    marker = "zebra-quartz-unique-body-marker"
    data = eml(["Subject: Lunch plans"], body=f"See you at noon. {marker}")
    with caplog.at_level(logging.INFO):
        s = gmail_scan(client, data).json()
    lines = [JsonFormatter().format(r) for r in caplog.records]  # exactly what goes to CloudWatch
    out = "\n".join(lines)
    assert marker not in out and "Lunch plans" not in out and "shop.example" not in out
    events = [json.loads(line) for line in lines]
    done = [e for e in events if e["event"] == "scan_completed"]
    assert done and done[0]["scan_id"] == s["scan_id"] and done[0]["source"] == "gmail"
    raw = (env / "test.db").read_bytes()
    assert marker.encode() not in raw


def test_existing_history_rows_survive_migration(tmp_path, monkeypatch, sample):
    path = tmp_path / "old.db"
    from deckard.history import SCHEMA
    with sqlite3.connect(path) as conn:  # a history file created before the add-on existed
        conn.execute(SCHEMA)
        conn.execute("INSERT INTO scans VALUES ('old-1', '2026-12-01T00:00:00+00:00', 'a.eml', 's@x.example', "
                     "'Hi', 3, 'low', 'likely_legitimate', 'weighted_scoring', 'sufficient', '')")
    monkeypatch.setenv("DECKARD_DB_PATH", str(path))
    from deckard.web import app
    with TestClient(app) as c:
        assert [s["scan_id"] for s in c.get("/api/history").json()["scans"]] == ["old-1"]
        c.post("/api/scan", files={"file": ("b.eml", sample("benign.eml"))})
        assert len(c.get("/api/history").json()["scans"]) == 2


def test_new_pages_have_no_inline_script_or_style(client, owner, sample):
    s = gmail_scan(client, sample("phishing.eml")).json()
    for html in (client.get("/login").text, owner.get("/history").text, owner.get(s["report_path"]).text):
        assert "<script>" not in html and "style=" not in html and "<style" not in html
