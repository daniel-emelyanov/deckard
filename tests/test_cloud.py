"""Cloud integration paths: result cache, structured logs, database failure handling, and the
PostgreSQL / Valkey backends. Synthetic data only.

The PostgreSQL and Valkey tests run only when a test server is configured, e.g. local containers:
  DECKARD_TEST_PG_HOST=127.0.0.1 DECKARD_TEST_PG_PORT=55432 (user/password/db: deckard_test)
  DECKARD_TEST_CACHE_HOST=127.0.0.1 DECKARD_TEST_CACHE_PORT=56379 (ACL user deckard_app / test password)
"""

import json
import logging
import os
import sqlite3
import threading
import uuid

import pytest
from fastapi.testclient import TestClient

from deckard import cache, history
from deckard.engine import report_to_dict
from deckard.logs import JsonFormatter
from tests.conftest import eml

OWNER_KEY = "owner-key-for-tests-0123456789"
ADDON_KEY = "addon-key-for-tests-0123456789"
BEARER = {"Authorization": f"Bearer {ADDON_KEY}"}

# A Received header makes HDR-006 independent of the scan time, so the result is cacheable.
RECEIVED = "Received: from mx.shop.example by mx.example.org; Tue, 01 Dec 2026 09:00:05 +0000"
CACHEABLE = eml([RECEIVED], body="Please verify your account now at http://192.0.2.7/login")


class FakeValkey:
    """In-memory stand-in for redis.Redis (get / set with ex)."""

    def __init__(self, fail: bool = False):
        self.data, self.ttl, self.fail, self.calls = {}, {}, fail, 0

    def get(self, key):
        self.calls += 1
        if self.fail:
            raise ConnectionError("cache down")
        return self.data.get(key)

    def set(self, key, value, ex=None):
        self.calls += 1
        if self.fail:
            raise ConnectionError("cache down")
        self.data[key], self.ttl[key] = value.encode(), ex

    def close(self):
        pass


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("DECKARD_DB_PATH", str(tmp_path / "test.db"))
    monkeypatch.setenv("DECKARD_OWNER_KEY", OWNER_KEY)
    monkeypatch.setenv("DECKARD_ADDON_KEY", ADDON_KEY)
    monkeypatch.setenv("DECKARD_COOKIE_SECURE", "0")
    monkeypatch.delenv("DECKARD_DB_HOST", raising=False)
    monkeypatch.delenv("DECKARD_CACHE_HOST", raising=False)
    cache.close()
    yield tmp_path
    cache.close()


@pytest.fixture
def fake_cache(env, monkeypatch):
    fake = FakeValkey()
    monkeypatch.setenv("DECKARD_CACHE_HOST", "cache.test")
    monkeypatch.setattr(cache, "_get_client", lambda: fake)
    return fake


@pytest.fixture
def client(env):
    from deckard.web import app
    with TestClient(app) as c:
        yield c


def upload(client, data: bytes, name: str = "mail.eml"):
    return client.post("/api/scan", files={"file": (name, data, "application/octet-stream")})


def without_scan_metadata(report: dict) -> dict:
    return {k: v for k, v in report.items() if k != "metadata"}


# ---------------------------------------------------------------- cache behaviour


def test_cache_disabled_locally_by_default(client):
    assert not cache.enabled()
    assert upload(client, CACHEABLE).status_code == 200


def test_miss_then_hit_gives_same_result_but_new_scan_and_new_history_row(client, fake_cache):
    first = upload(client, CACHEABLE).json()["report"]
    assert len(fake_cache.data) == 1
    second = upload(client, CACHEABLE).json()["report"]
    assert without_scan_metadata(first) == without_scan_metadata(second)  # same detection output
    assert first["metadata"]["scan_id"] != second["metadata"]["scan_id"]
    assert uuid.UUID(second["metadata"]["scan_id"]).version == 4
    assert second["metadata"]["timestamp"] >= first["metadata"]["timestamp"]
    scans = client.get("/api/history").json()["scans"]
    assert {s["scan_id"] for s in scans} == {first["metadata"]["scan_id"], second["metadata"]["scan_id"]}
    assert list(fake_cache.ttl.values()) == [3600]


def test_cached_value_has_no_scan_metadata_owner_or_file_name(client, fake_cache):
    upload(client, CACHEABLE, name="secret-name.eml")
    value = json.loads(next(iter(fake_cache.data.values())))
    assert "metadata" not in value
    text = json.dumps(value)
    assert "secret-name" not in text and "owner" not in text and "sender_history" not in text


def test_key_depends_on_exact_bytes_mode_and_config_fingerprint():
    k1 = cache.cache_key("file", b"abc")
    assert k1 == cache.cache_key("file", b"abc")
    assert k1 != cache.cache_key("file", b"abd")
    assert k1 != cache.cache_key("raw_mime", b"abc")
    assert cache.CONFIG_FINGERPRINT in k1


def test_fingerprint_changes_when_a_version_or_rule_data_changes(monkeypatch, tmp_path):
    before = cache._config_fingerprint()
    monkeypatch.setattr(cache, "RULESET_VERSION", "9.9")
    assert cache._config_fingerprint() != before
    monkeypatch.undo()
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    for path in cache.DATA_DIR.glob("*.json"):
        (data_dir / path.name).write_bytes(path.read_bytes())
    monkeypatch.setattr(cache, "DATA_DIR", data_dir)
    assert cache._config_fingerprint() == before
    (data_dir / "brands.json").write_bytes((data_dir / "brands.json").read_bytes() + b" ")
    assert cache._config_fingerprint() != before


def test_time_dependent_result_is_not_cached(client, fake_cache):
    # Date but no Received header: HDR-006 compares with the scan time.
    upload(client, eml([], body="hello"))
    assert fake_cache.data == {}


def test_result_with_rule_error_is_not_cached(client, fake_cache, monkeypatch):
    from deckard.analyzers import content
    broken = content.RULES[0].__class__(content.RULES[0].rule_id, content.RULES[0].name, content.RULES[0].severity,
                                        content.RULES[0].description, lambda email: 1 / 0)
    monkeypatch.setattr(content, "RULES", [broken, *content.RULES[1:]])
    report = upload(client, CACHEABLE).json()["report"]
    assert report["analysis_summary"]["error"] == 1
    assert fake_cache.data == {}


def test_cache_failure_falls_back_to_normal_scan_and_is_logged(client, env, monkeypatch, caplog):
    fake = FakeValkey(fail=True)
    monkeypatch.setenv("DECKARD_CACHE_HOST", "cache.test")
    monkeypatch.setattr(cache, "_get_client", lambda: fake)
    with caplog.at_level(logging.INFO):
        r = upload(client, CACHEABLE)
        r2 = upload(client, CACHEABLE)
    assert r.status_code == r2.status_code == 200
    assert len(client.get("/api/history").json()["scans"]) == 2  # persistence still happens
    errors = [rec for rec in caplog.records if rec.getMessage() == "cache_error"]
    assert len(errors) == 1 and errors[0].fields["error_type"] == "ConnectionError"
    assert fake.calls == 1  # cool-down: the second scan did not wait on the broken cache again
    assert "cache down" not in "\n".join(JsonFormatter().format(rec) for rec in caplog.records)


def test_corrupt_cached_value_is_ignored(client, fake_cache):
    fake_cache.data[cache.cache_key("file", CACHEABLE)] = b'{"not": "a report"}'
    assert upload(client, CACHEABLE).status_code == 200


def test_gmail_modes_are_cached_separately_and_reduced_input_stays_limited(client, fake_cache):
    fields = {"from": "PayPal <service@paypa1.test>", "subject": "Verify now", "plain_body": "Go to http://192.0.2.9/x"}
    reordered = dict(reversed(list(fields.items())))
    headers = {**BEARER, "Content-Type": "application/json"}
    a = client.post("/api/gmail/scan", content=json.dumps(fields), headers=headers).json()
    b = client.post("/api/gmail/scan", content=json.dumps(reordered, indent=2), headers=headers).json()
    assert a["input_mode"] == b["input_mode"] == "gmail_fields"
    assert a["data_sufficiency"] == b["data_sufficiency"] == "limited"
    assert a["scan_id"] != b["scan_id"] and a["score"] == b["score"]
    assert len(fake_cache.data) == 1  # canonical JSON: same fields, same key
    raw = client.post("/api/gmail/scan", content=CACHEABLE, headers={**BEARER, "Content-Type": "message/rfc822"}).json()
    assert raw["input_mode"] == "raw_mime"
    assert len(fake_cache.data) == 2
    assert all(":gmail_fields:" in k or ":raw_mime:" in k for k in fake_cache.data)


def test_hit_still_uses_the_callers_own_sender_history(client, fake_cache):
    upload(client, CACHEABLE)
    client.post("/login", data={"key": OWNER_KEY}, follow_redirects=False)
    owned = upload(client, CACHEABLE).json()  # cache hit, but owner's history is empty
    assert owned["sender_history"] == {"previous_scans": 0, "previous_flagged": 0}


# ---------------------------------------------------------------- logs and failures


def test_scan_events_are_json_with_safe_fields(client, caplog):
    with caplog.at_level(logging.INFO):
        report = upload(client, CACHEABLE).json()["report"]
    lines = [json.loads(JsonFormatter().format(r)) for r in caplog.records]
    done = next(e for e in lines if e["event"] == "scan_completed")
    assert done["scan_id"] == report["metadata"]["scan_id"]
    assert done["level"] == "INFO" and done["timestamp"].endswith("Z") and done["instance_id"]
    assert {"risk_score", "verdict", "duration_ms", "detection_ms", "cache"} <= set(done)
    assert any(e["event"] == "scan_started" for e in lines)
    assert "192.0.2.7" not in json.dumps(lines)


def test_invalid_input_is_a_warning(client, caplog):
    with caplog.at_level(logging.INFO):
        upload(client, b"x", name="mail.pdf")
    rec = next(r for r in caplog.records if r.getMessage() == "invalid_input")
    assert rec.levelname == "WARNING" and rec.fields["reason"] == "extension"


def test_formatter_drops_unknown_fields_and_exception_text():
    record = logging.LogRecord("deckard", logging.ERROR, __file__, 1, "x_event", None, None)
    record.fields = {"scan_id": "1", "password": "hunter2-hunter2", "body": "email text"}
    try:
        raise ValueError("secret detail")
    except ValueError:
        import sys
        record.exc_info = sys.exc_info()
    line = JsonFormatter().format(record)
    assert "hunter2" not in line and "email text" not in line and "secret detail" not in line
    assert json.loads(line)["error_type"] == "ValueError"


def test_database_failure_returns_503_and_is_logged(client, monkeypatch, caplog):
    def broken(*args, **kwargs):
        raise sqlite3.OperationalError("unable to open database file /secret/path")
    monkeypatch.setattr(history, "sender_history", broken)
    with caplog.at_level(logging.INFO):
        r = upload(client, CACHEABLE)
    assert r.status_code == 503 and "secret" not in r.text
    rec = next(r for r in caplog.records if r.getMessage() == "database_connection_failure")
    assert rec.levelname == "ERROR" and rec.fields["error_type"] == "OperationalError"
    assert client.get("/health").status_code == 200  # liveness does not depend on the database


def test_unhandled_exception_gives_generic_500(env, monkeypatch, caplog):
    from deckard import web
    monkeypatch.setattr(web, "run_scan", lambda *a: (_ for _ in ()).throw(RuntimeError("leaky detail")))
    with TestClient(web.app, raise_server_exceptions=False) as c, caplog.at_level(logging.INFO):
        r = upload(c, CACHEABLE)
    assert r.status_code == 500 and "leaky" not in r.text
    rec = next(r for r in caplog.records if r.getMessage() == "unhandled_exception")
    assert rec.fields["error_type"] == "RuntimeError"


def test_startup_fails_fast_when_database_is_unreachable(env, monkeypatch, caplog):
    monkeypatch.setenv("DECKARD_DB_PATH", str(env / "missing-dir" / "x.db"))
    from deckard.web import app
    with caplog.at_level(logging.INFO), pytest.raises(sqlite3.OperationalError):
        with TestClient(app):
            pass
    assert any(r.getMessage() == "database_connection_failure" for r in caplog.records)


# ---------------------------------------------------------------- real PostgreSQL (optional)

PG_HOST = os.environ.get("DECKARD_TEST_PG_HOST")
needs_pg = pytest.mark.skipif(not PG_HOST, reason="set DECKARD_TEST_PG_HOST to run PostgreSQL tests")


@pytest.fixture
def pg(env, monkeypatch):
    monkeypatch.setenv("DECKARD_DB_HOST", PG_HOST)
    monkeypatch.setenv("DECKARD_DB_PORT", os.environ.get("DECKARD_TEST_PG_PORT", "5432"))
    monkeypatch.setenv("DECKARD_DB_NAME", "deckard_test")
    monkeypatch.setenv("DECKARD_DB_USER", "deckard_test")
    monkeypatch.setenv("DECKARD_DB_PASSWORD", os.environ.get("DECKARD_TEST_PG_PASSWORD", "deckard_test"))
    monkeypatch.setenv("DECKARD_DB_SSLMODE", os.environ.get("DECKARD_TEST_PG_SSLMODE", "disable"))
    history.close()
    import psycopg
    settings = history._pg_settings()
    with psycopg.connect(**{k: v for k, v in settings.items() if k != "application_name"}) as conn:
        conn.execute("DROP TABLE IF EXISTS reports")
        conn.execute("DROP TABLE IF EXISTS scans")
    yield
    history.close()


@needs_pg
def test_postgres_schema_init_is_repeatable_and_safe_in_parallel(pg):
    errors = []

    def init():
        try:
            history.init_db()
        except Exception as exc:  # noqa: BLE001
            errors.append(exc)

    threads = [threading.Thread(target=init) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    history.init_db()
    assert errors == []


@needs_pg
def test_postgres_history_reports_and_ownership(pg, sample):
    from deckard.web import app
    with TestClient(app) as anon, TestClient(app) as owner:
        assert history.backend_name() == "postgresql"
        a = upload(anon, sample("phishing.eml")).json()
        assert upload(anon, sample("phishing.eml")).json()["sender_history"]["previous_scans"] == 1
        owner.post("/login", data={"key": OWNER_KEY}, follow_redirects=False)
        o = owner.post("/api/gmail/scan", content=sample("phishing.eml"),
                       headers={**BEARER, "Content-Type": "message/rfc822"}).json()
        assert o["score"] == a["report"]["risk_assessment"]["score"]
        anon_ids = {s["scan_id"] for s in anon.get("/api/history").json()["scans"]}
        owner_ids = {s["scan_id"] for s in owner.get("/api/history").json()["scans"]}
        assert o["scan_id"] in owner_ids and o["scan_id"] not in anon_ids and len(anon_ids) == 2
        page = owner.get(o["report_path"])
        assert page.status_code == 200 and str(o["score"]) in page.text
        assert anon.get(o["report_path"], follow_redirects=False).status_code == 303
        assert history.load_report(o["scan_id"], "someone-else") is None
        row = owner.get("/api/history").json()["scans"][0]
        assert row["source"] == "gmail" and row["input_mode"] == "raw_mime" and row["owner"] == "owner"


@needs_pg
def test_postgres_owned_scan_and_report_are_one_transaction(pg, sample, monkeypatch):
    history.init_db()
    from deckard.engine import scan_bytes
    report = scan_bytes(sample("benign.eml"))
    with pytest.raises(TypeError):  # the report insert fails after the scan insert
        history.save_scan(report, None, owner="owner", stored_report={"bad": object()})
    assert history.list_scans(owner="owner") == []  # rolled back together


# ---------------------------------------------------------------- real Valkey (optional)

CACHE_HOST = os.environ.get("DECKARD_TEST_CACHE_HOST")
needs_cache = pytest.mark.skipif(not CACHE_HOST, reason="set DECKARD_TEST_CACHE_HOST to run Valkey tests")


@pytest.fixture
def valkey(env, monkeypatch):
    monkeypatch.setenv("DECKARD_CACHE_HOST", CACHE_HOST)
    monkeypatch.setenv("DECKARD_CACHE_PORT", os.environ.get("DECKARD_TEST_CACHE_PORT", "6379"))
    monkeypatch.setenv("DECKARD_CACHE_USER", "deckard_app")
    monkeypatch.setenv("DECKARD_CACHE_PASSWORD", os.environ.get("DECKARD_TEST_CACHE_PASSWORD", "cache-test-password-123"))
    monkeypatch.setenv("DECKARD_CACHE_TLS", os.environ.get("DECKARD_TEST_CACHE_TLS", "0"))
    cache.close()
    cache._get_client().delete(cache.cache_key("file", CACHEABLE))
    yield
    cache.close()


@needs_cache
def test_valkey_miss_hit_and_ttl(valkey, client):
    first = upload(client, CACHEABLE).json()["report"]
    second = upload(client, CACHEABLE).json()["report"]
    assert without_scan_metadata(first) == without_scan_metadata(second)
    ttl = cache._get_client().ttl(cache.cache_key("file", CACHEABLE))
    assert 3500 < ttl <= 3600


@needs_cache
def test_valkey_wrong_password_falls_back(valkey, client, monkeypatch, caplog):
    cache.close()
    monkeypatch.setenv("DECKARD_CACHE_PASSWORD", "wrong-password-wrong-password")
    with caplog.at_level(logging.INFO):
        assert upload(client, CACHEABLE).status_code == 200
    rec = next(r for r in caplog.records if r.getMessage() == "cache_error")
    assert rec.fields["error_type"] in ("AuthenticationError", "AuthenticationWrongNumberOfArgsError", "ResponseError")


def test_report_dict_roundtrip_used_by_cache(sample):
    from deckard.engine import scan_bytes
    report = scan_bytes(sample("phishing.eml"))
    rebuilt = cache.from_cached(cache.reusable_part(report), 1.0)
    assert without_scan_metadata(report_to_dict(rebuilt)) == without_scan_metadata(report_to_dict(report))
