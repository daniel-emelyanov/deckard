"""Scan history ("history of actions"): a summary row per scan. Never the email body.

Two backends, chosen by the environment (docs/DECISIONS.md C1):
- SQLite (standard library) locally: the default, file from DECKARD_DB_PATH.
- PostgreSQL (RDS) on AWS: when DECKARD_DB_HOST is set. TLS with certificate and host name
  verification (sslmode=verify-full against the RDS CA bundle) unless DECKARD_DB_SSLMODE says
  otherwise (local tests only).
The SQL is written once with "?" placeholders and plain types that both databases accept.

Ownership (docs/DECISIONS.md G3): `owner` is NULL for anonymous uploads (the original behaviour)
and the signed-in owner's id for their uploads and Gmail scans. Every read is filtered by owner,
so owned scans never appear in the anonymous history and vice versa.
The full report is stored only for owned scans, so /report/<id> is never a public route.
"""

import json
import os
import sqlite3
import threading
from contextlib import closing, contextmanager

from deckard.models import DetectionReport, Verdict

DEFAULT_DB_PATH = "deckard_history.db"
DEFAULT_CA_BUNDLE = "/app/certs/rds-global-bundle.pem"
MAX_TEXT = 200
INIT_LOCK_ID = 7_351_001  # any constant: serializes schema setup between the two servers

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    scan_id TEXT PRIMARY KEY,
    created_at TEXT NOT NULL,
    filename TEXT,
    sender TEXT,
    subject TEXT,
    score INTEGER NOT NULL,
    risk_level TEXT NOT NULL,
    verdict TEXT NOT NULL,
    decision_method TEXT NOT NULL,
    data_sufficiency TEXT NOT NULL,
    triggering_rule_ids TEXT NOT NULL
)
"""

# Added for the Gmail add-on. Added with ALTER TABLE so an existing history keeps its rows.
NEW_COLUMNS = {"owner": "TEXT", "source": "TEXT", "input_mode": "TEXT"}

REPORTS = """
CREATE TABLE IF NOT EXISTS reports (
    scan_id TEXT PRIMARY KEY,
    owner TEXT NOT NULL,
    report_json TEXT NOT NULL
)
"""

INDEXES = [
    "CREATE INDEX IF NOT EXISTS idx_scans_sender ON scans(sender)",
    "CREATE INDEX IF NOT EXISTS idx_scans_owner ON scans(owner, created_at)",
]

# Errors that mean "the history database is not reachable or not usable" (web.py answers 503).
DatabaseError = (sqlite3.Error,)
try:  # psycopg is only needed for PostgreSQL; local SQLite works without it.
    import psycopg
    from psycopg.rows import dict_row
    from psycopg_pool import ConnectionPool, PoolTimeout

    DatabaseError = (sqlite3.Error, psycopg.Error, PoolTimeout)
except ImportError:  # pragma: no cover
    psycopg = None

_pool = None
_pool_lock = threading.Lock()


def db_path() -> str:
    return os.environ.get("DECKARD_DB_PATH", DEFAULT_DB_PATH)


def use_postgres() -> bool:
    return bool(os.environ.get("DECKARD_DB_HOST"))


def backend_name() -> str:
    return "postgresql" if use_postgres() else "sqlite"


def _pg_settings() -> dict:
    """libpq settings from the environment. The password is never logged or put in a URL."""
    return {
        "host": os.environ["DECKARD_DB_HOST"],
        "port": int(os.environ.get("DECKARD_DB_PORT", "5432")),
        "dbname": os.environ.get("DECKARD_DB_NAME", "deckard"),
        "user": os.environ["DECKARD_DB_USER"],
        "password": os.environ["DECKARD_DB_PASSWORD"],
        "sslmode": os.environ.get("DECKARD_DB_SSLMODE", "verify-full"),
        "sslrootcert": os.environ.get("DECKARD_DB_CA_BUNDLE", DEFAULT_CA_BUNDLE),
        "connect_timeout": 5,
        "application_name": "deckard",
    }


def _get_pool():
    """One small pool per process: a TLS handshake per query would dominate scan latency.
    max_size 4 x 2 servers stays far below db.t3.micro's connection limit."""
    global _pool
    with _pool_lock:
        if _pool is None:
            _pool = ConnectionPool(kwargs={**_pg_settings(), "row_factory": dict_row}, min_size=1, max_size=4,
                                   timeout=5, check=ConnectionPool.check_connection, open=False)
            _pool.open(wait=False)
        return _pool


def close() -> None:
    """Close the PostgreSQL pool (app shutdown, tests). Harmless for SQLite."""
    global _pool
    with _pool_lock:
        if _pool is not None:
            _pool.close()
            _pool = None


@contextmanager
def _connection():
    """A connection inside one transaction: committed on success, rolled back on error."""
    if use_postgres():
        with _get_pool().connection() as conn:  # the pool commits or rolls back
            yield conn
        return
    with closing(sqlite3.connect(db_path())) as conn, conn:
        conn.row_factory = sqlite3.Row
        yield conn


def _run(conn, sql: str, params: tuple = ()):
    """Execute SQL written with "?" placeholders on either backend."""
    if use_postgres():
        sql = sql.replace("?", "%s")  # our SQL has no literal "?"; values always go as parameters
    return conn.execute(sql, params)


def init_db() -> None:
    """Create the tables if needed. Safe to repeat. On PostgreSQL a transaction-scoped advisory
    lock makes the two servers run it one after the other (concurrent CREATE ... IF NOT EXISTS
    can otherwise fail with a duplicate-key error on the catalog)."""
    with _connection() as conn:
        if use_postgres():
            conn.execute("SELECT pg_advisory_xact_lock(%s)", (INIT_LOCK_ID,))
            conn.execute(SCHEMA)
            for name, sql_type in NEW_COLUMNS.items():
                conn.execute(f"ALTER TABLE scans ADD COLUMN IF NOT EXISTS {name} {sql_type}")  # constants
        else:
            conn.execute(SCHEMA)
            existing = {row["name"] for row in conn.execute("PRAGMA table_info(scans)")}
            for name, sql_type in NEW_COLUMNS.items():
                if name not in existing:
                    conn.execute(f"ALTER TABLE scans ADD COLUMN {name} {sql_type}")  # names are constants
        conn.execute(REPORTS)
        for statement in INDEXES:
            conn.execute(statement)


def _cut(text: str | None) -> str | None:
    return text[:MAX_TEXT] if text else text


def save_scan(report: DetectionReport, filename: str | None, owner: str | None = None,
              source: str = "upload", input_mode: str = "file", stored_report: dict | None = None) -> None:
    """Save the summary row; for an owned scan also the full report (needed by /report/<id>).
    Both rows are written in one transaction."""
    risk = report.risk_assessment
    row = {
        "scan_id": report.metadata.scan_id,
        "created_at": report.metadata.timestamp.isoformat(),
        "filename": _cut(filename),
        "sender": _cut(report.email_summary.sender),
        "subject": _cut(report.email_summary.subject),
        "score": risk.score,
        "risk_level": risk.risk_level.value,
        "verdict": risk.verdict.value,
        "decision_method": risk.decision_method.value,
        "data_sufficiency": risk.data_sufficiency.value,
        "triggering_rule_ids": ",".join(risk.triggering_rule_ids),
        "owner": owner,
        "source": source,
        "input_mode": input_mode,
    }
    columns = ", ".join(row)
    marks = ", ".join("?" for _ in row)
    with _connection() as conn:  # parameters only: no SQL built from email text
        _run(conn, f"INSERT INTO scans ({columns}) VALUES ({marks})", tuple(row.values()))
        if owner is not None and stored_report is not None:
            _run(conn, "INSERT INTO reports (scan_id, owner, report_json) VALUES (?, ?, ?)",
                 (report.metadata.scan_id, owner, json.dumps(stored_report)))


def _owner_filter(owner: str | None) -> tuple[str, tuple]:
    return ("owner IS NULL", ()) if owner is None else ("owner = ?", (owner,))


def list_scans(limit: int = 50, owner: str | None = None) -> list[dict]:
    where, params = _owner_filter(owner)
    with _connection() as conn:
        rows = _run(conn, f"SELECT * FROM scans WHERE {where} ORDER BY created_at DESC LIMIT ?",
                    (*params, limit)).fetchall()
    return [dict(r) for r in rows]


def load_report(scan_id: str, owner: str) -> dict | None:
    """The stored report only if this owner owns the scan. Unknown and foreign ids look the same."""
    with _connection() as conn:
        row = _run(conn, "SELECT report_json FROM reports WHERE scan_id = ? AND owner = ?",
                   (scan_id, owner)).fetchone()
    return json.loads(row["report_json"]) if row else None


def sender_history(sender: str | None, owner: str | None = None) -> dict:
    """How often this sender was scanned before (within the same owner's history) and how often
    it was not legitimate."""
    if not sender:
        return {"previous_scans": 0, "previous_flagged": 0}
    where, params = _owner_filter(owner)
    with _connection() as conn:
        row = _run(conn,
                   "SELECT COUNT(*) AS total, "
                   "COALESCE(SUM(CASE WHEN verdict != ? THEN 1 ELSE 0 END), 0) AS flagged "
                   f"FROM scans WHERE sender = ? AND {where}",
                   (Verdict.LIKELY_LEGITIMATE.value, _cut(sender), *params)).fetchone()
    return {"previous_scans": int(row["total"]), "previous_flagged": int(row["flagged"])}
