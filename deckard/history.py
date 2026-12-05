"""Scan history ("history of actions"): a summary row per scan. Never the email body.

Locally this is SQLite (standard library). On AWS it will be RDS PostgreSQL (stage 5); the SQL
here is kept to plain types and statements that both databases accept.
"""

import os
import sqlite3
from contextlib import closing

from deckard.models import DetectionReport, Verdict

DEFAULT_DB_PATH = "deckard_history.db"
MAX_TEXT = 200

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


def db_path() -> str:
    return os.environ.get("DECKARD_DB_PATH", DEFAULT_DB_PATH)


def connect() -> sqlite3.Connection:
    conn = sqlite3.connect(db_path())
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    with closing(connect()) as conn, conn:
        conn.execute(SCHEMA)
        conn.execute("CREATE INDEX IF NOT EXISTS idx_scans_sender ON scans(sender)")


def _cut(text: str | None) -> str | None:
    return text[:MAX_TEXT] if text else text


def save_scan(report: DetectionReport, filename: str | None) -> None:
    risk = report.risk_assessment
    row = (
        report.metadata.scan_id,
        report.metadata.timestamp.isoformat(),
        _cut(filename),
        _cut(report.email_summary.sender),
        _cut(report.email_summary.subject),
        risk.score,
        risk.risk_level.value,
        risk.verdict.value,
        risk.decision_method.value,
        risk.data_sufficiency.value,
        ",".join(risk.triggering_rule_ids),
    )
    with closing(connect()) as conn, conn:  # parameters only: no SQL built from email text
        conn.execute("INSERT INTO scans VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", row)


def list_scans(limit: int = 50) -> list[dict]:
    with closing(connect()) as conn:
        rows = conn.execute("SELECT * FROM scans ORDER BY created_at DESC LIMIT ?", (limit,)).fetchall()
    return [dict(r) for r in rows]


def sender_history(sender: str | None) -> dict:
    """How often this sender address was scanned before and how often it was not legitimate."""
    if not sender:
        return {"previous_scans": 0, "previous_flagged": 0}
    with closing(connect()) as conn:
        total, flagged = conn.execute(
            "SELECT COUNT(*), COALESCE(SUM(CASE WHEN verdict != ? THEN 1 ELSE 0 END), 0) FROM scans WHERE sender = ?",
            (Verdict.LIKELY_LEGITIMATE.value, _cut(sender)),
        ).fetchone()
    return {"previous_scans": total, "previous_flagged": flagged}
