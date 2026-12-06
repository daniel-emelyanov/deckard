"""Scan history ("history of actions"): a summary row per scan. Never the email body.

Locally this is SQLite (standard library). On AWS it will be RDS PostgreSQL (stage 5); the SQL
here is kept to plain types and statements that both databases accept.

Ownership (docs/DECISIONS.md G3): `owner` is NULL for anonymous uploads (the original behaviour)
and the signed-in owner's id for their uploads and Gmail scans. Every read is filtered by owner,
so owned scans never appear in the anonymous history and vice versa.
The full report is stored only for owned scans, so /report/<id> is never a public route.
"""

import json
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

# Added for the Gmail add-on. Added with ALTER TABLE so an existing history file keeps its rows.
NEW_COLUMNS = {"owner": "TEXT", "source": "TEXT", "input_mode": "TEXT"}

REPORTS = """
CREATE TABLE IF NOT EXISTS reports (
    scan_id TEXT PRIMARY KEY,
    owner TEXT NOT NULL,
    report_json TEXT NOT NULL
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
        existing = {row["name"] for row in conn.execute("PRAGMA table_info(scans)")}
        for name, sql_type in NEW_COLUMNS.items():
            if name not in existing:
                conn.execute(f"ALTER TABLE scans ADD COLUMN {name} {sql_type}")  # names are constants
        conn.execute(REPORTS)
        conn.execute("CREATE INDEX IF NOT EXISTS idx_scans_sender ON scans(sender)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_scans_owner ON scans(owner, created_at)")


def _cut(text: str | None) -> str | None:
    return text[:MAX_TEXT] if text else text


def save_scan(report: DetectionReport, filename: str | None, owner: str | None = None,
              source: str = "upload", input_mode: str = "file", stored_report: dict | None = None) -> None:
    """Save the summary row; for an owned scan also the full report (needed by /report/<id>)."""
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
    marks = ", ".join(f":{name}" for name in row)
    with closing(connect()) as conn, conn:  # parameters only: no SQL built from email text
        conn.execute(f"INSERT INTO scans ({columns}) VALUES ({marks})", row)
        if owner is not None and stored_report is not None:
            conn.execute("INSERT INTO reports (scan_id, owner, report_json) VALUES (?, ?, ?)",
                         (report.metadata.scan_id, owner, json.dumps(stored_report)))


def _owner_filter(owner: str | None) -> tuple[str, tuple]:
    return ("owner IS NULL", ()) if owner is None else ("owner = ?", (owner,))


def list_scans(limit: int = 50, owner: str | None = None) -> list[dict]:
    where, params = _owner_filter(owner)
    with closing(connect()) as conn:
        rows = conn.execute(f"SELECT * FROM scans WHERE {where} ORDER BY created_at DESC LIMIT ?",
                            (*params, limit)).fetchall()
    return [dict(r) for r in rows]


def load_report(scan_id: str, owner: str) -> dict | None:
    """The stored report only if this owner owns the scan. Unknown and foreign ids look the same."""
    with closing(connect()) as conn:
        row = conn.execute("SELECT report_json FROM reports WHERE scan_id = ? AND owner = ?",
                           (scan_id, owner)).fetchone()
    return json.loads(row["report_json"]) if row else None


def sender_history(sender: str | None, owner: str | None = None) -> dict:
    """How often this sender was scanned before (within the same owner's history) and how often
    it was not legitimate."""
    if not sender:
        return {"previous_scans": 0, "previous_flagged": 0}
    where, params = _owner_filter(owner)
    with closing(connect()) as conn:
        total, flagged = conn.execute(
            "SELECT COUNT(*), COALESCE(SUM(CASE WHEN verdict != ? THEN 1 ELSE 0 END), 0) "
            f"FROM scans WHERE sender = ? AND {where}",
            (Verdict.LIKELY_LEGITIMATE.value, _cut(sender), *params),
        ).fetchone()
    return {"previous_scans": total, "previous_flagged": flagged}
