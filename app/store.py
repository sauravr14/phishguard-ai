"""SQLite storage for scan reports. Raw email content is never stored —
only the derived report (verdict, findings, IOCs, attachment metadata).
Reports expire after 24 hours.
"""
from __future__ import annotations

import json
import os
import sqlite3
import time
import uuid

TTL_SECONDS = 24 * 3600


def _db_path() -> str:
    return os.environ.get("PHISHGUARD_DB",
                          os.path.join(os.path.dirname(__file__), "..", "phishguard.db"))


def connect() -> sqlite3.Connection:
    path = _db_path()
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    conn.execute(
        "CREATE TABLE IF NOT EXISTS scans ("
        " id TEXT PRIMARY KEY, created_at INTEGER, expires_at INTEGER,"
        " input_type TEXT, subject TEXT, sender TEXT, verdict TEXT,"
        " risk_points INTEGER, coverage INTEGER, report_json TEXT)")
    conn.commit()
    return conn


def new_scan_id() -> str:
    return uuid.uuid4().hex[:24]


def save(report: dict, input_type: str) -> str:
    scan_id = new_scan_id()
    now = int(time.time())
    with connect() as conn:
        conn.execute(
            "INSERT INTO scans VALUES (?,?,?,?,?,?,?,?,?,?)",
            (scan_id, now, now + TTL_SECONDS, input_type,
             report.get("subject", "")[:200], report.get("sender", "")[:200],
             report.get("verdict", ""), report.get("risk_points", 0),
             report.get("coverage_percent", 0), json.dumps(report)))
    return scan_id


def update(scan_id: str, report: dict) -> bool:
    """Replace the stored report for an existing scan (used when a
    preliminary scan completes in the background). Returns False when the
    scan no longer exists (deleted or expired)."""
    with connect() as conn:
        cur = conn.execute(
            "UPDATE scans SET verdict=?, risk_points=?, coverage=?, "
            "report_json=? WHERE id=?",
            (report.get("verdict", ""), report.get("risk_points", 0),
             report.get("coverage_percent", 0), json.dumps(report), scan_id))
        conn.commit()
        return cur.rowcount > 0


def get(scan_id: str):
    with connect() as conn:
        row = conn.execute("SELECT * FROM scans WHERE id=?", (scan_id,)).fetchone()
    if not row:
        return None
    if row["expires_at"] < int(time.time()):
        delete(scan_id)
        return None
    return json.loads(row["report_json"])


def delete(scan_id: str) -> bool:
    with connect() as conn:
        cur = conn.execute("DELETE FROM scans WHERE id=?", (scan_id,))
        conn.commit()
        return cur.rowcount > 0


def purge_expired() -> int:
    with connect() as conn:
        cur = conn.execute("DELETE FROM scans WHERE expires_at < ?",
                           (int(time.time()),))
        conn.commit()
        return cur.rowcount
