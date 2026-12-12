"""SQLite storage for deduplicated CSP reports."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
import time
from pathlib import Path


def fingerprint(report):
    body = (
        (report.get("blocked-uri") or "")
        + "|"
        + (report.get("violated-directive") or "")
        + "|"
        + (report.get("document-uri") or "")
    )
    return hashlib.sha256(body.encode()).hexdigest()


def normalize_report(raw):
    report = raw
    if isinstance(raw, dict) and "csp-report" in raw:
        report = raw["csp-report"]
    if not isinstance(report, dict):
        raise ValueError("CSP report must be an object")
    return {
        "document_uri": report.get("document-uri", ""),
        "blocked_uri": report.get("blocked-uri", ""),
        "violated_directive": report.get("violated-directive", ""),
        "effective_directive": report.get("effective-directive", ""),
        "original_policy": report.get("original-policy", ""),
        "referrer": report.get("referrer", ""),
        "source_file": report.get("source-file", ""),
        "line_number": report.get("line-number", ""),
    }


class CspStore:
    def __init__(self, path=":memory:"):
        self.path = str(path)
        self._lock = threading.Lock()
        self._memory = None
        if self.path == ":memory:":
            self._memory = sqlite3.connect(self.path, check_same_thread=False)
            self._memory.row_factory = sqlite3.Row
        conn = self._conn()
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS csp_reports (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                fingerprint TEXT NOT NULL UNIQUE,
                report TEXT NOT NULL,
                count INTEGER NOT NULL DEFAULT 1,
                first_seen REAL NOT NULL,
                last_seen REAL NOT NULL
            )
            """
        )
        conn.commit()
        if self._memory is None:
            conn.close()

    def _conn(self):
        if self._memory is not None:
            return self._memory
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(self.path)
        conn.row_factory = sqlite3.Row
        return conn

    def ingest(self, raw_reports):
        now = time.time()
        inserted = 0
        updated = 0
        with self._lock, self._conn() as conn:
            for raw in raw_reports:
                report = normalize_report(raw)
                fp = fingerprint(
                    {
                        "blocked-uri": report["blocked_uri"],
                        "violated-directive": report["violated_directive"],
                        "document-uri": report["document_uri"],
                    }
                )
                cur = conn.execute(
                    "INSERT INTO csp_reports("
                    "fingerprint,report,count,first_seen,last_seen"
                    ") VALUES(?,?,?,?,?) "
                    "ON CONFLICT(fingerprint) DO UPDATE "
                    "SET count=count+1,last_seen=excluded.last_seen",
                    (fp, json.dumps(report), 1, now, now),
                )
                if (
                    cur.rowcount
                    and conn.execute(
                        "SELECT count FROM csp_reports WHERE fingerprint=?", (fp,)
                    ).fetchone()[0]
                    == 1
                ):
                    inserted += 1
                else:
                    updated += 1
        return {"inserted": inserted, "updated": updated}

    def summary(self):
        with self._conn() as conn:
            rows = conn.execute("SELECT report,count FROM csp_reports").fetchall()
        by_blocked = {}
        by_directive = {}
        total = 0
        for row in rows:
            report = json.loads(row["report"])
            count = int(row["count"])
            total += count
            by_blocked[report["blocked_uri"]] = by_blocked.get(report["blocked_uri"], 0) + count
            by_directive[report["violated_directive"]] = (
                by_directive.get(report["violated_directive"], 0) + count
            )
        return {
            "total_reports": total,
            "unique_reports": len(rows),
            "by_blocked_uri": sorted(by_blocked.items(), key=lambda kv: -kv[1]),
            "by_directive": sorted(by_directive.items(), key=lambda kv: -kv[1]),
        }

    def list_reports(self, limit=100):
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT fingerprint,report,count,first_seen,last_seen "
                "FROM csp_reports ORDER BY last_seen DESC LIMIT ?",
                (int(limit),),
            ).fetchall()
        return [
            {
                "fingerprint": r["fingerprint"],
                "report": json.loads(r["report"]),
                "count": r["count"],
                "first_seen": r["first_seen"],
                "last_seen": r["last_seen"],
            }
            for r in rows
        ]
