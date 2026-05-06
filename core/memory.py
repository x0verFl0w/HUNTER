"""
HUNTER — Persistent hunt memory.

SQLite-backed cross-session memory:
  - targets:   first/last hunted, total findings
  - endpoints: which (target, endpoint, vuln_class) tuples were tested + outcome
  - findings:  dedup by hash, link to target
  - patterns:  cross-target patterns (tech stack -> vuln class success counts)
  - audit:     every outbound request with scope verdict (forensic record)

Default DB path: ./hunter_output/.hunter_memory.db
Override with HUNTER_MEMORY_DB env var or pass db_path to HuntMemory().

Designed to be safe to share between concurrent processes (WAL mode, busy-timeout).
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
import threading
import time
from contextlib import contextmanager
from datetime import datetime, timedelta
from typing import Any

_DEFAULT_DB = os.environ.get(
    "HUNTER_MEMORY_DB",
    os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                 "hunter_output", ".hunter_memory.db"),
)

_LOCK = threading.Lock()


SCHEMA = """
CREATE TABLE IF NOT EXISTS targets (
    target           TEXT PRIMARY KEY,
    first_hunted     TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    last_hunted      TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    total_findings   INTEGER DEFAULT 0,
    total_runs       INTEGER DEFAULT 0,
    notes            TEXT
);

CREATE TABLE IF NOT EXISTS endpoints (
    target       TEXT NOT NULL,
    endpoint     TEXT NOT NULL,
    vuln_class   TEXT NOT NULL,
    last_tested  TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    outcome      TEXT,
    PRIMARY KEY (target, endpoint, vuln_class)
);

CREATE INDEX IF NOT EXISTS idx_endpoints_target ON endpoints(target);

CREATE TABLE IF NOT EXISTS findings (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    target        TEXT NOT NULL,
    finding_hash  TEXT UNIQUE NOT NULL,
    severity      TEXT,
    vuln_type     TEXT,
    location      TEXT,
    description   TEXT,
    evidence      TEXT,
    validated     INTEGER DEFAULT 0,
    confirmed     INTEGER DEFAULT 0,
    created_at    TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_findings_target ON findings(target);

CREATE TABLE IF NOT EXISTS patterns (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    tech_stack      TEXT NOT NULL,
    vuln_class      TEXT NOT NULL,
    success_count   INTEGER DEFAULT 1,
    last_seen       TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(tech_stack, vuln_class)
);

CREATE TABLE IF NOT EXISTS audit (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    target       TEXT,
    action       TEXT,
    url          TEXT,
    method       TEXT,
    status       INTEGER,
    in_scope     INTEGER,
    timestamp    TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_audit_target ON audit(target);
CREATE INDEX IF NOT EXISTS idx_audit_ts     ON audit(timestamp);

-- Intuition journal — "weird but not yet exploitable" observations
CREATE TABLE IF NOT EXISTS journal (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    target        TEXT NOT NULL,
    observation   TEXT NOT NULL,
    where_seen    TEXT,
    follow_up     TEXT,
    priority      INTEGER DEFAULT 3,
    investigated  INTEGER DEFAULT 0,
    created_at    TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_journal_target ON journal(target);
"""


def _hash_finding(target: str, vuln_type: str, location: str) -> str:
    """Stable identity hash so re-runs don't double-record the same bug."""
    raw = f"{target}|{(vuln_type or '').strip().lower()}|{(location or '').strip().lower()}"
    return hashlib.sha256(raw.encode()).hexdigest()[:16]


def _normalize_endpoint(url: str) -> str:
    """Strip query strings and trailing slashes so /a?x=1 and /a?x=2 dedupe."""
    if not url:
        return ""
    url = url.split("?", 1)[0].rstrip("/")
    # Replace numeric ID segments with {id} for endpoint-level dedup
    url = re.sub(r"/\d{1,10}(?=/|$)", "/{id}", url)
    return url.lower()


class HuntMemory:
    def __init__(self, db_path: str = _DEFAULT_DB):
        self.db_path = db_path
        os.makedirs(os.path.dirname(db_path), exist_ok=True)
        self._init_schema()

    def _init_schema(self) -> None:
        with self._conn() as cx:
            cx.executescript(SCHEMA)
            cx.execute("PRAGMA journal_mode=WAL;")
            cx.execute("PRAGMA busy_timeout=5000;")

    @contextmanager
    def _conn(self):
        with _LOCK:
            cx = sqlite3.connect(self.db_path, timeout=10)
            cx.row_factory = sqlite3.Row
            try:
                yield cx
                cx.commit()
            finally:
                cx.close()

    # ── Targets ────────────────────────────────────────────────────────────
    def open_run(self, target: str) -> None:
        with self._conn() as cx:
            cx.execute(
                "INSERT INTO targets(target,first_hunted,last_hunted,total_runs) "
                "VALUES(?,CURRENT_TIMESTAMP,CURRENT_TIMESTAMP,1) "
                "ON CONFLICT(target) DO UPDATE SET "
                "  last_hunted=CURRENT_TIMESTAMP, "
                "  total_runs=total_runs+1",
                (target,),
            )

    def target_summary(self, target: str) -> dict:
        with self._conn() as cx:
            row = cx.execute("SELECT * FROM targets WHERE target=?", (target,)).fetchone()
            if not row:
                return {}
            findings_count = cx.execute(
                "SELECT COUNT(*) as c FROM findings WHERE target=?", (target,)
            ).fetchone()["c"]
            tested_count = cx.execute(
                "SELECT COUNT(*) as c FROM endpoints WHERE target=?", (target,)
            ).fetchone()["c"]
            return {
                "target": row["target"],
                "first_hunted": row["first_hunted"],
                "last_hunted": row["last_hunted"],
                "total_runs": row["total_runs"],
                "findings_count": findings_count,
                "endpoints_tested": tested_count,
            }

    # ── Endpoint tracking ──────────────────────────────────────────────────
    def was_tested(self, target: str, endpoint: str, vuln_class: str,
                   max_age_days: int = 7) -> bool:
        ep = _normalize_endpoint(endpoint)
        cutoff = (datetime.utcnow() - timedelta(days=max_age_days)).isoformat(" ")
        with self._conn() as cx:
            row = cx.execute(
                "SELECT last_tested FROM endpoints "
                "WHERE target=? AND endpoint=? AND vuln_class=? AND last_tested>?",
                (target, ep, vuln_class.lower(), cutoff),
            ).fetchone()
        return row is not None

    def record_test(self, target: str, endpoint: str, vuln_class: str,
                    outcome: str = "tested") -> None:
        ep = _normalize_endpoint(endpoint)
        with self._conn() as cx:
            cx.execute(
                "INSERT INTO endpoints(target,endpoint,vuln_class,last_tested,outcome) "
                "VALUES(?,?,?,CURRENT_TIMESTAMP,?) "
                "ON CONFLICT(target,endpoint,vuln_class) DO UPDATE SET "
                "  last_tested=CURRENT_TIMESTAMP, outcome=excluded.outcome",
                (target, ep, vuln_class.lower(), outcome),
            )

    def tested_endpoints(self, target: str) -> list[dict]:
        with self._conn() as cx:
            rows = cx.execute(
                "SELECT endpoint,vuln_class,last_tested,outcome FROM endpoints "
                "WHERE target=? ORDER BY last_tested DESC",
                (target,),
            ).fetchall()
        return [dict(r) for r in rows]

    # ── Findings ───────────────────────────────────────────────────────────
    def is_duplicate(self, target: str, vuln_type: str, location: str) -> bool:
        h = _hash_finding(target, vuln_type, location)
        with self._conn() as cx:
            row = cx.execute(
                "SELECT 1 FROM findings WHERE finding_hash=?", (h,)
            ).fetchone()
        return row is not None

    def record_finding(self, target: str, finding: dict) -> int | None:
        h = _hash_finding(target, finding.get("vuln_type", ""), finding.get("location", ""))
        with self._conn() as cx:
            try:
                cur = cx.execute(
                    "INSERT INTO findings(target,finding_hash,severity,vuln_type,location,"
                    "description,evidence,validated,confirmed,created_at) "
                    "VALUES(?,?,?,?,?,?,?,?,?,CURRENT_TIMESTAMP)",
                    (
                        target, h,
                        finding.get("severity", "INFO"),
                        finding.get("vuln_type", ""),
                        finding.get("location", ""),
                        (finding.get("description", "") or "")[:4000],
                        (finding.get("evidence", "") or "")[:6000],
                        int(bool(finding.get("validated"))),
                        int(bool(finding.get("confirmed"))),
                    ),
                )
                cx.execute(
                    "UPDATE targets SET total_findings=total_findings+1 WHERE target=?",
                    (target,),
                )
                return cur.lastrowid
            except sqlite3.IntegrityError:
                return None  # duplicate

    def mark_validated(self, finding_id: int, validated: bool, confirmed: bool) -> None:
        with self._conn() as cx:
            cx.execute(
                "UPDATE findings SET validated=?,confirmed=? WHERE id=?",
                (int(bool(validated)), int(bool(confirmed)), finding_id),
            )

    def recent_findings(self, target: str, limit: int = 20) -> list[dict]:
        with self._conn() as cx:
            rows = cx.execute(
                "SELECT * FROM findings WHERE target=? ORDER BY created_at DESC LIMIT ?",
                (target, limit),
            ).fetchall()
        return [dict(r) for r in rows]

    # ── Cross-target patterns ──────────────────────────────────────────────
    def record_pattern(self, tech_stack: str, vuln_class: str) -> None:
        with self._conn() as cx:
            cx.execute(
                "INSERT INTO patterns(tech_stack,vuln_class,success_count,last_seen) "
                "VALUES(?,?,1,CURRENT_TIMESTAMP) "
                "ON CONFLICT(tech_stack,vuln_class) DO UPDATE SET "
                "  success_count=success_count+1, last_seen=CURRENT_TIMESTAMP",
                ((tech_stack or "").lower(), (vuln_class or "").lower()),
            )

    def patterns_for(self, tech_stack: str, limit: int = 10) -> list[dict]:
        with self._conn() as cx:
            rows = cx.execute(
                "SELECT vuln_class,success_count,last_seen FROM patterns "
                "WHERE tech_stack=? ORDER BY success_count DESC LIMIT ?",
                ((tech_stack or "").lower(), limit),
            ).fetchall()
        return [dict(r) for r in rows]

    # ── Audit log (forensic record of every request) ───────────────────────
    def audit_log(self, target: str, action: str, url: str, method: str = "",
                  status: int = 0, in_scope: bool = True) -> None:
        with self._conn() as cx:
            cx.execute(
                "INSERT INTO audit(target,action,url,method,status,in_scope,timestamp) "
                "VALUES(?,?,?,?,?,?,CURRENT_TIMESTAMP)",
                (target, action, url[:500], method, int(status or 0), int(bool(in_scope))),
            )

    def audit_tail(self, target: str, limit: int = 50) -> list[dict]:
        with self._conn() as cx:
            rows = cx.execute(
                "SELECT * FROM audit WHERE target=? ORDER BY id DESC LIMIT ?",
                (target, limit),
            ).fetchall()
        return [dict(r) for r in rows]

    # ── Intuition journal ──────────────────────────────────────────────────
    def log_intuition(self, target: str, observation: str, where_seen: str = "",
                      follow_up: str = "", priority: int = 3) -> int | None:
        with self._conn() as cx:
            cur = cx.execute(
                "INSERT INTO journal(target,observation,where_seen,follow_up,priority,"
                "investigated,created_at) VALUES(?,?,?,?,?,0,CURRENT_TIMESTAMP)",
                (target, observation[:1000], where_seen[:300], follow_up[:500],
                 max(1, min(5, priority))),
            )
            return cur.lastrowid

    def open_intuitions(self, target: str, limit: int = 20) -> list[dict]:
        with self._conn() as cx:
            rows = cx.execute(
                "SELECT * FROM journal WHERE target=? AND investigated=0 "
                "ORDER BY priority DESC, created_at DESC LIMIT ?",
                (target, limit),
            ).fetchall()
        return [dict(r) for r in rows]

    def mark_intuition_done(self, journal_id: int) -> None:
        with self._conn() as cx:
            cx.execute("UPDATE journal SET investigated=1 WHERE id=?", (journal_id,))

    # ── Briefing helpers (used by AI prompt injection) ─────────────────────
    def build_priors_briefing(self, target: str) -> str:
        """Compact summary of prior knowledge about this target. Used in system prompt."""
        summary = self.target_summary(target)
        if not summary:
            return "## PRIOR KNOWLEDGE\n\nNo prior hunts on this target."
        recent = self.recent_findings(target, limit=10)
        tested = self.tested_endpoints(target)[:30]
        lines = [
            "## PRIOR KNOWLEDGE",
            f"- Target: {target}",
            f"- First hunted: {summary['first_hunted']}",
            f"- Total runs: {summary['total_runs']}",
            f"- Findings on file: {summary['findings_count']}",
            f"- Endpoints already tested: {summary['endpoints_tested']}",
        ]
        if recent:
            lines.append("\n### Recently confirmed findings (skip duplicates):")
            for f in recent[:8]:
                lines.append(f"  - [{f['severity']}] {f['vuln_type']} @ {f['location']}")
        if tested:
            lines.append("\n### Already-tested endpoints (do not retest within 7 days):")
            seen = set()
            for e in tested[:25]:
                key = (e['endpoint'], e['vuln_class'])
                if key in seen: continue
                seen.add(key)
                lines.append(f"  - {e['vuln_class']} on {e['endpoint']}")
        intuitions = self.open_intuitions(target, limit=10)
        if intuitions:
            lines.append("\n### Open intuitions (weird-but-unconfirmed leads — "
                         "INVESTIGATE THESE FIRST):")
            for i in intuitions:
                lines.append(f"  - [P{i['priority']}] {i['observation'][:140]}"
                             + (f"  →  follow_up: {i['follow_up'][:100]}" if i['follow_up'] else ""))
        return "\n".join(lines)

    # ── Maintenance ────────────────────────────────────────────────────────
    def vacuum(self) -> None:
        with self._conn() as cx:
            cx.execute("VACUUM")

    def stats(self) -> dict:
        with self._conn() as cx:
            return {
                "targets":   cx.execute("SELECT COUNT(*) as c FROM targets").fetchone()["c"],
                "endpoints": cx.execute("SELECT COUNT(*) as c FROM endpoints").fetchone()["c"],
                "findings":  cx.execute("SELECT COUNT(*) as c FROM findings").fetchone()["c"],
                "patterns":  cx.execute("SELECT COUNT(*) as c FROM patterns").fetchone()["c"],
                "audit":     cx.execute("SELECT COUNT(*) as c FROM audit").fetchone()["c"],
                "db_path":   self.db_path,
                "db_size_mb": round(os.path.getsize(self.db_path) / 1_000_000, 2)
                              if os.path.isfile(self.db_path) else 0,
            }


# Module-level singleton for convenience
_singleton: HuntMemory | None = None


def get_memory(db_path: str | None = None) -> HuntMemory:
    global _singleton
    if _singleton is None or (db_path and db_path != _singleton.db_path):
        _singleton = HuntMemory(db_path or _DEFAULT_DB)
    return _singleton
