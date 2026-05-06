"""
HUNTER — Pattern miner.

Reads your hunt-memory SQLite DB and answers questions like:
  - Which vuln classes do I find most?
  - Which tech stacks consistently produce paying bugs for me?
  - For a brand-new target, what should I focus on first?
  - Which hunting hours/days have my best success rate?

The point: improve YOU over time. Your tool gets sharper as you hunt.
"""

from __future__ import annotations

import sqlite3
from collections import Counter, defaultdict
from datetime import datetime
from typing import Any

from core.memory import get_memory
from core.logger import c, log


def _conn():
    mem = get_memory()
    cx = sqlite3.connect(mem.db_path, timeout=10)
    cx.row_factory = sqlite3.Row
    return cx


def overall_summary() -> dict:
    with _conn() as cx:
        targets   = cx.execute("SELECT COUNT(*) c FROM targets").fetchone()["c"]
        runs      = cx.execute("SELECT SUM(total_runs) c FROM targets").fetchone()["c"] or 0
        findings  = cx.execute("SELECT COUNT(*) c FROM findings").fetchone()["c"]
        confirmed = cx.execute("SELECT COUNT(*) c FROM findings WHERE confirmed=1").fetchone()["c"]
        validated = cx.execute("SELECT COUNT(*) c FROM findings WHERE validated=1").fetchone()["c"]
        endpoints = cx.execute("SELECT COUNT(*) c FROM endpoints").fetchone()["c"]
        intuitions= cx.execute("SELECT COUNT(*) c FROM journal").fetchone()["c"]
        intuitions_open = cx.execute("SELECT COUNT(*) c FROM journal WHERE investigated=0").fetchone()["c"]

        # Severity breakdown
        sev_rows = cx.execute(
            "SELECT severity, COUNT(*) as c FROM findings GROUP BY severity ORDER BY c DESC"
        ).fetchall()
        sev = {r["severity"]: r["c"] for r in sev_rows}

        # Vuln class breakdown
        vt_rows = cx.execute(
            "SELECT vuln_type, COUNT(*) as c FROM findings GROUP BY vuln_type ORDER BY c DESC LIMIT 15"
        ).fetchall()
        top_classes = [(r["vuln_type"], r["c"]) for r in vt_rows]

    return {
        "targets":         targets,
        "total_runs":      runs,
        "endpoints_tested": endpoints,
        "findings":        findings,
        "validated":       validated,
        "confirmed":       confirmed,
        "intuitions":      intuitions,
        "intuitions_open": intuitions_open,
        "severity_distribution": sev,
        "top_vuln_classes":     top_classes,
    }


def top_targets_by_findings(limit: int = 10) -> list[dict]:
    with _conn() as cx:
        rows = cx.execute(
            "SELECT target, COUNT(*) c, "
            "SUM(CASE WHEN severity IN ('CRITICAL','HIGH') THEN 1 ELSE 0 END) high_or_crit "
            "FROM findings GROUP BY target ORDER BY c DESC LIMIT ?",
            (limit,),
        ).fetchall()
    return [dict(r) for r in rows]


def class_distribution_by_target(target: str) -> list[tuple[str, int]]:
    with _conn() as cx:
        rows = cx.execute(
            "SELECT vuln_type, COUNT(*) c FROM findings WHERE target=? "
            "GROUP BY vuln_type ORDER BY c DESC",
            (target,),
        ).fetchall()
    return [(r["vuln_type"], r["c"]) for r in rows]


def best_classes_for_user() -> list[dict]:
    """Which vuln classes give YOU the highest confirmed-finding rate?"""
    with _conn() as cx:
        rows = cx.execute(
            "SELECT vuln_type, "
            "       COUNT(*) total, "
            "       SUM(confirmed) confirmed_count, "
            "       SUM(CASE WHEN severity IN ('CRITICAL','HIGH') THEN 1 ELSE 0 END) high_count "
            "FROM findings GROUP BY vuln_type ORDER BY confirmed_count DESC LIMIT 20"
        ).fetchall()
    out = []
    for r in rows:
        confirmation_rate = (r["confirmed_count"] or 0) / max(r["total"], 1)
        out.append({
            "vuln_type":         r["vuln_type"],
            "total_attempts":    r["total"],
            "confirmed_count":   r["confirmed_count"] or 0,
            "high_or_crit_count": r["high_count"] or 0,
            "confirmation_rate": round(confirmation_rate, 2),
        })
    return out


def open_intuitions_across_targets(limit: int = 25) -> list[dict]:
    with _conn() as cx:
        rows = cx.execute(
            "SELECT target, observation, follow_up, priority, created_at "
            "FROM journal WHERE investigated=0 "
            "ORDER BY priority DESC, created_at DESC LIMIT ?",
            (limit,),
        ).fetchall()
    return [dict(r) for r in rows]


def recommend_focus_for(target: str) -> dict:
    """Given a new target, recommend hunt focus based on YOUR best classes + program priors."""
    user_best = best_classes_for_user()
    if not user_best:
        return {
            "target": target,
            "recommendation": "Cold-start. Run --no-ai --intel --js-analyze first to build memory.",
            "suggested_focus": [],
        }

    # Prioritize classes you've confirmed before
    suggested = [u for u in user_best if u["confirmed_count"] > 0][:5]
    return {
        "target": target,
        "based_on": f"{len(user_best)} classes seen across your hunt history",
        "suggested_focus": [
            {"class": s["vuln_type"], "your_confirm_rate": s["confirmation_rate"],
             "rationale": f"You've confirmed this {s['confirmed_count']}× before"}
            for s in suggested
        ],
        "next_command_template":
            f"python hunter.py <URL> -p api --focus <class> --feature <area> --max-cost 2.00",
    }


def print_dashboard() -> None:
    """Pretty-print full memory dashboard to terminal."""
    summary = overall_summary()
    print(c("══════ HUNTER MEMORY DASHBOARD ══════", "magenta"))
    print(f"Targets hunted:    {summary['targets']}")
    print(f"Total runs:        {summary['total_runs']}")
    print(f"Endpoints tested:  {summary['endpoints_tested']}")
    print(f"Findings on file:  {summary['findings']} "
          f"({summary['confirmed']} confirmed, {summary['validated']} validated)")
    print(f"Open intuitions:   {summary['intuitions_open']} (of {summary['intuitions']} total)")
    print()
    if summary["severity_distribution"]:
        print(c("── Severity distribution ──", "cyan"))
        for sev, count in summary["severity_distribution"].items():
            colour = {"CRITICAL":"red","HIGH":"yellow","MEDIUM":"cyan",
                      "LOW":"white","INFO":"dim"}.get(sev, "white")
            print(f"  {c(sev.ljust(10), colour)} {count}")
        print()
    if summary["top_vuln_classes"]:
        print(c("── Top vuln classes (your specialty?) ──", "cyan"))
        for vt, c_ in summary["top_vuln_classes"][:10]:
            print(f"  {vt[:50]:.<52} {c_:>4}")
        print()

    best = best_classes_for_user()
    confirmed_only = [b for b in best if b["confirmed_count"] > 0]
    if confirmed_only:
        print(c("── Classes you actually CONFIRM most ──", "green"))
        for b in confirmed_only[:8]:
            print(f"  {b['vuln_type'][:40]:.<42} "
                  f"{b['confirmed_count']}/{b['total_attempts']} "
                  f"({b['confirmation_rate']*100:.0f}%) "
                  f"high+crit:{b['high_or_crit_count']}")
        print()

    targets = top_targets_by_findings(5)
    if targets:
        print(c("── Top targets by finding count ──", "cyan"))
        for t in targets:
            print(f"  {t['target'][:50]:.<52} {t['c']:>4} "
                  f"(H+C:{t['high_or_crit']})")
        print()

    intus = open_intuitions_across_targets(8)
    if intus:
        print(c("── Open intuitions worth chasing ──", "yellow"))
        for i in intus:
            ts = (i.get("created_at") or "")[:16]
            print(f"  P{i['priority']} [{ts}] {i['target'][:30]:<32} {i['observation'][:80]}")


if __name__ == "__main__":
    print_dashboard()
