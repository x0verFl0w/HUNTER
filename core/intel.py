"""
HUNTER — Intel engine.

Pre-hunt context gathering:
  * HackerOne Hacktivity disclosed reports for the program (public scrape)
  * NVD / GitHub Advisory CVEs for detected tech stack
  * Wayback Machine new-endpoint diff (newly published URLs)

Output: a markdown briefing block injected into the Phase-2 system prompt.

All requests are best-effort — a network failure never stops the hunt.
"""

from __future__ import annotations

import json
import os
import re
import urllib.parse
import urllib.request
from datetime import datetime, timedelta
from typing import Any

from core.logger import c, log

_TIMEOUT = 12
_UA = "Mozilla/5.0 (HUNTER bug-bounty-toolkit)"
_CACHE_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                          "hunter_output", ".intel_cache")
_CACHE_TTL_HOURS = 6


def _cache_path(key: str) -> str:
    safe = re.sub(r"[^a-zA-Z0-9_.-]", "_", key)[:120]
    os.makedirs(_CACHE_DIR, exist_ok=True)
    return os.path.join(_CACHE_DIR, f"{safe}.json")


def _cache_get(key: str) -> Any | None:
    p = _cache_path(key)
    if not os.path.isfile(p):
        return None
    try:
        age = datetime.now() - datetime.fromtimestamp(os.path.getmtime(p))
        if age > timedelta(hours=_CACHE_TTL_HOURS):
            return None
        with open(p, "r", encoding="utf-8") as fh:
            return json.load(fh)
    except Exception:
        return None


def _cache_put(key: str, val: Any) -> None:
    try:
        with open(_cache_path(key), "w", encoding="utf-8") as fh:
            json.dump(val, fh)
    except Exception:
        pass


def _http_get(url: str, headers: dict | None = None, timeout: int = _TIMEOUT) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": _UA, **(headers or {})})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.read().decode("utf-8", errors="replace")
    except Exception as exc:
        log(f"intel: http_get {url[:80]} failed: {exc}", level="warn")
        return ""


# ── HackerOne Hacktivity ──────────────────────────────────────────────────────

_H1_GRAPHQL = "https://hackerone.com/graphql"

_H1_QUERY = """
query Hacktivity($handle: String, $first: Int) {
  hacktivity_items(
    queryString: $handle,
    first: $first,
    orderBy: { field: popular, direction: DESC }
  ) {
    edges {
      node {
        ... on HacktivityDocument {
          databaseId
          url
          report {
            title
            severity_rating
            disclosed_at
            substate
            vulnerability_information
          }
          team { handle name }
        }
      }
    }
  }
}
"""


def fetch_h1_disclosed(program_handle: str, limit: int = 15) -> list[dict]:
    """
    Fetch publicly disclosed reports for a HackerOne program.
    program_handle: short handle (e.g. 'shopify', 'gitlab') OR free-text query.
    """
    if not program_handle:
        return []
    cached = _cache_get(f"h1_{program_handle}_{limit}")
    if cached is not None:
        return cached

    payload = json.dumps({
        "query": _H1_QUERY,
        "variables": {"handle": program_handle, "first": limit},
    }).encode()
    try:
        req = urllib.request.Request(
            _H1_GRAPHQL,
            data=payload,
            headers={"Content-Type": "application/json", "User-Agent": _UA},
        )
        with urllib.request.urlopen(req, timeout=_TIMEOUT) as r:
            data = json.loads(r.read().decode("utf-8", errors="replace"))
    except Exception as exc:
        log(f"intel: h1 query failed: {exc}", level="warn")
        return []

    out: list[dict] = []
    edges = (((data or {}).get("data") or {}).get("hacktivity_items") or {}).get("edges") or []
    for e in edges:
        n = e.get("node", {}) or {}
        rep = n.get("report") or {}
        team = n.get("team") or {}
        if not rep:
            continue
        out.append({
            "id":         n.get("databaseId"),
            "url":        n.get("url"),
            "team":       team.get("handle"),
            "title":      rep.get("title"),
            "severity":   rep.get("severity_rating"),
            "disclosed":  rep.get("disclosed_at"),
            "substate":   rep.get("substate"),
            "info":       (rep.get("vulnerability_information") or "")[:1500],
        })
    _cache_put(f"h1_{program_handle}_{limit}", out)
    return out


# ── NVD / GitHub Advisory CVEs ────────────────────────────────────────────────

def fetch_cves_for_keyword(keyword: str, limit: int = 10) -> list[dict]:
    """
    Query NVD CVE 2.0 API for CVEs matching a keyword (e.g. 'apache struts',
    'gitlab', 'wordpress redux'). No API key required for low-volume use.
    """
    if not keyword:
        return []
    cached = _cache_get(f"cve_{keyword}_{limit}")
    if cached is not None:
        return cached

    url = ("https://services.nvd.nist.gov/rest/json/cves/2.0?"
           f"keywordSearch={urllib.parse.quote(keyword)}"
           f"&resultsPerPage={limit}&startIndex=0")
    raw = _http_get(url, timeout=15)
    if not raw:
        return []
    try:
        data = json.loads(raw)
    except Exception:
        return []

    out: list[dict] = []
    for v in data.get("vulnerabilities", [])[:limit]:
        c_node = v.get("cve") or {}
        descs = c_node.get("descriptions") or []
        desc = next((d.get("value") for d in descs if d.get("lang") == "en"), "")
        metrics = c_node.get("metrics") or {}
        cvss = ""
        for k in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            if k in metrics and metrics[k]:
                m = metrics[k][0].get("cvssData") or {}
                cvss = f"{m.get('baseScore','?')} {m.get('baseSeverity','')}"
                break
        out.append({
            "cve":      c_node.get("id"),
            "cvss":     cvss,
            "published": c_node.get("published"),
            "desc":     (desc or "")[:600],
        })
    _cache_put(f"cve_{keyword}_{limit}", out)
    return out


# ── Wayback Machine new-endpoint diff ────────────────────────────────────────

def fetch_wayback_recent(domain: str, days: int = 30, limit: int = 200) -> list[str]:
    """
    Pull URLs from the Wayback Machine that first appeared in the last `days`.
    These are HIGH PRIORITY targets per Rule 12 (new = unreviewed).
    """
    if not domain:
        return []
    since = (datetime.utcnow() - timedelta(days=days)).strftime("%Y%m%d")
    cached = _cache_get(f"wb_{domain}_{since}_{limit}")
    if cached is not None:
        return cached

    url = ("http://web.archive.org/cdx/search/cdx?"
           f"url={urllib.parse.quote(domain)}/*&output=json"
           f"&from={since}&fl=original&collapse=urlkey&limit={limit}")
    raw = _http_get(url, timeout=20)
    if not raw:
        return []
    try:
        rows = json.loads(raw)
    except Exception:
        return []
    if not isinstance(rows, list) or len(rows) < 2:
        return []
    urls = [row[0] for row in rows[1:] if row]
    _cache_put(f"wb_{domain}_{since}_{limit}", urls)
    return urls


# ── Briefing builder ──────────────────────────────────────────────────────────

def build_intel_briefing(
    target: str,
    program: str = "",
    tech_keywords: list[str] | None = None,
    domain: str = "",
    h1_handle: str = "",
    max_h1: int = 10,
    max_cves: int = 8,
    max_wayback: int = 30,
) -> str:
    """
    Build a markdown briefing for prompt injection.
    Network failures degrade gracefully — sections that fail are simply omitted.
    """
    parts: list[str] = ["## INTEL BRIEFING"]

    if h1_handle or program:
        handle = h1_handle or _guess_h1_handle(program)
        if handle:
            disclosed = fetch_h1_disclosed(handle, limit=max_h1)
            if disclosed:
                parts.append(f"### Recently disclosed reports for `{handle}` "
                             f"({len(disclosed)} items)")
                parts.append(
                    "Hunt within these classes — the developer has been making these "
                    "mistakes historically.")
                for r in disclosed:
                    sev = (r.get("severity") or "").upper() or "?"
                    parts.append(f"  - [{sev}] {r.get('title','(no title)')}  ({r.get('url','')})")

    for kw in (tech_keywords or [])[:4]:
        cves = fetch_cves_for_keyword(kw, limit=max_cves)
        if cves:
            parts.append(f"### Recent CVEs for `{kw}`")
            for v in cves[:max_cves]:
                parts.append(f"  - {v['cve']} (CVSS {v['cvss']}) — {v['desc'][:160]}")

    if domain:
        new_urls = fetch_wayback_recent(domain, days=30, limit=max_wayback)
        if new_urls:
            parts.append(f"### Newly indexed URLs for `{domain}` (last 30 days, "
                         f"{len(new_urls)} found) — PRIORITISE THESE (rule 12)")
            for u in new_urls[:max_wayback]:
                parts.append(f"  - {u}")

    if len(parts) == 1:
        return ""  # nothing to inject

    return "\n".join(parts)


def _guess_h1_handle(program: str) -> str:
    if not program:
        return ""
    m = re.search(r"hackerone(?:\s*[-:/])?\s*([a-z0-9_-]{2,40})", program, re.I)
    if m:
        return m.group(1).lower()
    # 'HackerOne — Acme Corp' → 'acme'
    cleaned = re.sub(r"[^a-zA-Z0-9 ]", " ", program)
    parts = [p for p in cleaned.split()
             if p.lower() not in ("hackerone", "h1", "bugcrowd", "bb", "program")]
    return (parts[0].lower() if parts else "")
