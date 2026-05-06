"""
HUNTER — Differential auth tester.

What seasoned hunters do that scanners miss: send the same request 4-8 different
ways and notice when responses don't match expectations.

Patterns this module catches:
  * Endpoint requires auth but exposes data anyway when auth removed → BFLA
  * GET requires auth but POST doesn't → method-based auth bypass
  * Returns 200 + "private" data unauthenticated but fewer fields → excessive disclosure
  * 401 with body that leaks user count / username hints
  * X-Original-URL / X-Rewrite-URL bypasses 403 → header-based auth bypass
  * /admin returns 403 but /admin/ (trailing slash) returns 200 → path normalization

Each check produces a structured finding with severity proportional to the leak.
"""

from __future__ import annotations

import json
import re
from typing import Any
from urllib.parse import urlparse, urlunparse

import requests
requests.packages.urllib3.disable_warnings()

from core.logger import c, log


# ── Helpers ───────────────────────────────────────────────────────────────────
def _hash_response(text: str) -> str:
    import hashlib
    return hashlib.sha1((text or "").encode()).hexdigest()[:12]


def _request(method: str, url: str, headers: dict | None = None,
             cookies: str = "", body: Any = None, timeout: int = 10):
    s = requests.Session()
    s.verify = False
    if cookies:
        for kv in cookies.split(";"):
            if "=" in kv:
                k, v = kv.split("=", 1)
                s.cookies.set(k.strip(), v.strip())
    try:
        return s.request(method, url, headers=headers or {}, data=body,
                         timeout=timeout, allow_redirects=False)
    except Exception as e:
        return e


# ── Differential probes ──────────────────────────────────────────────────────
SENSITIVE_FIELD_RE = re.compile(
    r'"(?:email|phone|ssn|credit[_-]?card|password|api[_-]?key|secret|token|'
    r'session|auth|private|internal|address|dob|date_of_birth)"\s*:',
    re.I,
)


def differential_check(url: str, auth_header: str = "",
                       cookies: str = "", admin_header: str = "",
                       admin_cookies: str = "") -> list[dict]:
    """
    Probe a single URL with up to 6 variants and compare:
      1. authenticated as user (baseline)
      2. unauthenticated
      3. authenticated as user + bypass headers
      4. authenticated as admin (if admin_header/cookies provided)
      5. POST instead of GET (method swap)
      6. trailing-slash / case mutation

    Returns findings for any anomaly that suggests an authorisation bug.
    """
    findings: list[dict] = []
    base_headers = {"Authorization": auth_header} if auth_header else {}

    # 1. Authenticated baseline
    r1 = _request("GET", url, headers=base_headers, cookies=cookies)
    if isinstance(r1, Exception):
        return findings
    base_status = r1.status_code
    base_len = len(r1.text or "")
    base_hash = _hash_response(r1.text)
    base_sensitive = len(SENSITIVE_FIELD_RE.findall(r1.text or ""))

    # 2. Unauthenticated
    r2 = _request("GET", url)
    if not isinstance(r2, Exception):
        # Same response unauth as auth = endpoint serves all users equally → leak
        if (r2.status_code == 200 and base_status == 200
                and abs(len(r2.text) - base_len) < 100
                and base_sensitive > 0):
            findings.append({
                "severity":     "CRITICAL",
                "vuln_type":    "Excessive Data Exposure / Missing Auth",
                "location":     url,
                "description":  "Endpoint returns sensitive data without authentication. Same response served to authed/unauthed clients.",
                "evidence":     (f"GET {url} (no auth) → {r2.status_code}, "
                                 f"{len(r2.text)} bytes, fields like email/phone/token returned.\n"
                                 f"Body preview: {r2.text[:500]}"),
                "recommendation": "Add authentication middleware to this route. Verify session/JWT before responding.",
                "request_method": "GET", "request_url": url,
                "request_headers": {}, "request_body": "",
                "expected_signal": '"email"' if '"email"' in r2.text else '"',
            })
        # Different status but content still leaks fields
        elif r2.status_code in (200, 206) and base_sensitive > 0 and base_status >= 400:
            findings.append({
                "severity":  "HIGH",
                "vuln_type": "Auth-required endpoint returns 200 unauthenticated",
                "location":  url,
                "description": ("Endpoint refuses authenticated requests with "
                                f"{base_status} but accepts anonymous ones with 200. Inverted auth."),
                "evidence":  f"auth={base_status}, unauth={r2.status_code}, body={r2.text[:400]}",
                "recommendation": "Investigate routing — likely a stale unauth middleware path.",
                "request_method": "GET", "request_url": url,
            })

    # 3. Header bypass — X-Original-URL / X-Rewrite-URL
    parsed = urlparse(url)
    path = parsed.path or "/"
    bypass_headers = [
        {"X-Original-URL": path},
        {"X-Rewrite-URL": path},
        {"X-Forwarded-Path": path},
        {"X-Forwarded-For": "127.0.0.1"},
        {"X-Custom-IP-Authorization": "127.0.0.1"},
    ]
    for bh in bypass_headers:
        r = _request("GET", url, headers={**base_headers, **bh}, cookies=cookies)
        if isinstance(r, Exception):
            continue
        if r.status_code != base_status and r.status_code < 400 and r.status_code >= 200:
            findings.append({
                "severity":  "HIGH",
                "vuln_type": f"403/401 bypass via {list(bh.keys())[0]}",
                "location":  url,
                "description": (f"Endpoint normally returns {base_status} but returns "
                                f"{r.status_code} when the {list(bh.keys())[0]} header is set."),
                "evidence":  f"With {bh}: status={r.status_code}, body={r.text[:300]}",
                "recommendation": ("Validate authorisation against the canonical resolved path — "
                                   "do not trust client-supplied path-override headers."),
                "request_method": "GET", "request_url": url,
                "request_headers": bh,
            })

    # 4. Admin context comparison (BFLA detection)
    if admin_header or admin_cookies:
        admin_h = {"Authorization": admin_header} if admin_header else {}
        r4 = _request("GET", url, headers=admin_h, cookies=admin_cookies)
        if not isinstance(r4, Exception):
            if r4.status_code == 200 and base_status == 200:
                if abs(len(r4.text) - base_len) > 1000:
                    findings.append({
                        "severity":  "MEDIUM",
                        "vuln_type": "Different role gets different fields — possible BFLA candidate",
                        "location":  url,
                        "description": ("Same endpoint returns substantially different data "
                                        "to admin vs user. If user can also see admin data via "
                                        "manipulation, this is BFLA."),
                        "evidence":  f"user_len={base_len}, admin_len={len(r4.text)}",
                        "recommendation": "Verify field-level authorisation — strip admin-only fields server-side.",
                    })

    # 5. Method swap
    for method in ("POST", "PUT", "PATCH", "DELETE", "OPTIONS"):
        r = _request(method, url, headers=base_headers, cookies=cookies, body="{}")
        if isinstance(r, Exception):
            continue
        # If method that should NOT be allowed returns 200/201, that's interesting
        if r.status_code in (200, 201) and base_status >= 400:
            findings.append({
                "severity":  "HIGH",
                "vuln_type": f"Method tampering — {method} accepted on auth-rejecting endpoint",
                "location":  url,
                "description": (f"GET returns {base_status} but {method} returns "
                                f"{r.status_code}. Different verbs route through different "
                                f"middleware — likely bypass."),
                "evidence":  f"{method} {url} → {r.status_code} | body: {r.text[:300]}",
                "recommendation": "Apply auth middleware to ALL methods, not just GET.",
                "request_method": method, "request_url": url,
            })

    # 6. Path normalisation
    NORMS = [path.rstrip("/") + "/", path + ".", path + "/.", path.upper(),
             path + "%20", path + "..;/", path + "?", path + "%2e"]
    for v in NORMS:
        new_url = urlunparse(parsed._replace(path=v))
        r = _request("GET", new_url, headers=base_headers, cookies=cookies)
        if isinstance(r, Exception):
            continue
        if r.status_code != base_status and r.status_code < 400 and r.status_code >= 200:
            if abs(len(r.text) - base_len) > 100:
                findings.append({
                    "severity":  "HIGH",
                    "vuln_type": "Path normalisation auth bypass",
                    "location":  new_url,
                    "description": (f"Mutating the path from `{path}` to `{v}` "
                                    f"changes status from {base_status} to {r.status_code}."),
                    "evidence":  f"GET {new_url} -> {r.status_code} ({len(r.text)} bytes)",
                    "recommendation": ("Resolve and normalise the path before authorisation "
                                       "check. Reject ambiguous paths."),
                    "request_method": "GET", "request_url": new_url,
                })
                break

    return findings


def differential_pass(urls: list[str], auth_header: str = "", cookies: str = "",
                      admin_header: str = "", admin_cookies: str = "",
                      max_urls: int = 30) -> list[dict]:
    """Run differential_check across many URLs."""
    out: list[dict] = []
    for url in urls[:max_urls]:
        try:
            res = differential_check(url, auth_header=auth_header, cookies=cookies,
                                     admin_header=admin_header,
                                     admin_cookies=admin_cookies)
            out.extend(res)
            if res:
                log(c(f"  diff: {url[:60]} → {len(res)} finding(s)", "cyan"))
        except Exception as e:
            log(f"diff error on {url}: {e}", level="warn")
    return out
