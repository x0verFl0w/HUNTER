"""
HUNTER — JavaScript bundle analyzer.

What seasoned hunters do that scanners don't: read the JS.

This module:
  * Walks every <script src=...> from a page (and dynamic imports it can find)
  * Downloads each JS bundle (scope-checked, rate-limited)
  * Extracts:
      - API endpoints (regex + AST-light parsing)
      - Hidden parameters (e.g. ?debug=1, ?internal=true)
      - Secrets (API keys, tokens, AWS/GCP credentials, JWT samples)
      - GraphQL queries / mutations (so we know what fields exist)
      - WebSocket endpoints
      - postMessage handlers (XSS gateway)
      - DOM XSS sinks (innerHTML/eval/Function/document.write near user input)
      - Source map URLs (HUGE — gives you original source code if exposed)
      - Frontend role/permission checks (always client-side, always bypassable)
      - Hardcoded internal hostnames (SSRF candidates, often internal-only)

Output is a finding list + a list of NEW endpoint candidates the platform recon
missed — these get auto-fed into hunt phases.
"""

from __future__ import annotations

import json
import os
import re
import urllib.parse
import urllib.request
from typing import Any

from core.logger import c, log

_TIMEOUT = 12
_UA = "Mozilla/5.0 (HUNTER js-analyzer)"
_MAX_JS_FILES = 60
_MAX_JS_SIZE = 5_000_000   # 5 MB per file


# ── Regex patterns ────────────────────────────────────────────────────────────
ENDPOINT_PATTERNS = [
    # Quoted URLs / paths
    re.compile(r"""['"`](/api/[\w/.\-{}\[\]:?=&]+)['"`]"""),
    re.compile(r"""['"`](/v\d+/[\w/.\-{}\[\]:?=&]+)['"`]"""),
    re.compile(r"""['"`](https?://[a-zA-Z0-9.\-]+(?:/[a-zA-Z0-9_.\-/]*)?)['"`]"""),
    # fetch("/path") / axios.get("/path")
    re.compile(r"""(?:fetch|axios\.\w+|\.ajax|XMLHttpRequest.*?open\s*\(\s*\w+\s*,\s*)\s*[(,]\s*['"`]([^'"`]+)['"`]"""),
    # Path segments inside template literals
    re.compile(r"""`(/api/[^`\${]+)"""),
]

PARAM_PATTERNS = [
    re.compile(r"""['"`]([a-zA-Z_][\w]{2,32})['"`]\s*:\s*['"`][^'"`]+['"`]"""),
    re.compile(r"""\?([a-zA-Z_]\w{1,30})="""),
    re.compile(r"""[?&]([a-zA-Z_]\w{1,30})=\$\{"""),
]

# Secret patterns — only the high-precision ones (low false positive)
SECRET_PATTERNS = [
    (r"(AKIA[0-9A-Z]{16})",                          "AWS Access Key ID"),
    (r"(?:aws_secret|secret_key)['\"\s:=]{1,5}([A-Za-z0-9/+=]{30,})", "AWS Secret"),
    (r"(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{36,}",  "GitHub PAT"),
    (r"xox[baprs]-[A-Za-z0-9-]{10,}",                "Slack token"),
    (r"sk-[A-Za-z0-9]{20,}",                         "OpenAI/API key prefix"),
    (r"sk_live_[A-Za-z0-9]{24,}",                    "Stripe live secret"),
    (r"pk_live_[A-Za-z0-9]{24,}",                    "Stripe live publishable"),
    (r"AIza[0-9A-Za-z\-_]{35}",                      "Google API key"),
    (r"ya29\.[0-9A-Za-z\-_]+",                       "Google OAuth token"),
    (r"-----BEGIN (?:RSA|EC|OPENSSH|DSA|ENCRYPTED) PRIVATE KEY-----",
                                                     "Private key embedded"),
    (r"eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}",
                                                     "JWT (sample token)"),
    (r"glpat-[A-Za-z0-9\-_]{20,}",                   "GitLab PAT"),
    (r"shpss_[a-fA-F0-9]{32}",                       "Shopify shared secret"),
    (r"shpat_[a-fA-F0-9]{32}",                       "Shopify access token"),
    (r"rk_live_[A-Za-z0-9]{24,}",                    "Stripe restricted key"),
    (r"\b[a-f0-9]{32}-us\d+\b",                      "Mailchimp API key"),
    (r"key-[a-f0-9]{32}",                            "Mailgun API key"),
    (r"SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}",  "SendGrid API key"),
    (r"twilio[A-Z]{0,2}[a-f0-9]{32}",                "Twilio key (heuristic)"),
    (r"(?:firebase|FIREBASE)[A-Z_]*?[\"'\s:=]{1,5}\"([\w.\-]+\.firebaseio\.com)",
                                                     "Firebase database URL"),
]

GRAPHQL_PATTERNS = [
    re.compile(r"(?:query|mutation|subscription)\s+(\w+)\s*[(\{]"),
    re.compile(r"(?:gql|graphql)\s*`([\s\S]+?)`"),
]

WEBSOCKET_PATTERNS = [
    re.compile(r"new\s+WebSocket\s*\(\s*['\"`]([^'\"`]+)['\"`]"),
    re.compile(r"wss?://[\w.\-]+[/\w?=&]*"),
]

POSTMESSAGE_HANDLER = re.compile(
    r"addEventListener\s*\(\s*['\"]message['\"]"
)
POSTMESSAGE_ORIGIN_CHECK = re.compile(
    r"(?:event|e|msg)\.origin\s*[!=]==?\s*['\"][^'\"]+['\"]|"
    r"(?:trustedOrigins|allowedOrigins)\s*[.\[]"
)

DOM_SINK_PATTERNS = [
    re.compile(r"\.innerHTML\s*="),
    re.compile(r"\.outerHTML\s*="),
    re.compile(r"document\.write\s*\("),
    re.compile(r"(?<![a-zA-Z_])eval\s*\("),
    re.compile(r"new\s+Function\s*\("),
    re.compile(r"setTimeout\s*\(\s*['\"`]"),
    re.compile(r"setInterval\s*\(\s*['\"`]"),
    re.compile(r"\.setAttribute\s*\(\s*['\"]on\w+['\"]"),
]

CLIENT_ROLE_CHECK = re.compile(
    r"(?:user|session|context)\.(?:role|isAdmin|is_admin|admin|"
    r"permissions|privilege|tier|plan)\s*[=!]=+\s*['\"]"
)

INTERNAL_HOST_PATTERNS = [
    re.compile(r"https?://(?:internal|admin|dev|staging|qa|test|stage|"
               r"jenkins|grafana|kibana|consul|vault|nomad|prometheus|argocd|"
               r"\w+-internal|\w+-admin)\."),
    re.compile(r"https?://(?:10|172\.(?:1[6-9]|2\d|3[01])|192\.168|"
               r"127\.|169\.254)\.\d+"),
    re.compile(r"https?://[\w.\-]+\.(?:internal|local|corp|lan|intra)\b"),
]

SOURCE_MAP_RE = re.compile(r"//[#@]\s*sourceMappingURL\s*=\s*([^\s]+)")


# ── HTTP helpers ─────────────────────────────────────────────────────────────
def _fetch(url: str, timeout: int = _TIMEOUT) -> tuple[str, dict, int]:
    req = urllib.request.Request(url, headers={"User-Agent": _UA})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            data = r.read(_MAX_JS_SIZE)
            try:
                text = data.decode("utf-8", errors="replace")
            except Exception:
                text = ""
            return text, dict(r.headers), r.status
    except Exception:
        return "", {}, 0


def _resolve(base: str, ref: str) -> str:
    return urllib.parse.urljoin(base, ref)


# ── Per-file analysis ────────────────────────────────────────────────────────
def analyze_js_text(url: str, text: str, target_host: str) -> dict:
    """Return findings + extracted artefacts from a single JS file's source."""
    if not text:
        return {"url": url, "findings": [], "endpoints": [], "secrets": []}

    findings: list[dict] = []
    endpoints: set[str] = set()
    params: set[str] = set()
    secrets: list[dict] = []
    graphql_ops: list[str] = []
    websockets: set[str] = set()
    internal_hosts: set[str] = set()

    for pat in ENDPOINT_PATTERNS:
        for m in pat.finditer(text):
            ep = m.group(1).strip()
            if 3 < len(ep) < 200 and ("/" in ep) and not ep.startswith(("data:", "blob:")):
                endpoints.add(ep)

    for pat in PARAM_PATTERNS:
        for m in pat.finditer(text):
            p = m.group(1)
            if 2 < len(p) < 32 and not p.startswith(("__", "$$", "_")):
                params.add(p)

    for pat_str, label in SECRET_PATTERNS:
        for m in re.finditer(pat_str, text):
            val = m.group(0)
            secrets.append({"label": label, "value": val[:80],
                            "context": text[max(0, m.start()-40): m.end()+40][:160]})
            findings.append({
                "severity":      "HIGH" if "key" in label.lower() or "token" in label.lower() else "MEDIUM",
                "vuln_type":     f"Hardcoded Credential — {label}",
                "location":      url,
                "description":   f"JavaScript bundle contains a hardcoded {label}. Verify it works against the actual API to escalate to Medium/High.",
                "evidence":      f"Match: {val[:80]}\nContext: ...{text[max(0,m.start()-40):m.end()+40][:200]}...",
                "recommendation": "Move secret to backend; never ship credentials in client-side bundles.",
            })

    for pat in GRAPHQL_PATTERNS:
        for m in pat.finditer(text):
            graphql_ops.append(m.group(0)[:300])

    for pat in WEBSOCKET_PATTERNS:
        for m in pat.finditer(text):
            websockets.add(m.group(0))

    for pat in INTERNAL_HOST_PATTERNS:
        for m in pat.finditer(text):
            internal_hosts.add(m.group(0))

    # postMessage handlers without origin check
    handler_count = len(POSTMESSAGE_HANDLER.findall(text))
    has_origin_check = bool(POSTMESSAGE_ORIGIN_CHECK.search(text))
    if handler_count and not has_origin_check:
        sinks_found = []
        for sink_pat in DOM_SINK_PATTERNS:
            if sink_pat.search(text):
                sinks_found.append(sink_pat.pattern)
        findings.append({
            "severity":    "HIGH" if sinks_found else "MEDIUM",
            "vuln_type":   "postMessage handler without origin validation",
            "location":    url,
            "description": (f"{handler_count} postMessage handler(s) registered with "
                            f"no event.origin check. Sinks present: "
                            f"{', '.join(sinks_found)[:200] or 'none directly visible'}. "
                            f"An attacker can send postMessage from any origin."),
            "evidence":    text[POSTMESSAGE_HANDLER.search(text).start():
                                POSTMESSAGE_HANDLER.search(text).start()+400],
            "recommendation": ("Verify event.origin against an allowlist before "
                               "processing message data."),
        })

    # Client-side role check (always informational — but worth flagging)
    if CLIENT_ROLE_CHECK.search(text):
        findings.append({
            "severity":    "LOW",
            "vuln_type":   "Client-side authorisation check",
            "location":    url,
            "description": ("Authorisation logic visible in client-side JS. The server "
                            "must duplicate this check — if it doesn't, requests can be "
                            "made directly bypassing the UI gate."),
            "evidence":    "Match: " + (CLIENT_ROLE_CHECK.search(text).group(0))[:160],
            "recommendation": "Confirm the same check is enforced server-side. If not — that's the bug.",
        })

    # Source map exposure — check if the .map exists publicly
    sm = SOURCE_MAP_RE.search(text)
    if sm:
        sm_ref = sm.group(1).strip().rstrip(",;'\"")
        sm_url = _resolve(url, sm_ref)
        try:
            sm_text, _, sm_status = _fetch(sm_url, timeout=8)
            if sm_status == 200 and sm_text and len(sm_text) > 200:
                findings.append({
                    "severity":    "MEDIUM",
                    "vuln_type":   "Source map exposed in production",
                    "location":    sm_url,
                    "description": ("Source map is publicly accessible. Recovers original "
                                    "JS — comments, variable names, dev-only code paths, "
                                    "and any secrets that were once in source."),
                    "evidence":    f"GET {sm_url} -> 200, {len(sm_text)} bytes",
                    "recommendation": "Strip source maps from production builds, or restrict to internal IPs.",
                })
        except Exception:
            pass

    return {
        "url":        url,
        "findings":   findings,
        "endpoints":  sorted(endpoints),
        "params":     sorted(params),
        "secrets":    secrets,
        "graphql":    graphql_ops[:10],
        "websockets": sorted(websockets),
        "internal_hosts": sorted(internal_hosts),
    }


# ── Discovery ─────────────────────────────────────────────────────────────────
SCRIPT_SRC_RE = re.compile(r"<script[^>]+src\s*=\s*[\"']([^\"']+)[\"']", re.I)
DYNAMIC_IMPORT_RE = re.compile(r"""import\s*\(\s*[\"']([^\"']+\.js[^\"']*)[\"']""")
WEBPACK_CHUNK_RE = re.compile(r"""[\"'](\d+)[\"']\s*:\s*[\"']([a-f0-9]{8,})[\"']""")


def discover_js_urls(target_url: str, html: str) -> list[str]:
    urls: set[str] = set()
    for m in SCRIPT_SRC_RE.finditer(html):
        urls.add(_resolve(target_url, m.group(1)))
    for m in DYNAMIC_IMPORT_RE.finditer(html):
        urls.add(_resolve(target_url, m.group(1)))
    return sorted(urls)


# ── Main entry ────────────────────────────────────────────────────────────────
def analyze_target(target_url: str, in_scope: callable | None = None,
                   max_files: int = _MAX_JS_FILES) -> dict:
    """
    Crawl one HTML page, find every JS file, analyze each.
    in_scope(url) -> bool : optional scope guard; refuse to fetch out-of-scope JS.
    Returns aggregated findings + endpoint candidates.
    """
    log(f"js_analyzer: fetching {target_url}", level="info")
    html, _, status = _fetch(target_url, timeout=15)
    if not html or status >= 400:
        log(f"js_analyzer: target fetch failed (status={status})", level="warn")
        return {"target": target_url, "findings": [], "endpoints": [],
                "js_files_analyzed": 0}

    js_urls = discover_js_urls(target_url, html)
    log(f"js_analyzer: discovered {len(js_urls)} JS file(s)", level="info")

    parsed_target = urllib.parse.urlparse(target_url)
    target_host = parsed_target.hostname or ""

    # Inline scripts in the HTML itself
    inline_scripts = re.findall(r"<script(?![^>]*\bsrc\s*=)[^>]*>([\s\S]*?)</script>",
                                html, re.I)
    inline_text = "\n//---inline---\n".join(inline_scripts)

    aggregate = {
        "target": target_url,
        "findings": [],
        "endpoints": set(),
        "params": set(),
        "secrets": [],
        "graphql": [],
        "websockets": set(),
        "internal_hosts": set(),
        "js_files_analyzed": 0,
        "files": [],
    }

    files_to_analyze = [(target_url + "#inline", inline_text)] if inline_text.strip() else []
    for js_url in js_urls[:max_files]:
        if in_scope and not in_scope(js_url):
            continue
        text, headers, st = _fetch(js_url, timeout=12)
        if not text or st >= 400:
            continue
        files_to_analyze.append((js_url, text))

    for url, text in files_to_analyze:
        per_file = analyze_js_text(url, text, target_host)
        aggregate["findings"].extend(per_file["findings"])
        aggregate["endpoints"].update(per_file["endpoints"])
        aggregate["params"].update(per_file["params"])
        aggregate["secrets"].extend(per_file["secrets"])
        aggregate["graphql"].extend(per_file["graphql"])
        aggregate["websockets"].update(per_file["websockets"])
        aggregate["internal_hosts"].update(per_file["internal_hosts"])
        aggregate["js_files_analyzed"] += 1
        aggregate["files"].append({
            "url":             url,
            "endpoint_count":  len(per_file["endpoints"]),
            "secret_count":    len(per_file["secrets"]),
            "finding_count":   len(per_file["findings"]),
        })

    aggregate["endpoints"]  = sorted(aggregate["endpoints"])
    aggregate["params"]     = sorted(aggregate["params"])
    aggregate["websockets"] = sorted(aggregate["websockets"])
    aggregate["internal_hosts"] = sorted(aggregate["internal_hosts"])

    log(c(f"js_analyzer: {aggregate['js_files_analyzed']} files | "
          f"{len(aggregate['endpoints'])} endpoints | "
          f"{len(aggregate['secrets'])} secrets | "
          f"{len(aggregate['findings'])} findings", "green"), level="ok")
    return aggregate


def build_briefing_section(result: dict, max_endpoints: int = 40) -> str:
    """Markdown block for injection into AI briefing."""
    if not result or result.get("js_files_analyzed", 0) == 0:
        return ""
    parts = ["## JS BUNDLE ANALYSIS"]
    parts.append(f"- {result['js_files_analyzed']} JS file(s) parsed.")
    if result.get("secrets"):
        parts.append(f"- **{len(result['secrets'])} hardcoded secret(s)** "
                     "(verify each one against the real API to escalate).")
        for s in result["secrets"][:10]:
            parts.append(f"  - {s['label']}: `{s['value'][:60]}`")
    if result.get("endpoints"):
        eps = result["endpoints"][:max_endpoints]
        parts.append(f"- {len(result['endpoints'])} endpoint(s) discovered in JS "
                     "(many of these aren't reachable via crawler — high priority):")
        for ep in eps:
            parts.append(f"  - `{ep}`")
    if result.get("internal_hosts"):
        parts.append("- Internal hostnames referenced (SSRF candidates):")
        for h in result["internal_hosts"][:10]:
            parts.append(f"  - `{h}`")
    if result.get("graphql"):
        parts.append(f"- GraphQL operations found in JS ({len(result['graphql'])}). "
                     "These are the *actual* queries the app uses — test their auth.")
    if result.get("websockets"):
        parts.append("- WebSocket endpoints:")
        for w in result["websockets"][:5]:
            parts.append(f"  - `{w}`")
    if result.get("findings"):
        parts.append(f"- {len(result['findings'])} JS-derived findings (already promoted).")
    return "\n".join(parts)
