"""
HUNTER — Autopilot: zero-cost, rule-based exploit runner.

Reads Phase 1 recon output → loads matching exploit templates → runs them →
saves confirmed findings. No AI API calls. No external tool dependency beyond
Python + requests (which HUNTER already requires).

Usage:
    from core.autopilot import run_autopilot
    findings = run_autopilot(recon, platform, opts, output_dir)
"""

import json
import os
import re
import subprocess
import sys
import tempfile
from datetime import datetime

from core.logger import c, log, section
from core.validator import validate as validate_finding_gate, apply_verdict

# ── Template runner ───────────────────────────────────────────────────────────

def _run_template(name: str, params: dict, output_dir: str, timeout: int = 90) -> dict:
    """Fill a template, write it, execute it, return {"output": ..., "returncode": ...}."""
    try:
        from core.exploit_templates import TEMPLATES
    except ImportError:
        return {"output": "exploit_templates not found", "returncode": -1}

    if name not in TEMPLATES:
        return {"output": f"template {name!r} not found", "returncode": -1}

    code = TEMPLATES[name]
    for k, v in params.items():
        if isinstance(v, list):
            code = code.replace(f"{{{k.upper()}}}", repr(v))
            code = code.replace(f"{{{k}}}", repr(v))
        else:
            code = code.replace(f"{{{k.upper()}}}", str(v))
            code = code.replace(f"{{{k}}}", str(v))

    script_path = os.path.join(output_dir, f"autopilot_{name}.py")
    try:
        with open(script_path, "w", encoding="utf-8") as fh:
            fh.write(code)
    except Exception as e:
        return {"output": str(e), "returncode": -1}

    try:
        result = subprocess.run(
            [sys.executable, script_path],
            capture_output=True, text=True,
            timeout=timeout, errors="replace",
        )
        out = (result.stdout + result.stderr)[:8000]
        return {"output": out, "returncode": result.returncode, "script": script_path}
    except subprocess.TimeoutExpired:
        return {"output": f"timed out after {timeout}s", "returncode": -1}
    except Exception as e:
        return {"output": str(e), "returncode": -1}


def _parse_json_findings(output: str) -> list[dict]:
    """Extract a JSON array from script stdout."""
    try:
        last_json = None
        for line in output.splitlines():
            line = line.strip()
            if line.startswith("{") or line.startswith("["):
                try:
                    last_json = json.loads(line)
                except Exception:
                    pass
        if isinstance(last_json, dict):
            return last_json.get("findings", [])
        if isinstance(last_json, list):
            return last_json
    except Exception:
        pass
    return []


def _save(findings_list: list, severity: str, vuln_type: str, location: str,
          description: str, evidence: str, recommendation: str = "") -> None:
    col = {"CRITICAL": "red", "HIGH": "yellow", "MEDIUM": "cyan",
           "LOW": "white", "INFO": "dim"}.get(severity, "white")
    fid = len(findings_list) + 1
    findings_list.append({
        "id":             fid,
        "severity":       severity,
        "vuln_type":      vuln_type,
        "location":       location,
        "description":    description,
        "evidence":       evidence[:3000],
        "recommendation": recommendation,
        "timestamp":      datetime.now().isoformat(),
        "source":         "autopilot",
        "pocs":           [],
    })
    log(c(f"  [AUTOPILOT #{fid}] {severity}: {vuln_type} @ {location}", col))


# ── Platform dispatchers ──────────────────────────────────────────────────────

def _web_autopilot(recon: dict, findings: list, output_dir: str) -> None:
    target    = recon.get("target", "")
    live_urls = recon.get("live_urls", [recon.get("target", "")])
    cookies   = ""
    token     = ""

    # 1. CORS — re-verify any CORS issues with template for clean evidence
    cors = recon.get("cors_issues", [])
    if cors:
        log("  [Autopilot] CORS — generating clean PoC evidence", level="info")
        r = _run_template("cors_check", {
            "TARGET_URLS": live_urls[:10],
            "COOKIES": cookies, "TOKEN": token,
            "TARGET_DOMAIN": recon.get("domain", ""),
        }, output_dir)
        for f in _parse_json_findings(r["output"]):
            if f.get("reflected_in") or f.get("ACAO"):
                _save(findings, f.get("severity","HIGH"), "CORS Misconfiguration",
                      f.get("url", target),
                      f"Access-Control-Allow-Origin reflects evil origin with credentials enabled",
                      json.dumps(f))

    # 2. Open redirects
    redir = recon.get("open_redirects", [])
    if redir:
        urls_with_params = [u for u in recon.get("historical_urls", []) + live_urls if "?" in u]
        r = _run_template("open_redirect", {
            "TARGET_URLS": urls_with_params[:20],
            "COOKIES": cookies, "TOKEN": token,
        }, output_dir)
        for f in _parse_json_findings(r["output"]):
            _save(findings, "MEDIUM", "Open Redirect",
                  f.get("url", target),
                  f"Parameter {f.get('param')} redirects to attacker-controlled URL",
                  json.dumps(f),
                  "Validate and whitelist redirect destinations")

    # 3. JWT attacks
    jwt_found = recon.get("jwt_found", [])
    if jwt_found:
        for entry in jwt_found[:3]:
            tok = entry.get("token_prefix", "").rstrip(".")
            if not tok or len(tok.split(".")) < 2:
                continue
            log(f"  [Autopilot] JWT none-alg attack on {entry.get('url')}", level="info")
            r = _run_template("jwt_none", {
                "TARGET_URL": entry.get("url", target),
                "ORIGINAL_JWT": tok,
                "COOKIES": cookies,
            }, output_dir)
            if "CONFIRMED" in r["output"] or '"status": 200' in r["output"]:
                _save(findings, "CRITICAL", "JWT Algorithm None",
                      entry.get("url", target),
                      "JWT accepts 'alg:none' — signature verification disabled, authentication bypassed",
                      r["output"][:1000],
                      "Enforce algorithm whitelist server-side, reject 'none'")
            # HS256 brute
            r2 = _run_template("jwt_hs256_brute", {
                "TOKEN": tok, "WORDLIST_PATH": "",
            }, output_dir)
            if '"cracked": true' in r2["output"]:
                secret = re.search(r'"secret":\s*"([^"]+)"', r2["output"])
                _save(findings, "CRITICAL", "JWT Weak Secret",
                      entry.get("url", target),
                      f"JWT secret cracked: {secret.group(1) if secret else 'see evidence'}",
                      r2["output"][:500],
                      "Use a 256-bit random secret; consider RS256")

    # 4. SSRF candidates
    ssrf = recon.get("ssrf_candidates", [])
    if ssrf or recon.get("interesting_params"):
        urls_with_params = [u for u in recon.get("historical_urls", []) + live_urls if "?" in u][:20]
        r = _run_template("ssrf_probe", {
            "TARGET_URLS": urls_with_params,
            "COOKIES": cookies, "TOKEN": token,
        }, output_dir)
        for f in _parse_json_findings(r["output"]):
            _save(findings, "CRITICAL", "SSRF",
                  f.get("url", target),
                  f"SSRF confirmed — server fetched {f.get('payload')}",
                  f.get("evidence", json.dumps(f))[:800],
                  "Whitelist allowed URLs; block RFC-1918 and metadata endpoints")

    # 5. LFI — probe if file-related params discovered
    lfi = recon.get("lfi_findings", [])
    params = recon.get("interesting_params", [])
    file_params_present = any(p in ("file","page","path","include","template","lang","doc")
                              for p in params)
    if lfi or file_params_present:
        urls = [u for u in recon.get("historical_urls",[]) + live_urls if "?" in u][:15]
        r = _run_template("lfi_fuzz", {
            "TARGET_URLS": urls, "COOKIES": cookies, "TOKEN": token,
        }, output_dir)
        for f in _parse_json_findings(r["output"]):
            _save(findings, "CRITICAL", "Local File Inclusion",
                  f.get("url", target),
                  "Path traversal allows reading arbitrary server files",
                  f.get("evidence", "")[:500],
                  "Validate and resolve file paths; use allowlists")

    # 6. SQLi
    sqli = recon.get("sqli_findings", [])
    if sqli:
        urls = [u for u in recon.get("historical_urls",[]) + live_urls if "?" in u][:15]
        r = _run_template("sqli_error", {
            "TARGET_URLS": urls, "COOKIES": cookies, "TOKEN": token,
        }, output_dir)
        for f in _parse_json_findings(r["output"]):
            _save(findings, "CRITICAL", "SQL Injection",
                  f.get("url", target),
                  f"SQL error returned for payload {f.get('payload')} on param {f.get('param')}",
                  f.get("evidence", "")[:500],
                  "Use parameterised queries / prepared statements")

    # 7. Subdomain takeover
    takeovers = recon.get("takeover_candidates", [])
    if takeovers:
        subs = [t["subdomain"] for t in takeovers]
        r = _run_template("subdomain_takeover", {
            "SUBDOMAINS": subs,
        }, output_dir)
        for f in _parse_json_findings(r["output"]):
            if f.get("confirmed"):
                _save(findings, "HIGH", "Subdomain Takeover",
                      f.get("subdomain", ""),
                      f"CNAME points to unclaimed {f.get('service')} resource — anyone can claim it",
                      json.dumps(f),
                      "Delete the dangling DNS CNAME record or reclaim the third-party resource")

    # 8. Host header injection
    hhi = recon.get("host_header_issues", [])
    if hhi:
        r = _run_template("host_header", {
            "TARGET_URLS": live_urls[:10],
            "COOKIES": cookies, "TOKEN": token,
        }, output_dir)
        for f in _parse_json_findings(r["output"]):
            _save(findings, f.get("severity","HIGH"), "Host Header Injection",
                  f.get("url", target),
                  "Host header reflected in response — password-reset poisoning possible",
                  json.dumps(f),
                  "Use an explicit whitelist for allowed Host values")

    # 9. CRLF injection
    r = _run_template("crlf_inject", {
        "TARGET_URLS": live_urls[:10],
        "COOKIES": cookies, "TOKEN": token,
    }, output_dir)
    for f in _parse_json_findings(r["output"]):
        _save(findings, "HIGH", "CRLF Injection",
              f.get("url", target),
              "CRLF sequence injected into HTTP response headers",
              json.dumps(f),
              "Sanitize user input before placing it in HTTP headers")

    # 10. Cache poisoning
    cache = recon.get("cache_poison_issues", [])
    if cache:
        r = _run_template("cache_poison", {
            "TARGET_URLS": live_urls[:8],
            "COOKIES": cookies, "TOKEN": token,
        }, output_dir)
        for f in _parse_json_findings(r["output"]):
            if f.get("reflected") or f.get("cached"):
                _save(findings, f.get("severity","HIGH"), "Web Cache Poisoning",
                      f.get("url", target),
                      f"Unkeyed header {f.get('header')} reflected/cached in response",
                      json.dumps(f),
                      "Add unkeyed headers to the cache key or strip them at the CDN layer")

    # 11. Upload bypass
    upload = recon.get("upload_findings", [])
    if upload:
        upload_urls = [f.get("url", target) for f in upload if f.get("severity") != "INFO"]
        for url in upload_urls[:3]:
            r = _run_template("upload_bypass", {
                "TARGET_URL": url, "COOKIES": cookies,
                "TOKEN": token, "FIELD_NAME": "file",
            }, output_dir)
            for f in _parse_json_findings(r["output"]):
                if f.get("accepted"):
                    _save(findings, "CRITICAL", "Unrestricted File Upload",
                          url,
                          f"Server accepted {f.get('filename')} — {f.get('note')}",
                          f.get("response", "")[:400],
                          "Whitelist file extensions; rename uploads; store outside webroot")

    # 12. XXE
    xxe = recon.get("xxe_findings", [])
    if xxe:
        xml_urls = [f.get("url", target) for f in xxe]
        r = _run_template("xxe_oob", {
            "TARGET_URLS": xml_urls[:5],
            "COOKIES": cookies, "TOKEN": token, "OOB_DOMAIN": "",
        }, output_dir)
        for f in _parse_json_findings(r["output"]):
            if "CONFIRMED" in f.get("type","") or f.get("evidence",""):
                _save(findings, "CRITICAL", "XXE Injection",
                      f.get("url", target),
                      "XML External Entity injection — /etc/passwd readable",
                      f.get("evidence","")[:500],
                      "Disable external entity processing; use safe XML parsers")

    # 13. Advanced SSRF with 11 IP bypasses + cloud metadata + protocol wrappers
    urls_with_params = [u for u in recon.get("historical_urls",[]) + live_urls if "?" in u][:15]
    if urls_with_params:
        r = _run_template("ssrf_bypass", {
            "TARGET_URLS": urls_with_params,
            "COOKIES": cookies, "TOKEN": token, "OOB_DOMAIN": "",
        }, output_dir)
        for f in _parse_json_findings(r["output"]):
            if f.get("evidence"):
                _save(findings, "CRITICAL", "SSRF (advanced bypass)",
                      f.get("url", target),
                      f"Server-side request forgery via {f.get('payload','bypass payload')}",
                      f.get("evidence","")[:800],
                      "Whitelist URLs; block RFC1918, link-local, metadata; resolve hostname AND check IP")

    # 14. SSTI multi-engine probe (Jinja2/Twig/Freemarker/Velocity/ERB/Smarty)
    if urls_with_params:
        r = _run_template("ssti_detect", {
            "TARGET_URLS": urls_with_params,
            "COOKIES": cookies, "TOKEN": token,
        }, output_dir)
        for f in _parse_json_findings(r["output"]):
            sev = "CRITICAL" if f.get("rce_confirmed") else "HIGH"
            _save(findings, sev, f"SSTI ({f.get('engine','unknown')})",
                  f.get("url", target),
                  f"Server-Side Template Injection — engine {f.get('engine')} reflected {f.get('match')}"
                  + (" with confirmed RCE" if f.get("rce_confirmed") else ""),
                  json.dumps(f)[:800],
                  "Sandbox template engine; never feed user input to template strings.")

    # 15. WAF bypass kit when many URLs return 403
    if recon.get("blocked_urls"):
        for blocked in recon["blocked_urls"][:3]:
            r = _run_template("waf_bypass", {
                "TARGET_URL": blocked, "COOKIES": cookies, "TOKEN": token,
            }, output_dir)
            for f in _parse_json_findings(r["output"]):
                _save(findings, "HIGH", "Authentication/Authorisation Bypass via Path/Header Trick",
                      blocked,
                      f"Restricted endpoint accessible after path/header mutation",
                      json.dumps(f)[:500],
                      "Validate authorisation on the canonical resolved path; do not trust X-Original-URL.")

    # 16. XSS KRAKEN — fires 50+ payloads × 8 mutations against every reflective param
    urls_with_params = [u for u in recon.get("historical_urls",[]) + live_urls if "?" in u][:25]
    if urls_with_params:
        log("  [Autopilot] Releasing the XSS Kraken", level="info")
        r = _run_template("xss_kraken", {
            "TARGET_URLS": urls_with_params,
            "COOKIES": cookies, "TOKEN": token,
        }, output_dir, timeout=300)
        for f in _parse_json_findings(r["output"]):
            _save(findings, f.get("severity","HIGH"), "Reflected XSS (Kraken)",
                  f.get("url", target),
                  f"XSS payload reflected: param {f.get('param')}",
                  f.get("evidence","")[:800],
                  "Encode user input on output; enforce strict CSP with nonces.")

    # 17. SSRF KRAKEN — every IP bypass + cloud metadata + 30 internal services
    if urls_with_params:
        log("  [Autopilot] Releasing the SSRF Kraken", level="info")
        r = _run_template("ssrf_kraken", {
            "TARGET_URLS": urls_with_params,
            "COOKIES": cookies, "TOKEN": token, "OOB_DOMAIN": "",
        }, output_dir, timeout=300)
        for f in _parse_json_findings(r["output"]):
            _save(findings, "CRITICAL", "SSRF (Kraken)",
                  f.get("url", target),
                  f"Server-side request forgery confirmed via {f.get('payload','')[:80]}",
                  f.get("evidence","")[:800],
                  "Whitelist allowed URLs; block RFC1918/link-local/metadata; resolve hostname AND check IP.")

    # 18. LFI KRAKEN — every PHP wrapper, /proc tricks, filter chains
    file_param_urls = [u for u in urls_with_params
                       if any(p in u.lower() for p in ("file=","page=","include=","template=","path="))]
    if file_param_urls:
        log("  [Autopilot] Releasing the LFI Kraken", level="info")
        r = _run_template("lfi_kraken", {
            "TARGET_URLS": file_param_urls,
            "COOKIES": cookies, "TOKEN": token,
        }, output_dir, timeout=300)
        for f in _parse_json_findings(r["output"]):
            _save(findings, "CRITICAL", "Local File Inclusion (Kraken)",
                  f.get("url", target),
                  f"LFI confirmed via {f.get('payload','')[:80]}",
                  f.get("evidence","")[:800],
                  "Validate file paths against an allowlist; never use user input in file operations.")


def _api_autopilot(recon: dict, findings: list, output_dir: str) -> None:
    target = recon.get("target", "")
    base   = target.rstrip("/")
    live   = recon.get("live_urls", [target])
    cookies = ""
    token   = recon.get("auth_token", "")

    # 1. IDOR — fuzz discovered numeric IDs
    id_endpoints = [e for e in recon.get("crawled_endpoints", []) + live
                    if re.search(r"/\d{1,8}(/|$|\?)", e)]
    if id_endpoints:
        log("  [Autopilot] IDOR fuzzing discovered endpoints", level="info")
        for ep in id_endpoints[:3]:
            # Extract the numeric ID and replace with {ID}
            ep_template = re.sub(r"/(\d{1,8})(/|$|\?)", "/{ID}\\2", ep)
            match = re.search(r"/(\d{1,8})", ep)
            current_id = int(match.group(1)) if match else 1
            fuzz_range = list(range(max(1, current_id - 5), current_id + 20))
            r = _run_template("idor_fuzz", {
                "TARGET_URL": ep_template,
                "COOKIES": cookies, "TOKEN": token,
                "ID_RANGE": repr(fuzz_range),
            }, output_dir)
            for f in _parse_json_findings(r["output"]):
                _save(findings, "HIGH", "IDOR",
                      f.get("url", ep),
                      "Object ID manipulation returns other users' data",
                      f.get("body_preview", "")[:400],
                      "Enforce object-level authorisation checks on every request")

    # 2. GraphQL
    gql_endpoints = [e for e in live if "graphql" in e.lower() or "gql" in e.lower()]
    if gql_endpoints or recon.get("graphql_findings"):
        for ep in (gql_endpoints or [base + "/graphql"])[:2]:
            r = _run_template("graphql_introspect", {
                "TARGET_URL": ep, "COOKIES": cookies, "TOKEN": token,
            }, output_dir)
            for f in _parse_json_findings(r["output"]):
                if f.get("enabled"):
                    _save(findings, "MEDIUM", "GraphQL Introspection Enabled",
                          ep, "Schema fully enumerable — aids targeted attacks",
                          json.dumps(f),
                          "Disable introspection in production")
                if f.get("test") == "mutation_probe" and f.get("status") not in (400,403,404,"400","403","404"):
                    _save(findings, "HIGH", "GraphQL Unauthenticated Mutation",
                          ep, f"Dangerous mutation {f.get('mutation')} returned {f.get('status')}",
                          str(f), "Require authentication on all mutations")

    # 3. SSRF via URL params
    urls_with_params = [u for u in live if "?" in u][:20]
    r = _run_template("ssrf_probe", {
        "TARGET_URLS": urls_with_params,
        "COOKIES": cookies, "TOKEN": token,
    }, output_dir)
    for f in _parse_json_findings(r["output"]):
        _save(findings, "CRITICAL", "SSRF",
              f.get("url", target),
              "Server-side request forgery — internal metadata accessible",
              f.get("evidence","")[:800])

    # 4. SQLi on API params
    r = _run_template("sqli_error", {
        "TARGET_URLS": urls_with_params[:15],
        "COOKIES": cookies, "TOKEN": token,
    }, output_dir)
    for f in _parse_json_findings(r["output"]):
        _save(findings, "CRITICAL", "SQL Injection",
              f.get("url", target),
              f"Error-based SQLi on param {f.get('param')}",
              f.get("evidence","")[:500])

    # 5. Parameter pollution on key actions
    business_endpoints = [e for e in live
                          if any(kw in e.lower() for kw in
                                 ["payment","order","transfer","amount","price","purchase"])]
    for ep in business_endpoints[:3]:
        for param in ("amount","price","quantity","total"):
            r = _run_template("param_pollution", {
                "TARGET_URL": ep, "PARAM": param,
                "VAL1": "100", "VAL2": "1",
                "COOKIES": cookies, "TOKEN": token,
            }, output_dir)
            for f in _parse_json_findings(r["output"]):
                _save(findings, "HIGH", "HTTP Parameter Pollution",
                      ep, f"Duplicate {param} parameter may allow price manipulation",
                      json.dumps(f)[:500])

    # 6. Mass assignment on profile/user/me-style endpoints
    profile_endpoints = [e for e in live
                         if re.search(r"/(me|profile|users?/[^/]+|account|settings)/?$", e)]
    for ep in profile_endpoints[:3]:
        for method in ("PATCH","PUT","POST"):
            r = _run_template("mass_assignment", {
                "TARGET_URL": ep, "METHOD": method,
                "BASE_BODY": {}, "COOKIES": cookies, "TOKEN": token,
            }, output_dir)
            for f in _parse_json_findings(r["output"]):
                if f.get("persisted"):
                    _save(findings, "HIGH", "Mass Assignment (privilege escalation)",
                          ep,
                          f"{method} accepts privileged field {f.get('field')}={f.get('value')}",
                          json.dumps(f)[:500],
                          "Whitelist allowed fields server-side; never trust client-supplied roles/flags.")

    # 7. NoSQL injection on login endpoints
    auth_endpoints = [e for e in live if re.search(r"/(login|signin|auth)\b", e, re.I)]
    for ep in auth_endpoints[:3]:
        r = _run_template("nosql_inject", {
            "TARGET_URL": ep, "COOKIES": cookies, "TOKEN": token,
        }, output_dir)
        for f in _parse_json_findings(r["output"]):
            _save(findings, "CRITICAL", "NoSQL Injection — Authentication Bypass",
                  ep, f"Login bypass via NoSQL operator {f.get('payload')}",
                  json.dumps(f)[:500],
                  "Reject non-string/non-primitive types in credential fields; cast inputs.")

    # 8. Blind SQLi time-based on remaining param-bearing URLs
    urls_with_params = [u for u in live if "?" in u][:10]
    if urls_with_params:
        r = _run_template("blind_sqli_time", {
            "TARGET_URLS": urls_with_params,
            "COOKIES": cookies, "TOKEN": token,
        }, output_dir)
        for f in _parse_json_findings(r["output"]):
            _save(findings, "CRITICAL", "Blind SQL Injection (time-based)",
                  f.get("url", target),
                  f"Time-based blind SQLi on param {f.get('param')} (delayed {f.get('delay')}s vs baseline {f.get('baseline')}s)",
                  json.dumps(f)[:500],
                  "Use parameterised queries / prepared statements.")

    # 9. API KRAKEN — fires every API attack class against discovered endpoints
    api_endpoints = [e for e in live if "?" in e or re.search(r"/(orders|users|invoices|accounts|admin|me|settings)/", e, re.I)]
    for ep in api_endpoints[:5]:
        r = _run_template("api_kraken", {
            "TARGET_URL": ep, "COOKIES": cookies, "TOKEN": token,
        }, output_dir, timeout=180)
        for f in _parse_json_findings(r["output"]):
            cls = f.get("class","API")
            _save(findings, f.get("severity","HIGH"), f"API Kraken: {cls}", ep,
                  f"Automated API kraken found {cls}",
                  json.dumps(f)[:600],
                  "Apply server-side authorisation, parameterised queries, "
                  "type validation on all input fields.")


def _code_autopilot(recon: dict, findings: list, output_dir: str) -> None:
    # Code platform findings from Phase 1 are already in all_findings —
    # just promote HIGH/CRITICAL ones to autopilot findings for the report
    for f in recon.get("all_findings", []):
        if f.get("severity") in ("CRITICAL", "HIGH"):
            _save(findings, f["severity"], f.get("category","Code Finding"),
                  f.get("location",""), f.get("detail",""), f.get("evidence",""),
                  f.get("recommendation","Fix the vulnerability"))


def _network_autopilot(recon: dict, findings: list, output_dir: str) -> None:
    for f in recon.get("all_findings", []):
        if f.get("severity") in ("CRITICAL", "HIGH"):
            _save(findings, f["severity"], f.get("category","Service Finding"),
                  f.get("location",""), f.get("detail",""), f.get("evidence",""),
                  f.get("recommendation","Restrict access to this service"))


def _generic_autopilot(recon: dict, findings: list, output_dir: str) -> None:
    for f in recon.get("all_findings", []):
        if f.get("severity") in ("CRITICAL", "HIGH"):
            _save(findings, f["severity"], f.get("category","Finding"),
                  f.get("location",""), f.get("detail",""), f.get("evidence",""))


# ── Main entry point ──────────────────────────────────────────────────────────

PLATFORM_DISPATCHERS = {
    "web":        _web_autopilot,
    "api":        _api_autopilot,
    "code":       _code_autopilot,
    "network":    _network_autopilot,
}

def _build_oos_keywords(oos_notes: str) -> list[str]:
    """Return lowercase keyword tokens from the OOS notes string."""
    if not oos_notes:
        return []
    # Split on commas, newlines, semicolons; strip whitespace; lowercase
    tokens = re.split(r"[,\n;]+", oos_notes)
    return [t.strip().lower() for t in tokens if t.strip()]


def _oos_match(finding: dict, oos_kw: list[str]) -> bool:
    """Return True if the finding's vuln_type or description matches any OOS keyword."""
    if not oos_kw:
        return False
    haystack = (
        finding.get("vuln_type", "") + " " + finding.get("description", "")
    ).lower()
    return any(kw in haystack for kw in oos_kw)


def run_autopilot(recon: dict, platform: str, opts: dict, output_dir: str) -> list:
    """
    Zero-cost exploit runner. Maps Phase 1 recon → exploit templates → confirmed findings.
    No Anthropic API. Only Python + requests.

    Post-processing:
      * Out-of-scope filter (drops findings matching --oos rules)
      * 7-Question Gate validator (drops/downgrades weak findings)
      * Memory dedup (skip findings already on file)
    """
    section(f"Phase 2 — AUTOPILOT [{platform.upper()}] (zero API cost)")
    findings: list = []
    os.makedirs(output_dir, exist_ok=True)

    dispatcher = PLATFORM_DISPATCHERS.get(platform, _generic_autopilot)
    try:
        dispatcher(recon, findings, output_dir)
    except Exception as e:
        log(f"Autopilot error: {e}", level="error")

    # Filter out any findings that match out-of-scope rules
    oos_kw = _build_oos_keywords(opts.get("oos_notes", ""))
    if oos_kw:
        before = len(findings)
        findings = [f for f in findings if not _oos_match(f, oos_kw)]
        skipped = before - len(findings)
        if skipped:
            log(f"  OOS filter removed {skipped} finding(s).", level="warn")

    # Real-time validation via 7-Question Gate
    scope = opts.get("scope") or []
    oos   = opts.get("out_of_scope") or []
    kept: list = []
    killed = 0
    downgraded = 0
    for f in findings:
        verdict = validate_finding_gate(f, scope=scope, oos=oos)
        apply_verdict(f, verdict)
        if verdict["verdict"] == "KILL":
            killed += 1
            continue
        if verdict["verdict"] == "DOWNGRADE":
            downgraded += 1
        kept.append(f)
    findings = kept
    if killed or downgraded:
        log(c(f"  Validator: killed={killed} downgraded={downgraded}", "yellow"))

    # Persist to memory + dedup
    if not opts.get("no_memory"):
        try:
            from core.memory import get_memory
            mem = get_memory()
            target = recon.get("target", "")
            if target:
                mem.open_run(target)
                deduped: list = []
                dup_count = 0
                for f in findings:
                    if mem.is_duplicate(target, f.get("vuln_type",""), f.get("location","")):
                        dup_count += 1
                        continue
                    mem.record_finding(target, f)
                    mem.record_test(target, f.get("location",""), f.get("vuln_type",""),
                                    outcome=f.get("validation_verdict","tested"))
                    deduped.append(f)
                if dup_count:
                    log(c(f"  Memory: skipped {dup_count} duplicate finding(s)", "dim"))
                findings = deduped
        except Exception as e:
            log(f"  memory: {e}", level="warn")

    crit = sum(1 for f in findings if f.get("severity") == "CRITICAL")
    high = sum(1 for f in findings if f.get("severity") == "HIGH")
    log(c(f"  Autopilot complete — {len(findings)} findings "
          f"(CRITICAL:{crit} HIGH:{high})", "green"), level="ok")
    return findings
