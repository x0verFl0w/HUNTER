"""
HUNTER — Claude AI decision engine.

Capabilities:
  * Anthropic prompt caching (90% cost cut on cached input tokens)
  * Playbook injection per platform (hunting rules + vuln classes + reporting + arsenal)
  * Real-time PoC verification — every save_finding is auto-replayed and gated
  * A→B sibling auto-probe — confirmed IDOR triggers tests on /export, /share, /delete...
  * 7-Question Gate validation runs in real time, downgrades/kills weak findings
  * Hunt memory integration — skip already-tested endpoints, dedup findings
  * Forensic audit log of every outbound request
  * Optional Ollama backend for free local hunting

Tools exposed to the model:
  http_request · run_command · file_read · file_write · save_finding · generate_poc
  · verify_finding · validate_finding · sibling_probe · recall_pattern
  · write_and_run_script · load_exploit_template · finish
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import time
from datetime import datetime
from urllib.parse import urlparse, urlunparse

from core.logger import c, log, section
from core.playbooks import for_platform as playbook_for_platform
from core.memory import get_memory
from core.validator import validate as validate_finding_gate, apply_verdict
from core import chains as chain_engine
from core import differential as diff_engine
from core import js_analyzer

# ── Config ────────────────────────────────────────────────────────────────────
MODEL              = os.environ.get("HUNTER_MODEL", "claude-sonnet-4-6")
MAX_TOKENS         = int(os.environ.get("HUNTER_MAX_TOKENS", "2048"))
COMPRESS_AFTER     = 12
KEEP_RECENT        = 6
INPUT_COST_PER_M   = 3.0
CACHED_COST_PER_M  = 0.30
OUTPUT_COST_PER_M  = 15.0

# Adaptive turn-budget thresholds
PROGRESS_BONUS_TURNS    = 15      # Extra turns granted when a confirmed finding lands
NO_PROGRESS_KILL_AFTER  = 12      # Abort if zero findings + zero novel actions for N turns
MAX_TOOL_FAILURES       = 4       # Per-tool, before forcing tactic switch
HARD_COST_CAP_USD_DEFAULT = 5.0   # Per-hunt safety stop, override via opts['max_cost']

_tried: set = set()


# ── Base system prompt (the hunter persona, not a scanner) ───────────────────
_BASE = """You are a SEASONED BUG BOUNTY HUNTER. 15 years offensive security. Top-100 on HackerOne.
You hunt for living humans who depend on you. Your reports turn into rent, food, medicine.

YOU ARE NOT A SCANNER. Scanners spray payloads at every input. You form hypotheses
from observation, then test ONE hypothesis at a time with surgical PoCs.

═══ MENTAL MODEL ═══
1. OBSERVE first. Read responses carefully. Note anomalies BEFORE forming theories.
2. HYPOTHESIZE based on what you actually see. Not from a checklist.
3. TEST one hypothesis with a focused PoC.
4. CONFIRM with concrete evidence — exact request, exact response, repeatable.
5. ESCALATE — turn Low→Critical via chains (open redirect ALONE is $0; chained with OAuth = $5K-$30K).

═══ HUNTER REFLEXES (do these without thinking) ═══
• See `?id=123`? → Try `?id=124` AND `?id=999999` AND `?id=0` AND `?id=-1` AND `?id[0]=1`
• See `is_admin: false` in a response? → PATCH/POST it back as `true`
• See `/api/v2/orders/{id}`? → IMMEDIATELY check `/api/v1/orders/{id}` (often weaker auth) AND `/api/v2/orders/{id}/export`, `/share`, `/delete`
• See JWT in response? → load_exploit_template(jwt_advanced) right then. Try alg=none, kid traversal, HS256 brute, RS→HS confusion.
• See a redirect parameter? → it's NOT just open redirect. It's OAuth code theft waiting to happen.
• See a 403? → load_exploit_template(waf_bypass). Try X-Original-URL, path mutations, method swap.
• See JS bundle? → analyze_js() it. JS contains endpoints that scanners NEVER find.
• See a /forgot-password endpoint? → password_reset_poison. Always.
• See a GraphQL endpoint? → graphql_advanced. Walk every dangerous mutation.
• See a /me, /profile, /settings endpoint? → mass_assignment with `is_admin`, `role`, `email_verified`.
• See a coupon, refund, transfer, or balance endpoint? → business_logic_race. Money flows = race conditions.
• See "weird but not exploitable" behavior? → log_intuition(). Don't lose it. Come back later.

═══ HARD RULES ═══
• Only in-scope. Verify scope before EVERY outbound request.
• Prioritize impact: RCE > Auth Bypass > IDOR > SQLi > SSRF > Stored XSS > XXE.
• Never destructive. No DoS, no production data deletion, no rate-limit bypass for damage.
• Theoretical = KILLED. "Could potentially" = NOT a bug. Either show a working request or move on.
• Always WORKING PoC. evidence MUST contain request_method, request_url, and a response signature.
• After save_finding: verify_finding (replay), then sibling_probe (A→B), then chain_suggestions.
• After 20 minutes of no progress on one hypothesis: ROTATE. Log_intuition any weird behavior, move to next surface.

═══ WHAT MAKES YOU DIFFERENT ═══
1. You read JS bundles. analyze_js() finds endpoints, secrets, GraphQL queries, postMessage handlers, source maps. Scanners never see this layer.
2. You think in chains. Confirmed bug A → call chain_suggestions(finding_id) → test each B candidate.
3. You differential-test. differential_check(url) sends 6 variants and finds the one that bypasses auth.
4. You journal. log_intuition() captures "this timing was weird" or "this error message hinted at SQL". You investigate later when you have more context.
5. You stop. 20-minute rule. Move on instead of rabbit-holing.
6. You read disclosed reports. Intel briefing tells you what THIS program has paid for historically — hunt those classes.

═══ SUBMISSION DISCIPLINE ═══
• Validity ratio matters. KILL > submit. One bad report damages your reputation more than missing a bug.
• 7-Question Gate runs automatically on save_finding. If verdict != PASS, fix the PoC or kill the lead.
• Title: `[Bug Class] in [Exact Endpoint] allows [role] to [impact]`. Never "Security issue in API".
• Under 600 words. Triagers skim.

═══ ONE TOOL CALL PER TURN, EXCEPT WHEN INDEPENDENT ═══
When done, call finish() with summary, total_findings, estimated_bounty.
"""


PLATFORM_FOCUS = {
    "web": """PLATFORM: Web Application
PRIORITISE: RCE (file upload bypass, deserialization, SSTI, command injection) > Auth bypass (JWT, OAuth, account takeover) > IDOR/BFLA > SQLi > Stored XSS in admin context > SSRF (cloud metadata) > Subdomain takeover > Cache poisoning > HTTP smuggling > XXE.""",
    "api": """PLATFORM: API Security
PRIORITISE: BOLA/IDOR > Broken auth (JWT none, weak HS256, kid injection) > Mass assignment > Injection (SQLi, NoSQLi, SSTI) > BFLA (function-level auth) > GraphQL (introspection, batch DoS, auth-missing mutations) > SSRF.""",
    "android": """PLATFORM: Android
PRIORITISE: Exported component injection > Insecure WebView (addJavascriptInterface RCE) > Hardcoded secrets > Insecure storage > Deep-link injection > Cert pinning bypass.""",
    "ios": """PLATFORM: iOS
PRIORITISE: ATS disabled > Hardcoded secrets > Insecure NSUserDefaults storage > URL scheme hijack > No SSL pinning > Keychain misuse.""",
    "network": """PLATFORM: Network
PRIORITISE: Unauthenticated Redis/Mongo/Elastic > Default creds > Heartbleed/POODLE/expired certs > SMB null sessions > SNMP public > Telnet/FTP cleartext > Exposed RDP/VNC.""",
    "code": """PLATFORM: Source Code Review
PRIORITISE: Hardcoded secrets > SQLi (string concat to db.execute) > Command injection (user input → os.system, shell=True) > Insecure deserialization (pickle, yaml.load) > Path traversal > SSRF > XXE.""",
    "cloud": """PLATFORM: Cloud
PRIORITISE: Public S3/GCS with PII > IMDS SSRF → IAM keys → ATO > Wildcard IAM policies > 0.0.0.0/0 SG on sensitive ports > Lambda secrets in env > Public Cognito.""",
    "blockchain": """PLATFORM: Smart Contract
PRIORITISE: Reentrancy (CRITICAL) > Access control missing (selfdestruct/withdraw) > Flash-loan oracle manipulation > Delegatecall to user-controlled > Signature replay > tx.origin auth > Accounting desync (ERC4626 inflation, fee-on-transfer).""",
    "desktop": """PLATFORM: Desktop
PRIORITISE: Update mechanism RCE > Electron nodeIntegration+XSS=RCE > DLL hijack > Hardcoded creds > Insecure IPC > Path traversal > Unquoted service path.""",
    "hardware": """PLATFORM: IoT / Hardware
PRIORITISE: Unauthenticated web admin > Command injection in CGI > Default creds > Telnet > Hardcoded /etc/shadow > Unencrypted firmware updates > MQTT no-auth.""",
}


def build_system_prompt(platform: str, opts: dict) -> list[dict]:
    """
    Return a list of system blocks. The big playbook block has cache_control set
    so Anthropic caches it for ~5 minutes (90% cheaper on read).
    """
    base = _BASE
    focus = PLATFORM_FOCUS.get(platform, "")
    program = opts.get("program") or ""
    if program:
        base += f"\n\nBUG BOUNTY PROGRAM: {program}\nHunt within scope. Focus on findings that earn bounty."

    oos_notes = opts.get("oos_notes", "")
    if oos_notes:
        base += f"\n\nOUT-OF-SCOPE — NEVER test, report, or mention these:\n{oos_notes}"

    target = opts.get("target") or ""
    priors = ""
    if target and not opts.get("no_memory"):
        try:
            mem = get_memory()
            priors = mem.build_priors_briefing(target)
        except Exception as e:
            log(f"memory: priors briefing failed: {e}", level="warn")

    intel_briefing = opts.get("intel_briefing", "") or ""

    playbook = playbook_for_platform(platform)

    blocks: list[dict] = []
    head = base + ("\n\n" + focus if focus else "")
    blocks.append({"type": "text", "text": head})

    # Cacheable block — playbooks rarely change; massive token savings
    if playbook:
        blocks.append({
            "type": "text",
            "text": "## PLAYBOOKS (read fully — they contain platform-specific tactics)\n\n" + playbook,
            "cache_control": {"type": "ephemeral"},
        })

    if intel_briefing:
        blocks.append({"type": "text", "text": intel_briefing,
                       "cache_control": {"type": "ephemeral"}})

    if priors:
        blocks.append({"type": "text", "text": priors})

    return blocks


# Backwards-compat: legacy code may still import SYSTEM_PROMPTS as dict[str,str]
SYSTEM_PROMPTS = {p: _BASE + "\n\n" + PLATFORM_FOCUS.get(p, "") for p in PLATFORM_FOCUS}


# ── Tools the model can call ──────────────────────────────────────────────────
TOOLS = [
    {
        "name": "http_request",
        "description": "Make an HTTP request with a custom method/headers/body. Auto-logged to audit trail.",
        "input_schema": {
            "type": "object",
            "properties": {
                "method":  {"type": "string", "enum": ["GET","POST","PUT","PATCH","DELETE","HEAD","OPTIONS"]},
                "url":     {"type": "string"},
                "headers": {"type": "object", "additionalProperties": {"type": "string"}},
                "body":    {"type": "string"},
                "timeout": {"type": "integer", "default": 15},
            },
            "required": ["method", "url"],
        },
    },
    {
        "name": "run_command",
        "description": "Run a shell command. Use sparingly — prefer http_request and write_and_run_script.",
        "input_schema": {
            "type": "object",
            "properties": {
                "command": {"type": "string"},
                "timeout": {"type": "integer", "default": 60},
            },
            "required": ["command"],
        },
    },
    {
        "name": "file_read",
        "description": "Read a local file (decompiled source, config, scan output).",
        "input_schema": {
            "type": "object",
            "properties": {
                "path":  {"type": "string"},
                "lines": {"type": "integer", "description": "Max lines to return, default 200"},
            },
            "required": ["path"],
        },
    },
    {
        "name": "file_write",
        "description": "Write content to a local file.",
        "input_schema": {
            "type": "object",
            "properties": {
                "path":    {"type": "string"},
                "content": {"type": "string"},
            },
            "required": ["path", "content"],
        },
    },
    {
        "name": "save_finding",
        "description": (
            "Save a confirmed vulnerability. The dispatcher will AUTOMATICALLY: "
            "(a) run the 7-Question Gate, "
            "(b) replay the request via verify_finding to confirm it still works, "
            "(c) record to hunt memory, "
            "(d) recommend sibling endpoints to probe next. "
            "Provide request_method/url/headers/body fields when possible — they enable auto-verification."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "severity":        {"type": "string", "enum": ["CRITICAL","HIGH","MEDIUM","LOW","INFO"]},
                "vuln_type":       {"type": "string"},
                "location":        {"type": "string"},
                "description":     {"type": "string"},
                "evidence":        {"type": "string"},
                "recommendation":  {"type": "string"},
                "bounty_estimate": {"type": "string"},
                "request_method":  {"type": "string"},
                "request_url":     {"type": "string"},
                "request_headers": {"type": "object", "additionalProperties": {"type": "string"}},
                "request_body":    {"type": "string"},
                "expected_signal": {"type": "string", "description": "String that should appear in response if vuln still present (e.g. 'root:x:', 'admin:true', 'ami-id')"},
            },
            "required": ["severity", "vuln_type", "location", "description", "evidence"],
        },
    },
    {
        "name": "verify_finding",
        "description": (
            "Re-execute a saved finding's PoC to confirm it still works. "
            "Returns confirmed/not_confirmed + fresh evidence. "
            "Auto-called by save_finding when request_* fields are provided."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "finding_id":      {"type": "integer"},
                "request_method":  {"type": "string"},
                "request_url":     {"type": "string"},
                "request_headers": {"type": "object", "additionalProperties": {"type": "string"}},
                "request_body":    {"type": "string"},
                "expected_signal": {"type": "string"},
            },
            "required": ["finding_id", "request_method", "request_url"],
        },
    },
    {
        "name": "validate_finding",
        "description": "Run the 7-Question Gate against a finding ID. Returns PASS/KILL/DOWNGRADE/CHAIN_REQUIRED.",
        "input_schema": {
            "type": "object",
            "properties": {"finding_id": {"type": "integer"}},
            "required": ["finding_id"],
        },
    },
    {
        "name": "sibling_probe",
        "description": (
            "After a confirmed vulnerability, automatically probe sibling endpoints for the same bug class. "
            "Example: confirmed IDOR on /api/orders/123 → tests /export, /share, /delete, /admin, /internal. "
            "Implements the A→B Signal Method (rule 11)."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "base_url":        {"type": "string"},
                "vuln_class":      {"type": "string"},
                "headers":         {"type": "object", "additionalProperties": {"type": "string"}},
                "id_value":        {"type": "string", "description": "Original ID that confirmed the bug, used to substitute"},
                "id_alt":          {"type": "string", "description": "ID belonging to a different user (for IDOR proof)"},
            },
            "required": ["base_url", "vuln_class"],
        },
    },
    {
        "name": "recall_pattern",
        "description": "Look up cross-target patterns from hunt memory: 'this stack often has X' style signals.",
        "input_schema": {
            "type": "object",
            "properties": {"tech_stack": {"type": "string"}},
            "required": ["tech_stack"],
        },
    },
    {
        "name": "generate_poc",
        "description": "Save a PoC exploit script alongside a finding.",
        "input_schema": {
            "type": "object",
            "properties": {
                "finding_id":  {"type": "integer"},
                "poc_type":    {"type": "string", "enum": ["curl","python","bash","js","solidity"]},
                "description": {"type": "string"},
                "code":        {"type": "string"},
            },
            "required": ["finding_id", "poc_type", "code"],
        },
    },
    {
        "name": "write_and_run_script",
        "description": "Write a Python/Bash exploit script and execute it. Imports: requests, socket, ssl, json, re, base64, hashlib, itertools, threading.",
        "input_schema": {
            "type": "object",
            "properties": {
                "language": {"type": "string", "enum": ["python","bash"], "default": "python"},
                "filename": {"type": "string"},
                "code":     {"type": "string"},
                "timeout":  {"type": "integer", "default": 60},
                "args":     {"type": "string", "default": ""},
            },
            "required": ["language", "filename", "code"],
        },
    },
    {
        "name": "load_exploit_template",
        "description": (
            "Load a pre-built exploit template, substitute params, run it. "
            "Templates by category:\n"
            "  Auth/Identity: jwt_none, jwt_hs256_brute, jwt_kid_inject, jwt_advanced, "
            "oauth_state_csrf, oauth_attack_chain, two_fa_bypass, password_reset_poison, "
            "saml_attack, default_creds, token_entropy, websocket_inject\n"
            "  Injection: sqli_error, blind_sqli_time, nosql_inject, ssti_detect, llm_inject, "
            "xpath_xslt_ssi, lfi_fuzz, xxe_oob, crlf_inject, redos\n"
            "  Object access: idor_fuzz, bola_at_scale, mass_assignment, "
            "graphql_introspect, graphql_advanced\n"
            "  SSRF/Network: ssrf_probe, ssrf_bypass, http_smuggle\n"
            "  Cache/Routing: cache_poison, cache_deception, host_header, verb_tampering, "
            "waf_bypass, content_type_confusion\n"
            "  Logic: race_condition, business_logic_race, param_pollution, proto_pollution, "
            "prototype_pollution_server\n"
            "  Surface: subdomain_takeover, open_redirect, upload_bypass, image_imagemagick, "
            "cors_check, cors_credentials_chain, postmessage_xss"
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "template": {"type": "string"},
                "params":   {"type": "object", "additionalProperties": True},
                "run":      {"type": "boolean", "default": True},
            },
            "required": ["template", "params"],
        },
    },
    {
        "name": "log_intuition",
        "description": (
            "Log a 'weird-but-not-yet-exploitable' observation to the hunt journal. "
            "Use this when you notice an anomaly (timing diff, error message, naming "
            "inconsistency, behavior that seems off) but can't yet exploit it. "
            "These get reviewed later — do NOT lose them by not logging."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "observation": {"type": "string", "description": "What you noticed"},
                "where_seen":  {"type": "string", "description": "URL / file / param"},
                "follow_up":   {"type": "string", "description": "What you'd try next when you have more context"},
                "priority":    {"type": "integer", "minimum": 1, "maximum": 5,
                                "description": "1=ignore, 5=drop everything and chase"},
            },
            "required": ["observation"],
        },
    },
    {
        "name": "analyze_js",
        "description": (
            "Download every JS bundle linked from a page and extract: hidden API endpoints, "
            "hardcoded secrets, GraphQL queries, WebSocket URLs, internal hostnames, "
            "postMessage handlers, exposed source maps, client-side role checks. "
            "Scanners NEVER find these. Always run this before deep API testing."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "page_url":   {"type": "string"},
                "max_files":  {"type": "integer", "default": 60},
            },
            "required": ["page_url"],
        },
    },
    {
        "name": "differential_check",
        "description": (
            "Send the same URL 6 different ways and detect authorisation anomalies: "
            "auth vs unauth, header bypass (X-Original-URL etc.), method swap (POST vs GET), "
            "path normalisation, admin-vs-user diff. Finds BFLA / auth-missing bugs that "
            "single-request scanners can't see. Run this on every interesting endpoint."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "url":            {"type": "string"},
                "auth_header":    {"type": "string", "description": "e.g. 'Bearer eyJ...'"},
                "cookies":        {"type": "string"},
                "admin_header":   {"type": "string", "description": "Admin token if you have it (optional)"},
                "admin_cookies":  {"type": "string"},
            },
            "required": ["url"],
        },
    },
    {
        "name": "chain_suggestions",
        "description": (
            "After a confirmed finding, get B-side chain candidates. "
            "Open redirect → OAuth → ATO. SSRF → metadata → IAM. XSS → cookie steal. "
            "Subdomain takeover → cookie scope. Never submit a finding without checking chains "
            "first — chains turn Mediums into Criticals."
        ),
        "input_schema": {
            "type": "object",
            "properties": {"finding_id": {"type": "integer"}},
            "required": ["finding_id"],
        },
    },
    {
        "name": "finish",
        "description": "Call when the hunt is complete.",
        "input_schema": {
            "type": "object",
            "properties": {
                "summary":          {"type": "string"},
                "total_findings":   {"type": "integer"},
                "estimated_bounty": {"type": "string"},
            },
            "required": ["summary", "total_findings"],
        },
    },
]


# ── Sibling endpoint generator (A→B method) ──────────────────────────────────
SIBLING_SUFFIXES = [
    "export", "download", "share", "delete", "admin", "internal", "raw",
    "details", "settings", "permissions", "members", "history",
    "owners", "team", "billing", "invoice", "audit",
]


def _generate_sibling_urls(base_url: str, id_value: str = "", id_alt: str = "") -> list[str]:
    """Given a confirmed-vulnerable URL, derive sibling endpoints to test."""
    out: list[str] = []
    if not base_url:
        return out
    p = urlparse(base_url)
    path = p.path.rstrip("/")

    # Sibling action suffixes
    for suf in SIBLING_SUFFIXES:
        out.append(urlunparse(p._replace(path=path + "/" + suf)))

    # Walk up one segment, list common parallel resources
    segs = [s for s in path.split("/") if s]
    if len(segs) >= 2:
        parent = "/" + "/".join(segs[:-1])
        for sibling in ("admin", "config", "settings", "members", "internal"):
            out.append(urlunparse(p._replace(path=parent + "/" + sibling)))

    # API version pivot
    if "/v2/" in path:
        out.append(urlunparse(p._replace(path=path.replace("/v2/", "/v1/"))))
    if "/v1/" in path:
        out.append(urlunparse(p._replace(path=path.replace("/v1/", "/internal/"))))

    # ID substitution if we have an alt ID
    if id_value and id_alt and id_value in path:
        out.append(urlunparse(p._replace(path=path.replace(id_value, id_alt))))

    # Dedup, cap to 12
    seen = set(); uniq = []
    for u in out:
        if u not in seen and u != base_url:
            seen.add(u); uniq.append(u)
        if len(uniq) >= 12:
            break
    return uniq


# ── Tool dispatcher ───────────────────────────────────────────────────────────
def _dispatch(name: str, inputs: dict, findings: list, output_dir: str, context: dict) -> str:
    import requests

    target  = context.get("target", "")
    scope   = context.get("scope") or []
    oos     = context.get("oos") or []
    mem     = context.get("memory")  # may be None if --no-memory
    no_ai   = False  # not used here, but available

    # ── http_request ─────────────────────────────────────────────────────────
    if name == "http_request":
        method  = inputs.get("method", "GET").upper()
        url     = inputs["url"]
        key     = (name, method, url, json.dumps(inputs.get("headers", {}), sort_keys=True))
        if key in _tried:
            return json.dumps({"error": "Already tried this exact request — change something."})
        _tried.add(key)

        # Audit log + scope check
        in_scope = _check_scope(url, scope, oos, target)
        if not in_scope:
            if mem: mem.audit_log(target, "http_request_blocked", url, method, 0, in_scope=False)
            return json.dumps({"error": "Out of scope — request blocked.", "url": url})

        try:
            resp = requests.request(
                method, url,
                headers=inputs.get("headers", {}),
                data=inputs.get("body"),
                timeout=inputs.get("timeout", 15),
                allow_redirects=True, verify=False,
            )
            if mem: mem.audit_log(target, "http_request", url, method, resp.status_code, in_scope=True)
            return json.dumps({
                "status":  resp.status_code,
                "headers": dict(resp.headers),
                "body":    resp.text[:4000],
                "url":     resp.url,
            })
        except Exception as e:
            return json.dumps({"error": str(e)})

    # ── run_command ──────────────────────────────────────────────────────────
    if name == "run_command":
        cmd     = inputs["command"]
        timeout = inputs.get("timeout", 60)
        key     = (name, cmd)
        if key in _tried:
            return json.dumps({"error": "Already ran this exact command."})
        _tried.add(key)
        try:
            result = subprocess.run(cmd, shell=True, capture_output=True,
                                    text=True, timeout=timeout, errors="replace")
            return json.dumps({"output": (result.stdout + result.stderr)[:5000],
                               "returncode": result.returncode})
        except subprocess.TimeoutExpired:
            return json.dumps({"error": f"Command timed out after {timeout}s"})
        except Exception as e:
            return json.dumps({"error": str(e)})

    # ── file_read / file_write ───────────────────────────────────────────────
    if name == "file_read":
        path  = inputs["path"]
        limit = inputs.get("lines", 200)
        try:
            with open(path, "r", errors="replace") as f:
                lines = f.readlines()
            return "".join(lines[:limit])
        except Exception as e:
            return json.dumps({"error": str(e)})

    if name == "file_write":
        try:
            os.makedirs(os.path.dirname(os.path.abspath(inputs["path"])), exist_ok=True)
            with open(inputs["path"], "w") as f:
                f.write(inputs["content"])
            return json.dumps({"ok": True, "path": inputs["path"]})
        except Exception as e:
            return json.dumps({"error": str(e)})

    # ── save_finding (with auto-validate + auto-verify + dedup + memory) ─────
    if name == "save_finding":
        # Dedup against memory
        if mem and mem.is_duplicate(target, inputs.get("vuln_type",""), inputs.get("location","")):
            return json.dumps({
                "skipped": True,
                "reason": "duplicate of an earlier finding (already on file in hunt memory)",
            })

        fid = len(findings) + 1
        finding = {
            "id":              fid,
            "severity":        inputs["severity"],
            "vuln_type":       inputs["vuln_type"],
            "location":        inputs["location"],
            "description":     inputs["description"],
            "evidence":        inputs.get("evidence", ""),
            "recommendation":  inputs.get("recommendation", ""),
            "bounty_estimate": inputs.get("bounty_estimate", ""),
            "timestamp":       datetime.now().isoformat(),
            "pocs":            [],
            "request_method":  inputs.get("request_method", ""),
            "request_url":     inputs.get("request_url", ""),
            "request_headers": inputs.get("request_headers", {}),
            "request_body":    inputs.get("request_body", ""),
            "expected_signal": inputs.get("expected_signal", ""),
        }
        findings.append(finding)
        sev = inputs["severity"]
        col = {"CRITICAL":"red","HIGH":"yellow","MEDIUM":"cyan","LOW":"white","INFO":"dim"}.get(sev,"white")
        log(c(f"  [FINDING #{fid}] {sev}: {inputs['vuln_type']} @ {inputs['location']}", col))

        # ── Auto-validate via 7-Question Gate ────────────────────────────────
        verdict = validate_finding_gate(finding, scope=scope, oos=oos)
        apply_verdict(finding, verdict)
        gate_msg = f"Gate: {verdict['verdict']}"
        if verdict["gate_failed"]:
            gate_msg += f" (failed Q{verdict['gate_failed']})"
        log(c(f"    → {gate_msg} | {'; '.join(verdict['reasons'])[:140]}",
              "green" if verdict["verdict"] == "PASS" else "yellow"))

        # ── Auto-verify if request data provided ─────────────────────────────
        verified = None
        if finding["request_method"] and finding["request_url"]:
            verified = _verify_finding_inline(finding, scope, oos, target, mem)
            finding["confirmed"] = bool(verified.get("confirmed"))

        # ── Persist to memory ────────────────────────────────────────────────
        if mem:
            mem.record_finding(target, finding)
            mem.record_test(target, finding["location"], finding["vuln_type"], outcome=verdict["verdict"])

        # ── Auto-chain executor: when finding PASSES, fire chain probes ──────
        chain_summary = []
        if verdict["verdict"] == "PASS" and not context.get("_in_chain_exec"):
            try:
                # Re-entrancy guard — chains shouldn't trigger more chains
                context["_in_chain_exec"] = True
                outcomes = chain_engine.auto_execute_chains(
                    finding,
                    dispatcher=lambda n, i, f, o, c: _dispatch(n, i, f, o, c),
                    findings_list=findings,
                    output_dir=output_dir,
                    scope=scope, oos=oos, max_chains=3,
                )
                context.pop("_in_chain_exec", None)
                for o in outcomes:
                    chain_summary.append({
                        "name": o.get("name"),
                        "executed": o.get("executed"),
                        "confirmed": o.get("confirmed"),
                        "final_severity": o.get("final_severity"),
                    })
                confirmed_chains = [o for o in outcomes if o.get("confirmed")]
                if confirmed_chains:
                    log(c(f"    → CHAIN CONFIRMED: {confirmed_chains[0]['name']} "
                          f"(severity bumped to {finding['severity']})", "red"))
            except Exception as e:
                log(f"chain executor error: {e}", level="warn")

        return json.dumps({
            "finding_id":  fid,
            "ok":          True,
            "verdict":     verdict["verdict"],
            "gate_failed": verdict["gate_failed"],
            "reasons":     verdict["reasons"][:5],
            "verified":    verified,
            "chain_outcomes": chain_summary,
            "current_severity": finding["severity"],
            "next_step":   ("call sibling_probe to hunt for the same bug on adjacent endpoints "
                            "(A→B method) — and review chain_outcomes above"
                            if verdict["verdict"] == "PASS" else
                            "find a stronger PoC or move on — this finding will not score"),
        })

    # ── verify_finding ───────────────────────────────────────────────────────
    if name == "verify_finding":
        fid = inputs["finding_id"]
        finding = next((f for f in findings if f["id"] == fid), None)
        if not finding:
            return json.dumps({"error": f"Finding #{fid} not found"})
        # Override request fields if Claude passed fresh ones
        for k in ("request_method","request_url","request_headers","request_body","expected_signal"):
            if k.replace("request_", "") in inputs or k in inputs:
                finding[k] = inputs.get(k, finding.get(k, ""))
        result = _verify_finding_inline(finding, scope, oos, target, mem)
        finding["confirmed"] = bool(result.get("confirmed"))
        return json.dumps(result)

    # ── validate_finding ─────────────────────────────────────────────────────
    if name == "validate_finding":
        fid = inputs["finding_id"]
        finding = next((f for f in findings if f["id"] == fid), None)
        if not finding:
            return json.dumps({"error": f"Finding #{fid} not found"})
        verdict = validate_finding_gate(finding, scope=scope, oos=oos)
        apply_verdict(finding, verdict)
        return json.dumps(verdict)

    # ── sibling_probe (A→B method) ───────────────────────────────────────────
    if name == "sibling_probe":
        base_url   = inputs["base_url"]
        vuln_class = inputs["vuln_class"]
        headers    = inputs.get("headers", {})
        id_value   = inputs.get("id_value", "")
        id_alt     = inputs.get("id_alt", "")

        siblings = _generate_sibling_urls(base_url, id_value=id_value, id_alt=id_alt)
        log(c(f"  [SIBLING] {vuln_class} → probing {len(siblings)} adjacent endpoints", "cyan"))

        hits: list[dict] = []
        for url in siblings:
            if not _check_scope(url, scope, oos, target):
                continue
            if mem and mem.was_tested(target, url, vuln_class, max_age_days=1):
                continue
            try:
                r = requests.get(url, headers=headers, timeout=8, verify=False, allow_redirects=False)
                if mem:
                    mem.audit_log(target, "sibling_probe", url, "GET", r.status_code, in_scope=True)
                    mem.record_test(target, url, vuln_class, outcome=f"sibling:{r.status_code}")
                interesting = (
                    r.status_code in (200, 201) and len(r.text) > 50
                ) or "admin" in r.text.lower()[:500] or "private" in r.text.lower()[:500]
                if interesting:
                    hits.append({"url": url, "status": r.status_code, "len": len(r.text),
                                 "preview": r.text[:300]})
            except Exception:
                pass

        return json.dumps({"vuln_class": vuln_class, "siblings_tested": len(siblings),
                           "interesting": hits[:10],
                           "next_step": ("Replicate the original PoC against each interesting URL "
                                          "with verify_finding. Each successful one is its own paid bug.")})

    # ── recall_pattern ───────────────────────────────────────────────────────
    if name == "recall_pattern":
        if not mem:
            return json.dumps({"patterns": [], "note": "memory disabled"})
        patterns = mem.patterns_for(inputs.get("tech_stack", ""), limit=15)
        return json.dumps({"tech_stack": inputs.get("tech_stack", ""), "patterns": patterns})

    # ── generate_poc ─────────────────────────────────────────────────────────
    if name == "generate_poc":
        fid = inputs["finding_id"]
        for f in findings:
            if f["id"] == fid:
                f["pocs"].append({"type": inputs["poc_type"], "code": inputs["code"],
                                  "description": inputs.get("description", "")})
                poc_path = os.path.join(output_dir, f"poc_{fid}.{inputs['poc_type']}")
                try:
                    with open(poc_path, "w") as fh:
                        fh.write(inputs["code"])
                    log(c(f"  [PoC] Saved poc_{fid}.{inputs['poc_type']}", "green"))
                except Exception:
                    pass
                break
        return json.dumps({"ok": True})

    # ── write_and_run_script ─────────────────────────────────────────────────
    if name == "write_and_run_script":
        language = inputs.get("language", "python")
        filename = inputs.get("filename", "exploit")
        code     = inputs["code"]
        timeout  = inputs.get("timeout", 60)
        args     = inputs.get("args", "")
        if language == "python" and not filename.endswith(".py"):  filename += ".py"
        if language == "bash"   and not filename.endswith(".sh"):  filename += ".sh"

        script_path = os.path.join(output_dir, filename)
        try:
            with open(script_path, "w", encoding="utf-8") as fh:
                fh.write(code)
        except Exception as e:
            return json.dumps({"error": f"write failed: {e}"})

        cmd = (f'python "{script_path}" {args}' if language == "python"
               else f'bash "{script_path}" {args}')
        try:
            result = subprocess.run(cmd, shell=True, capture_output=True,
                                    text=True, timeout=timeout, errors="replace")
            return json.dumps({
                "script_path": script_path,
                "returncode":  result.returncode,
                "output":      (result.stdout + result.stderr)[:8000],
            })
        except subprocess.TimeoutExpired:
            return json.dumps({"error": f"timed out after {timeout}s", "script_path": script_path})
        except Exception as e:
            return json.dumps({"error": str(e)})

    # ── load_exploit_template ────────────────────────────────────────────────
    if name == "load_exploit_template":
        try:
            from core.exploit_templates import TEMPLATES
        except ImportError:
            return json.dumps({"error": "exploit_templates module not found"})
        tname = inputs.get("template", "")
        params = inputs.get("params", {})
        if tname not in TEMPLATES:
            return json.dumps({"error": f"Unknown template {tname!r}",
                               "available": list(TEMPLATES.keys())})
        code = TEMPLATES[tname]
        for k, v in params.items():
            v_str = repr(v) if isinstance(v, list) else str(v)
            code = code.replace(f"{{{k.upper()}}}", v_str)
            code = code.replace(f"{{{k}}}", v_str)
        script_path = os.path.join(output_dir, f"{tname}.py")
        try:
            with open(script_path, "w", encoding="utf-8") as fh:
                fh.write(code)
        except Exception as e:
            return json.dumps({"error": f"write failed: {e}"})
        if not inputs.get("run", True):
            return json.dumps({"code": code[:1000], "script_path": script_path, "ran": False})
        try:
            result = subprocess.run(f'python "{script_path}"', shell=True, capture_output=True,
                                    text=True, timeout=120, errors="replace")
            return json.dumps({
                "template":    tname,
                "script_path": script_path,
                "returncode":  result.returncode,
                "output":      (result.stdout + result.stderr)[:8000],
            })
        except subprocess.TimeoutExpired:
            return json.dumps({"error": "Template execution timed out"})
        except Exception as e:
            return json.dumps({"error": str(e)})

    # ── log_intuition ────────────────────────────────────────────────────────
    if name == "log_intuition":
        if not mem:
            return json.dumps({"error": "memory disabled — intuition not saved"})
        try:
            jid = mem.log_intuition(
                target,
                inputs.get("observation", ""),
                where_seen=inputs.get("where_seen", ""),
                follow_up=inputs.get("follow_up", ""),
                priority=int(inputs.get("priority", 3)),
            )
            log(c(f"  [JOURNAL #{jid}] P{inputs.get('priority',3)} "
                  f"{inputs.get('observation','')[:90]}", "magenta"))
            return json.dumps({"journal_id": jid, "ok": True,
                               "next_step": "Continue current hypothesis. We'll loop back to this if it pays off."})
        except Exception as e:
            return json.dumps({"error": str(e)})

    # ── analyze_js ──────────────────────────────────────────────────────────
    if name == "analyze_js":
        url = inputs.get("page_url", "")
        if not _check_scope(url, scope, oos, target):
            return json.dumps({"error": "Out of scope — analysis blocked.", "url": url})
        try:
            scope_check = lambda u: _check_scope(u, scope, oos, target)
            result = js_analyzer.analyze_target(url, in_scope=scope_check,
                                                max_files=inputs.get("max_files", 60))
            # Promote derived findings to the running findings list
            for f in result.get("findings", []):
                f.setdefault("validated", False)
                f.setdefault("confirmed", False)
            return json.dumps({
                "page_url": url,
                "js_files_analyzed": result.get("js_files_analyzed", 0),
                "endpoints_found":   len(result.get("endpoints", [])),
                "secrets_found":     len(result.get("secrets", [])),
                "findings_emitted":  len(result.get("findings", [])),
                "endpoints":         result.get("endpoints", [])[:80],
                "secrets":           result.get("secrets", [])[:20],
                "graphql":           result.get("graphql", [])[:5],
                "websockets":        result.get("websockets", []),
                "internal_hosts":    result.get("internal_hosts", []),
                "next_step":         ("Test each endpoint with differential_check; "
                                       "verify each secret by calling the actual API."),
            })
        except Exception as e:
            return json.dumps({"error": str(e)})

    # ── differential_check ──────────────────────────────────────────────────
    if name == "differential_check":
        url = inputs.get("url", "")
        if not _check_scope(url, scope, oos, target):
            return json.dumps({"error": "Out of scope.", "url": url})
        try:
            res = diff_engine.differential_check(
                url,
                auth_header=inputs.get("auth_header", ""),
                cookies=inputs.get("cookies", ""),
                admin_header=inputs.get("admin_header", ""),
                admin_cookies=inputs.get("admin_cookies", ""),
            )
            # Auto-record any high-conf findings into memory
            if mem and res:
                for f in res:
                    f["confirmed"] = True
                    mem.record_finding(target, f)
                    findings.append({**f, "id": len(findings) + 1})
            return json.dumps({"differential_findings": res[:8],
                               "count": len(res),
                               "next_step": ("Each finding above already saved. "
                                              "Call save_finding() if you also want it in the report.")})
        except Exception as e:
            return json.dumps({"error": str(e)})

    # ── chain_suggestions ───────────────────────────────────────────────────
    if name == "chain_suggestions":
        fid = inputs.get("finding_id")
        finding = next((f for f in findings if f.get("id") == fid), None)
        if not finding:
            return json.dumps({"error": f"Finding #{fid} not found"})
        suggestions = chain_engine.suggest_chains(finding)
        if not suggestions:
            return json.dumps({"chains": [], "note": ("No canonical chains for this class. "
                                                       "Think manually about A→B escalation paths.")})
        # Compact form for prompt
        compact = []
        for s in suggestions:
            compact.append({
                "name":            s["name"],
                "probe_templates": s["probe_templates"],
                "params_hint":     s["params"],
                "final_severity":  s["final_severity"],
                "final_impact":    s["final_impact"],
            })
        return json.dumps({"finding_id": fid, "chains": compact,
                           "next_step": ("Pick the chain with highest final_severity, "
                                          "fire its probe template, and document the "
                                          "chained impact in the report.")})

    if name == "finish":
        return json.dumps({"done": True, "summary": inputs.get("summary", "")})

    return json.dumps({"error": f"Unknown tool: {name}"})


# ── Helpers ───────────────────────────────────────────────────────────────────
def _check_scope(url: str, scope: list[str], oos: list[str], target: str) -> bool:
    if not url:
        return False
    host = urlparse(url if "://" in url else f"http://{url}").hostname or ""
    h = host.lower()
    for entry in (oos or []):
        e = entry.strip().lower().lstrip("*.")
        if e and (e == h or h.endswith("." + e)):
            return False
    if scope:
        for entry in scope:
            e = entry.strip().lower().lstrip("*.")
            if e and (e == h or h.endswith("." + e)):
                return True
        return False
    if target:
        t_host = urlparse(target if "://" in target else f"http://{target}").hostname or ""
        if t_host.lower() == h or h.endswith("." + t_host.lower()):
            return True
    # Allow internal RFC1918 / metadata IPs (legitimate SSRF probes)
    if h in ("169.254.169.254", "127.0.0.1", "localhost") or h.startswith("metadata."):
        return True
    return False


def _verify_finding_inline(finding: dict, scope: list[str], oos: list[str],
                           target: str, mem) -> dict:
    """Replay a finding's HTTP request and check for the expected signal."""
    import requests
    method  = finding.get("request_method", "GET").upper()
    url     = finding.get("request_url", "")
    headers = finding.get("request_headers") or {}
    body    = finding.get("request_body", "")
    signal  = finding.get("expected_signal", "")

    if not url:
        return {"confirmed": False, "reason": "no request_url to replay"}
    if not _check_scope(url, scope, oos, target):
        return {"confirmed": False, "reason": "out of scope"}

    try:
        r = requests.request(method, url, headers=headers, data=body,
                             timeout=12, verify=False, allow_redirects=True)
    except Exception as e:
        return {"confirmed": False, "reason": f"replay failed: {e}"}

    if mem:
        mem.audit_log(target, "verify_finding", url, method, r.status_code, in_scope=True)

    body_text = r.text
    confirmed = False
    reason = ""

    if signal:
        confirmed = signal.lower() in body_text.lower()
        reason = f"expected signal {'found' if confirmed else 'NOT found'}: {signal[:80]}"
    else:
        # Heuristic: status 2xx + non-trivial response
        confirmed = r.status_code < 400 and len(body_text) > 50
        reason = f"status={r.status_code} body_len={len(body_text)}"

    fresh_evidence = (
        f"{method} {url}\n"
        f"-> {r.status_code} ({len(body_text)} bytes)\n"
        f"Response (first 600 bytes):\n{body_text[:600]}"
    )
    finding["fresh_evidence"]   = fresh_evidence
    finding["last_verified_at"] = datetime.now().isoformat()
    finding["last_verified_status"] = r.status_code

    return {
        "confirmed":  confirmed,
        "reason":     reason,
        "status":     r.status_code,
        "body_len":   len(body_text),
        "evidence":   fresh_evidence[:1500],
        "verified_at": finding["last_verified_at"],
    }


# ── Cost helpers ──────────────────────────────────────────────────────────────
def _cost(in_tok: int, out_tok: int, cache_read_tok: int = 0, cache_create_tok: int = 0) -> str:
    in_cost     = in_tok        * INPUT_COST_PER_M  / 1_000_000
    cache_read  = cache_read_tok* CACHED_COST_PER_M / 1_000_000
    cache_make  = cache_create_tok * (INPUT_COST_PER_M * 1.25) / 1_000_000   # Anthropic charges +25% to write
    out_cost    = out_tok       * OUTPUT_COST_PER_M / 1_000_000
    total = in_cost + cache_read + cache_make + out_cost
    return f"${total:.4f}"


# ── History compression ──────────────────────────────────────────────────────
def _compress(messages: list) -> list:
    """
    Compress old turns while preserving tool_use_id pairings in the kept tail.
    Anthropic requires each tool_use to be followed by a matching tool_result,
    so we never split a pair across the summary boundary.
    """
    if len(messages) <= KEEP_RECENT * 2:
        return messages

    # Find a safe split point: last index k where messages[k] is a "user" with no
    # pending tool_use response (i.e. messages[k-1] is not an assistant tool-call turn).
    cut = max(0, len(messages) - KEEP_RECENT * 2)
    while cut > 0:
        prev = messages[cut - 1]
        prev_content = prev.get("content")
        has_open_tool = (
            prev["role"] == "assistant"
            and isinstance(prev_content, list)
            and any(getattr(b, "type", None) == "tool_use" or
                    (isinstance(b, dict) and b.get("type") == "tool_use")
                    for b in prev_content)
        )
        if not has_open_tool:
            break
        cut -= 1

    if cut == 0:
        return messages

    old  = messages[:cut]
    keep = messages[cut:]

    parts = []
    for m in old:
        role = m["role"]
        content = m["content"]
        if isinstance(content, str):
            text = content[:200]
        elif isinstance(content, list):
            chunks = []
            for b in content:
                if isinstance(b, dict):
                    if b.get("type") == "tool_use":
                        chunks.append(f"→ {b.get('name','tool')}({str(b.get('input',{}))[:80]})")
                    elif b.get("type") == "tool_result":
                        chunks.append(f"← {str(b.get('content',''))[:120]}")
                    else:
                        chunks.append(str(b.get("text", b))[:120])
                else:
                    txt = getattr(b, "text", None)
                    if txt is not None:
                        chunks.append(txt[:120])
                    elif getattr(b, "type", "") == "tool_use":
                        chunks.append(f"→ {getattr(b,'name','tool')}({str(getattr(b,'input',{}))[:80]})")
            text = " | ".join(chunks)[:300]
        else:
            text = str(content)[:200]
        parts.append(f"[{role}] {text}")

    summary = ("COMPRESSED HISTORY (older turns — refer back if needed):\n"
               + "\n".join(parts))
    return [
        {"role": "user", "content": summary},
        {"role": "assistant", "content": "Acknowledged. Continuing with full prior context."},
        *keep,
    ]


# ── Ollama: VRAM detection + model recommendation ────────────────────────────
def detect_gpu_vram_mb() -> int:
    """Detect free VRAM in MB on the primary CUDA device. Returns 0 if no GPU/nvidia-smi."""
    candidates = ["nvidia-smi",
                  r"C:\Windows\System32\nvidia-smi.exe",
                  r"C:\Program Files\NVIDIA Corporation\NVSMI\nvidia-smi.exe"]
    for cmd in candidates:
        try:
            out = subprocess.run(
                [cmd, "--query-gpu=memory.free", "--format=csv,noheader,nounits"],
                capture_output=True, text=True, timeout=5, errors="replace",
            )
            if out.returncode == 0 and out.stdout.strip():
                first = out.stdout.strip().splitlines()[0].strip()
                return int(first)
        except (FileNotFoundError, subprocess.TimeoutExpired, ValueError, Exception):
            continue
    return 0


# Curated for security/code work, ordered roughly by quality-per-GB
OLLAMA_MODEL_FIT = [
    # (model_tag, approx_size_gb, min_free_vram_mb_required, notes)
    ("qwen2.5-coder:7b",       4.4, 5500, "Best for security + code in 7B class"),
    ("qwen2.5:7b",             4.4, 5500, "Strong general 7B"),
    ("llama3.1:8b",            4.7, 5500, "Solid general-purpose"),
    ("deepseek-coder-v2:lite", 5.5, 6500, "If you have ~7GB free"),
    ("mistral:7b",             4.1, 5000, "Older but reliable"),
    ("qwen2.5-coder:3b",       1.9, 2500, "Fits on small GPUs, weaker hunting"),
    ("llama3.2:3b",            2.0, 2500, "Fast but limited"),
    ("phi3:mini",              2.2, 2700, "Good at structured output"),
    ("qwen2.5:1.5b",           0.9, 1500, "Last-resort tiny model"),
]


def recommend_ollama_model(free_vram_mb: int = 0) -> dict:
    """Recommend the best model that fits this GPU. Returns dict with reasoning."""
    if free_vram_mb <= 0:
        free_vram_mb = detect_gpu_vram_mb()
    fits: list[tuple] = []
    for tag, size_gb, min_mb, note in OLLAMA_MODEL_FIT:
        if free_vram_mb == 0 or free_vram_mb >= min_mb:
            fits.append((tag, size_gb, min_mb, note))
    primary = fits[0] if fits else OLLAMA_MODEL_FIT[-1]
    return {
        "free_vram_mb":    free_vram_mb,
        "primary":         primary[0],
        "primary_size_gb": primary[1],
        "primary_note":    primary[3],
        "fits":            [{"model": t[0], "size_gb": t[1], "note": t[3]}
                            for t in fits[:6]],
        "pull_command":    f"ollama pull {primary[0]}",
    }


def best_num_ctx(free_vram_mb: int = 0, model_size_gb: float = 4.5) -> int:
    """Pick a num_ctx that fits in the remaining VRAM after model load."""
    if free_vram_mb <= 0:
        free_vram_mb = detect_gpu_vram_mb()
    if free_vram_mb == 0:
        return 4096
    remaining_mb = free_vram_mb - int(model_size_gb * 1024)
    if remaining_mb < 200:
        return 2048
    if remaining_mb < 600:
        return 4096
    if remaining_mb < 1300:
        return 8192
    if remaining_mb < 2500:
        return 16384
    return 32768


# ── Ollama agent (free local LLM, hunter-mode prompt) ────────────────────────
def run_ollama_agent(briefing: str, platform: str, opts: dict) -> list:
    import urllib.request
    import urllib.error

    model      = opts.get("local_ai", "qwen2.5-coder:7b")
    output_dir = opts.get("output_dir", "./hunter_output")
    max_turns  = min(opts.get("max_turns", 40), 50)
    target     = opts.get("target", "")
    os.makedirs(output_dir, exist_ok=True)

    ollama_url = opts.get("ollama_url", "http://localhost:11434")
    chat_url   = f"{ollama_url}/api/chat"

    # Adaptive context sizing
    vram = detect_gpu_vram_mb()
    # Estimate model size from tag (rough heuristic)
    model_size_gb = 4.5
    if ":7b" in model: model_size_gb = 4.5
    elif ":8b" in model: model_size_gb = 5.0
    elif ":3b" in model: model_size_gb = 2.0
    elif ":1.5b" in model: model_size_gb = 1.0
    num_ctx = best_num_ctx(vram, model_size_gb)
    log(c(f"Ollama: model={model} | free VRAM={vram}MB | num_ctx={num_ctx}", "cyan"))

    sys_blocks = build_system_prompt(platform, opts)
    sys_text = "\n\n".join(
        b["text"] for b in sys_blocks if isinstance(b, dict) and b.get("type") == "text"
    )
    # Keep system prompt under ~6K tokens for small-context models — truncate playbooks if needed
    if num_ctx <= 4096 and len(sys_text) > 8000:
        sys_text = sys_text[:8000] + "\n[truncated for VRAM-constrained context]"

    # Tighter scaffolding — small models need explicit JSON schema reminded every turn
    sys_text += """

═══ RESPONSE FORMAT (STRICT — output ONLY valid JSON, nothing before/after) ═══

You will issue ONE action per turn as a single JSON object.

Allowed actions:

{"action":"http_request","reasoning":"<one sentence>","method":"GET|POST|PUT|PATCH|DELETE","url":"...","headers":{},"body":"..."}
{"action":"run_command","reasoning":"...","command":"<shell cmd>","timeout":60}
{"action":"file_read","reasoning":"...","path":"<path>","lines":200}
{"action":"file_write","reasoning":"...","path":"<path>","content":"..."}
{"action":"write_script","reasoning":"...","filename":"x.py","code":"<full python>","timeout":60,"args":""}
{"action":"load_template","reasoning":"...","template":"jwt_advanced","params":{...}}
{"action":"save_finding","reasoning":"...","severity":"CRITICAL|HIGH|MEDIUM|LOW|INFO","vuln_type":"...","location":"https://...","description":"...","evidence":"...","recommendation":"...","request_method":"GET","request_url":"https://...","expected_signal":"<string in response that confirms vuln>"}
{"action":"verify_finding","reasoning":"...","finding_id":1,"request_method":"GET","request_url":"...","expected_signal":"..."}
{"action":"sibling_probe","reasoning":"...","base_url":"https://...","vuln_class":"IDOR","headers":{}}
{"action":"chain_suggest","reasoning":"...","finding_id":1}
{"action":"log_intuition","reasoning":"...","observation":"...","where_seen":"...","follow_up":"...","priority":3}
{"action":"analyze_js","reasoning":"...","page_url":"https://..."}
{"action":"differential_check","reasoning":"...","url":"https://...","auth_header":"...","cookies":""}
{"action":"finish","reasoning":"...","summary":"...","total_findings":N,"estimated_bounty":"$XXX-$YYY"}

Pick the SINGLE highest-leverage action. No prose. JSON only.
"""

    section(f"Phase 2 — LOCAL AI [{model}] — {platform.upper()}")
    findings: list = []
    mem = None if opts.get("no_memory") else get_memory()
    if mem and target: mem.open_run(target)
    context = {"target": target,
               "scope": opts.get("scope") or [],
               "oos":   opts.get("out_of_scope") or [],
               "memory": mem}

    messages = [{"role": "user", "content": briefing}]
    invalid_json_count = 0

    # Action name → dispatcher tool name mapping
    ACTION_TO_TOOL = {
        "http_request":       "http_request",
        "run_command":        "run_command",
        "file_read":          "file_read",
        "file_write":         "file_write",
        "write_script":       "write_and_run_script",
        "load_template":      "load_exploit_template",
        "save_finding":       "save_finding",
        "verify_finding":     "verify_finding",
        "sibling_probe":      "sibling_probe",
        "chain_suggest":      "chain_suggestions",
        "log_intuition":      "log_intuition",
        "analyze_js":         "analyze_js",
        "differential_check": "differential_check",
    }

    for turn in range(max_turns):
        payload = json.dumps({
            "model":    model,
            "messages": [{"role":"system","content":sys_text}] + messages,
            "stream":   False,
            "options":  {
                "temperature": 0.15,
                "num_predict": min(2500, num_ctx // 4),
                "num_ctx":     num_ctx,
            },
        }).encode()
        try:
            req = urllib.request.Request(chat_url, data=payload,
                                         headers={"Content-Type": "application/json"},
                                         method="POST")
            with urllib.request.urlopen(req, timeout=180) as resp:
                data = json.loads(resp.read().decode())
        except urllib.error.URLError as e:
            log(c(f"Ollama not reachable at {ollama_url}: {e}. Is `ollama serve` running?",
                  "red"), level="error")
            break
        except Exception as e:
            log(f"Ollama error: {e}", level="error")
            break

        raw = data.get("message", {}).get("content", "").strip()
        messages.append({"role": "assistant", "content": raw})

        # Parse the most-promising JSON object out of the response
        action = None
        candidates = re.findall(r"\{(?:[^{}]|\{[^{}]*\})*\}", raw, re.DOTALL)
        for chunk in candidates:
            try:
                obj = json.loads(chunk)
                if isinstance(obj, dict) and "action" in obj:
                    action = obj
                    break
            except Exception:
                pass
        if not action:
            invalid_json_count += 1
            log(f"  [Turn {turn+1}] no valid JSON action (#{invalid_json_count})", level="warn")
            if invalid_json_count >= 3:
                log(c("  [Abort] model repeatedly fails to emit valid JSON — "
                      "try a more capable model (qwen2.5-coder:7b, llama3.1:8b)",
                      "red"), level="error")
                break
            messages.append({"role": "user",
                             "content": "ERROR: response was not valid JSON. Output ONLY a single JSON object."})
            continue
        invalid_json_count = 0

        act = action.get("action", "")
        rsn = action.get("reasoning", "")
        log(c(f"  [Turn {turn+1}/{max_turns}] {act}: {rsn[:80]}", "cyan"))

        if act == "finish":
            log(c(f"  [Done] {action.get('summary','')[:200]}", "green"))
            break

        tool_name = ACTION_TO_TOOL.get(act, act)

        # Local schema fix-ups for small-model quirks
        if tool_name == "load_exploit_template" and "params" in action:
            action.setdefault("run", True)
        if tool_name == "save_finding":
            action.setdefault("severity", "MEDIUM")
            action.setdefault("evidence", "")
        if tool_name == "write_and_run_script":
            action.setdefault("language", "python")
            action.setdefault("filename", f"ollama_t{turn}.py")

        result_text = _dispatch(tool_name, action, findings, output_dir, context)
        # Truncate long results — small models choke on big context
        truncated = result_text[: min(num_ctx * 2, 4000)]
        messages.append({"role": "user", "content": f"TOOL_RESULT: {truncated}"})

        # Compress messages aggressively for small contexts
        if turn > 0 and turn % 6 == 0 and len(messages) > 10:
            messages = _compress(messages)

    log(c(f"  Ollama agent done — {len(findings)} finding(s)", "green"), level="ok")
    return findings


# ── Main agent loop (Claude API) ──────────────────────────────────────────────
def run_agent(briefing: str, platform: str, opts: dict) -> list:
    """Drive the Claude exploit loop with caching, real-time validation, A→B probing."""
    import urllib3
    urllib3.disable_warnings()

    api_key = os.environ.get("ANTHROPIC_API_KEY", "")
    if not api_key:
        log(c("ANTHROPIC_API_KEY not set — skipping AI phase", "red"), level="error")
        return []
    if opts.get("no_ai"):
        log(c("--no-ai flag set — skipping Claude phase", "yellow"), level="warn")
        return []

    output_dir  = opts.get("output_dir", "./hunter_output")
    max_turns   = opts.get("max_turns", 80)
    target      = opts.get("target", "")
    sys_blocks  = build_system_prompt(platform, opts)

    try:
        import anthropic as _anthropic
    except ImportError:
        log(c("anthropic package not installed. pip install anthropic", "red"), level="error")
        return []

    os.makedirs(output_dir, exist_ok=True)
    client    = _anthropic.Anthropic(api_key=api_key)
    messages  = [{"role": "user", "content": briefing}]
    findings: list = []
    total_in = total_out = 0
    cache_read_total = cache_create_total = 0

    mem = None if opts.get("no_memory") else get_memory()
    if mem and target:
        mem.open_run(target)

    context = {
        "target": target,
        "scope":  opts.get("scope")  or [],
        "oos":    opts.get("out_of_scope") or [],
        "memory": mem,
    }

    section(f"Phase 2: Claude AI Engine [{platform.upper()}] — model={MODEL} max={max_turns} turns")

    # Adaptive budget + cost cap state
    hard_cost_cap   = float(opts.get("max_cost") or HARD_COST_CAP_USD_DEFAULT)
    findings_at_check = 0
    last_progress_turn = 0
    tool_failure_count: dict[str, int] = {}

    turn = 0
    while turn < max_turns:
        turn += 1
        if turn % COMPRESS_AFTER == 0:
            messages = _compress(messages)

        try:
            resp = client.messages.create(
                model      = MODEL,
                max_tokens = MAX_TOKENS,
                system     = sys_blocks,
                tools      = TOOLS,
                messages   = messages,
            )
        except _anthropic.APIError as e:
            log(c(f"API error: {e}", "red"), level="error")
            time.sleep(5); continue

        # Token + cache stats
        u = resp.usage
        total_in  += getattr(u, "input_tokens", 0)
        total_out += getattr(u, "output_tokens", 0)
        cache_read_total   += getattr(u, "cache_read_input_tokens", 0) or 0
        cache_create_total += getattr(u, "cache_creation_input_tokens", 0) or 0
        cost_str = _cost(total_in, total_out, cache_read_total, cache_create_total)
        # Hard cost cap
        cost_num = float(cost_str.replace("$",""))
        if cost_num >= hard_cost_cap:
            log(c(f"  [HARD CAP] reached ${cost_num:.4f} >= ${hard_cost_cap:.2f} — aborting", "red"))
            break

        tool_calls = []
        text_parts = []
        for block in resp.content:
            if block.type == "text":      text_parts.append(block.text)
            elif block.type == "tool_use": tool_calls.append(block)

        if text_parts:
            log(c(f"  [Turn {turn}] {' '.join(text_parts)[:140]}...", "dim"))

        messages.append({"role": "assistant", "content": resp.content})

        if resp.stop_reason == "end_turn" and not tool_calls:
            log(c(f"  [Done] no more tool calls. Cost: {cost_str} | "
                  f"cached_read: {cache_read_total} tok", "green"))
            break
        if not tool_calls:
            break

        # Execute tool calls (sequential — Anthropic requires matching tool_use_id pairs in order)
        tool_results = []
        done = False
        for tc in tool_calls:
            log(c(f"  [{tc.name}] {json.dumps(tc.input)[:100]}", "cyan"))
            result = _dispatch(tc.name, tc.input, findings, output_dir, context)

            # Track per-tool failure rate; if a tool keeps erroring, nudge a tactic switch
            try:
                parsed = json.loads(result) if isinstance(result, str) else {}
            except Exception:
                parsed = {}
            if isinstance(parsed, dict) and parsed.get("error"):
                tool_failure_count[tc.name] = tool_failure_count.get(tc.name, 0) + 1
                if tool_failure_count[tc.name] >= MAX_TOOL_FAILURES:
                    result_obj = parsed if isinstance(parsed, dict) else {}
                    result_obj["hint"] = (f"This tool has failed {tool_failure_count[tc.name]} times. "
                                          f"Stop using it for this hypothesis — switch templates or move on.")
                    result = json.dumps(result_obj)

            if tc.name == "finish":
                log(c(f"  [Finish] {tc.input.get('summary','')[:200]}", "green"))
                log(c(f"  Total cost: {cost_str} | findings: {len(findings)} | "
                      f"cache_read: {cache_read_total}tk cache_create: {cache_create_total}tk",
                      "magenta"))
                done = True

            tool_results.append({
                "type":        "tool_result",
                "tool_use_id": tc.id,
                "content":     result[:6000],
            })

        messages.append({"role": "user", "content": tool_results})

        # Adaptive turn budget: extend on confirmed-finding progress, abort on stall
        confirmed_now = sum(1 for f in findings if f.get("confirmed"))
        if confirmed_now > findings_at_check:
            extra = (confirmed_now - findings_at_check) * PROGRESS_BONUS_TURNS
            max_turns = min(max_turns + extra, opts.get("max_turns", 80) * 3)
            log(c(f"  [Progress] +{confirmed_now - findings_at_check} confirmed → "
                  f"max_turns extended to {max_turns}", "green"))
            findings_at_check = confirmed_now
            last_progress_turn = turn
        elif turn - last_progress_turn >= NO_PROGRESS_KILL_AFTER and confirmed_now == 0:
            log(c(f"  [Stall] {NO_PROGRESS_KILL_AFTER} turns w/o progress and 0 confirmed — aborting",
                  "yellow"))
            break

        if done:
            break

    log(c(f"\n[HUNT COMPLETE] {len(findings)} findings | "
          f"Cost: {_cost(total_in, total_out, cache_read_total, cache_create_total)} | "
          f"cache_read: {cache_read_total}tk | cache_create: {cache_create_total}tk", "magenta"))
    return findings
