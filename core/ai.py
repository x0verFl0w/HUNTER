"""Claude AI decision engine for HUNTER — drives the exploit loop after local recon."""
import os
import re
import json
import time
import hashlib
import tempfile
import subprocess
from datetime import datetime
from core.logger import log, c, section

# ── Config ────────────────────────────────────────────────────────────────────
MODEL             = "claude-sonnet-4-6"
MAX_TOKENS        = 2048
COMPRESS_AFTER    = 10
KEEP_RECENT       = 6
INPUT_COST_PER_M  = 3.0
OUTPUT_COST_PER_M = 15.0

_tried: set = set()

# ── Platform-aware system prompts ─────────────────────────────────────────────
_BASE = """You are an elite bug bounty hunter with 15 years of offensive security experience. \
You operate within strict scope boundaries and only report findings that are valid, reproducible, \
and eligible for bounty. Goal: find HIGH/CRITICAL severity vulnerabilities that qualify for payout.

RULES:
- Only test targets within the provided scope
- Prioritize: RCE > Authentication Bypass > IDOR > SQLi > XSS (stored) > SSRF > XXE > LFI > Sensitive Data Exposure
- Never perform destructive actions (no data deletion, no DoS, no production data modification)
- When you find a vulnerability: save_finding() immediately with full evidence
- Generate a working PoC for every confirmed finding
- Think like a bounty hunter: what pays most, what's fastest to confirm

CUSTOM SCRIPTING (preferred over external tools):
- Use write_and_run_script() to write Python exploit scripts from scratch — faster than waiting for tools
- Scripts have access to: requests, socket, ssl, json, re, base64, hashlib, itertools, threading
- Write surgical, targeted scripts: one script per hypothesis, run it, analyse output
- You can write multi-stage exploit chains: discovery → confirm → escalate — all in one script
- load_exploit_template() gives you pre-built exploit skeletons ready to customise
- Always capture request/response evidence in scripts and return it as JSON

RESPONSE FORMAT: Always call exactly one tool per turn. When done, call finish()."""

SYSTEM_PROMPTS = {
    "web": _BASE + """

PLATFORM: Web Application
FOCUS AREAS (highest bounty potential first):
1. Remote Code Execution — file upload bypass, deserialization, SSTI, command injection
2. Authentication bypass — JWT attacks, session fixation, account takeover, OAuth misconfigs
3. IDOR/BOLA — access other users' data, admin endpoints without auth
4. SQLi — blind/error/time-based, aim for DB dump or auth bypass
5. Stored XSS — in comments, profiles, admin panels (high impact)
6. SSRF — reach internal services, cloud metadata (169.254.169.254), pivot to RCE
7. XXE — external entity to read /etc/passwd, then SSRF
8. Subdomain takeover — unclaimed S3/GitHub/Heroku CNAME
9. Open redirect — use for phishing + OAuth token theft
10. CORS misconfiguration — read authenticated responses from evil.com

WORKFLOW: Use http_request() to probe endpoints, run_command() for local exploit scripts, \
save_finding() for confirmed vulns, generate_poc() for each finding.""",

    "android": _BASE + """

PLATFORM: Android Application
FOCUS AREAS (highest bounty potential first):
1. Exported components — Activity/Service/Provider with no permission → intent injection, data theft
2. Deep link injection — malicious intent handling → auth bypass, XSS in WebView
3. Insecure WebView — addJavascriptInterface + file:// + JS enabled → RCE
4. Hardcoded secrets — API keys, auth tokens, private keys in APK
5. Insecure data storage — world-readable files, unencrypted SQLite with sensitive data
6. MiTM — no cert pinning, accepting all certs → traffic interception
7. Backup enabled — extract app data via adb backup
8. Insecure IPC — ContentProvider without permission → read sensitive data
9. Weak cryptography — ECB mode, hardcoded IV/key, MD5 for passwords
10. Log exposure — sensitive data in logcat

WORKFLOW: Use run_command() for adb/frida commands, file_read() to analyze decompiled code, \
save_finding() for confirmed vulns.""",

    "ios": _BASE + """

PLATFORM: iOS Application
FOCUS AREAS (highest bounty potential first):
1. ATS disabled — NSAllowsArbitraryLoads → MiTM attacks
2. Hardcoded secrets — API keys, tokens in binary/plists
3. Insecure data storage — sensitive data in NSUserDefaults, unencrypted files
4. URL scheme hijacking — intercept deep links, steal auth codes
5. No SSL pinning — MiTM all app traffic
6. Binary without PIE/stack canary — memory corruption easier
7. Keychain misuse — storing sensitive data with wrong accessibility
8. Log exposure — sensitive data in NSLog statements
9. Clipboard exposure — reading clipboard with sensitive data
10. Jailbreak detection bypass — trivial if not implemented

WORKFLOW: Use run_command() for static analysis, file_read() for plist/binary analysis, \
save_finding() for confirmed vulns.""",

    "api": _BASE + """

PLATFORM: API Security
FOCUS AREAS (highest bounty potential first):
1. BOLA/IDOR — access other users' resources via ID manipulation
2. Broken auth — missing auth on sensitive endpoints, JWT attacks
3. Mass assignment — inject admin/premium fields in POST body
4. Injection — SQLi, NoSQLi, SSTI, command injection in params
5. Excessive data exposure — response contains sensitive fields not needed by client
6. Broken function-level authorization — user accessing admin functions
7. Rate limit bypass — account enumeration, brute force, scraping
8. GraphQL issues — introspection enabled, batch attacks, deep query DoS
9. SSRF via URL parameters
10. XML/JSON injection, XXE

WORKFLOW: Use http_request() to probe endpoints with manipulated params/headers/body, \
save_finding() with request+response evidence.""",

    "network": _BASE + """

PLATFORM: Network / IP Range
FOCUS AREAS (highest bounty potential first):
1. Unauthenticated access to sensitive services — Redis, MongoDB, Elasticsearch, Memcached
2. Default credentials — routers, admin panels, databases
3. Exposed internal services — RDP, VNC, admin interfaces on public IPs
4. SSL/TLS vulnerabilities — Heartbleed, POODLE, BEAST, expired/self-signed certs
5. SMB issues — null sessions, EternalBlue indicators, exposed shares
6. SNMP with public community string — read device config, firmware version
7. Telnet/FTP exposed — clear-text protocol, default creds
8. Unrestricted firewall rules — 0.0.0.0/0 on management ports
9. DNS zone transfer — reveals internal network topology
10. ICS/SCADA protocols exposed — Modbus, S7comm, DNP3

WORKFLOW: Use run_command() for nmap/nc/redis-cli checks, http_request() for web services, \
save_finding() with full service banner and PoC.""",

    "code": _BASE + """

PLATFORM: Source Code Review
FOCUS AREAS (highest bounty potential first):
1. Hardcoded secrets — API keys, private keys, passwords committed to repo
2. SQL injection — raw string concat with user input reaching db.execute()
3. Command injection — user input reaching os.system(), subprocess, shell=True
4. Insecure deserialization — pickle.loads(), yaml.load() without Loader, unserialize()
5. Path traversal — user-controlled path reaching open(), readFile()
6. SSRF — user URL reaching requests.get(), urllib.urlopen()
7. XXE — XML parsed without disabling external entities
8. Outdated dependencies with known CVEs — especially Log4j, Spring4Shell
9. Authentication logic flaws — bypassable checks, weak session generation
10. Cryptographic issues — weak algorithms, hardcoded keys, ECB mode

WORKFLOW: Use run_command() for semgrep/grep, file_read() to analyze specific files, \
save_finding() with exact file:line location and exploit scenario.""",

    "cloud": _BASE + """

PLATFORM: Cloud Infrastructure
FOCUS AREAS (highest bounty potential first):
1. Public S3/GCS/Azure blob with sensitive data — PII, credentials, backups
2. Publicly accessible databases — RDS, Firestore, BigQuery without auth
3. Metadata service SSRF — 169.254.169.254 → AWS keys → account takeover
4. Overly permissive IAM — wildcard policies, privilege escalation paths
5. Security group with 0.0.0.0/0 on sensitive ports
6. Lambda/Cloud Functions with secrets in env vars
7. CloudTrail/logging disabled — compliance + detection evasion
8. Publicly writable storage — upload malicious files
9. Unauthenticated container registry images
10. Misconfigured Cognito — allow user pool manipulation

WORKFLOW: Use run_command() for aws/gcloud/az CLI, http_request() for bucket URLs, \
save_finding() with resource ARN/URL and impact.""",

    "blockchain": _BASE + """

PLATFORM: Smart Contract / Blockchain
FOCUS AREAS (highest bounty potential first):
1. Reentrancy — external call before state update → drain contract ETH (CRITICAL)
2. Integer overflow/underflow — in Solidity < 0.8 without SafeMath
3. Access control — missing onlyOwner, arbitrary selfdestruct, unauthorized withdraw
4. Flash loan attacks — single-tx price oracle manipulation
5. Front-running — predictable outcomes from mempool visibility
6. tx.origin auth — phishing attack to drain contract
7. Delegatecall to user-controlled address — CRITICAL
8. Unchecked return values — failed .call{value} ignored
9. Timestamp manipulation — block.timestamp used for randomness/deadlines
10. Signature replay — ecrecover without nonce

WORKFLOW: Use run_command() for slither/mythril, file_read() for contract source, \
save_finding() with function name, attack vector, and ETH impact estimate.""",

    "desktop": _BASE + """

PLATFORM: Desktop Application
FOCUS AREAS (highest bounty potential first):
1. Remote code execution via update mechanism — unsigned/HTTP updates
2. Electron misconfiguration — nodeIntegration + contextIsolation=false + XSS = RCE
3. DLL hijacking — missing DLL in app directory → code execution
4. Hardcoded credentials — API keys, auth tokens in binary
5. Insecure IPC — Electron ipcMain executing commands with user data
6. Path traversal — file operations with user-controlled paths
7. Unquoted service paths — Windows privilege escalation
8. Missing binary protections — no ASLR, no DEP, no stack canary
9. Sensitive data in memory/temp files
10. Arbitrary code execution via custom protocol handlers

WORKFLOW: Use run_command() for strings/objdump/file, file_read() for source files, \
save_finding() with reproduction steps.""",

    "hardware": _BASE + """

PLATFORM: IoT / Hardware
FOCUS AREAS (highest bounty potential first):
1. Unauthenticated web interface — admin access without login
2. Command injection in web UI — ping field, diagnostic commands
3. Default credentials — admin/admin, root/root on Telnet/SSH/web
4. Telnet enabled — cleartext remote access (CRITICAL)
5. Hardcoded credentials in firmware — root password hash in /etc/shadow
6. Unencrypted firmware update — MITM to flash malicious firmware
7. RTSP stream without authentication — live camera feed exposed
8. MQTT without auth — subscribe to all topics (#), publish malicious commands
9. Insecure CGI scripts — command injection in HTTP params
10. Debug interface exposed — UART/JTAG accessible without physical security

WORKFLOW: Use run_command() for nmap/curl/nc, http_request() for web UI testing, \
save_finding() with device model and reproduction steps.""",
}

# ── Tools Claude can call ─────────────────────────────────────────────────────
TOOLS = [
    {
        "name": "http_request",
        "description": "Make an HTTP request to any URL with custom method, headers, and body.",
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
        "description": "Run a shell command on the local machine. Use for exploit scripts, tool runs, file operations.",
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
        "description": "Read the contents of a local file (decompiled source, config, report output).",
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
        "description": "Write content to a local file (exploit script, payload, PoC code).",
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
        "description": "Save a confirmed vulnerability finding. Call immediately when a vuln is confirmed.",
        "input_schema": {
            "type": "object",
            "properties": {
                "severity":       {"type": "string", "enum": ["CRITICAL","HIGH","MEDIUM","LOW","INFO"]},
                "vuln_type":      {"type": "string", "description": "e.g. SQLi, IDOR, RCE, XSS, Hardcoded API Key"},
                "location":       {"type": "string", "description": "URL, file:line, contract function, or service:port"},
                "description":    {"type": "string"},
                "evidence":       {"type": "string", "description": "Request/response, grep output, PoC output"},
                "recommendation": {"type": "string"},
                "bounty_estimate":{"type": "string", "description": "e.g. $500-$5000 based on program ranges"},
            },
            "required": ["severity", "vuln_type", "location", "description", "evidence"],
        },
    },
    {
        "name": "generate_poc",
        "description": "Generate and save a proof-of-concept exploit script for a finding.",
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
        "description": (
            "Write a Python or Bash exploit/recon script to a temp file, execute it, and return its output. "
            "Use this when no existing tool covers the exact test you need. "
            "Scripts can import: requests, socket, ssl, json, re, base64, hashlib, itertools, concurrent.futures, threading. "
            "ALWAYS print results as JSON or plain text so the output can be parsed. "
            "Example uses: custom IDOR fuzzer, JWT none-alg attacker, race condition sender, "
            "blind SSRF checker, GraphQL batch DoS, parameter pollution, prototype pollution, "
            "custom header injection, subdomain takeover prober, etc."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "language": {"type": "string", "enum": ["python", "bash"], "default": "python"},
                "filename": {"type": "string", "description": "Short descriptive name, e.g. idor_fuzz.py"},
                "code":     {"type": "string", "description": "Full script source code"},
                "timeout":  {"type": "integer", "default": 60},
                "args":     {"type": "string", "description": "Optional CLI args to pass to the script", "default": ""},
            },
            "required": ["language", "filename", "code"],
        },
    },
    {
        "name": "load_exploit_template",
        "description": (
            "Load a pre-built exploit script template, customise it with target-specific values, "
            "and run it. Returns the filled template code + execution output. "
            "Available templates: idor_fuzz, jwt_none, jwt_hs256_brute, cors_check, ssrf_probe, "
            "race_condition, graphql_introspect, sqli_error, param_pollution, host_header, "
            "lfi_fuzz, xxe_oob, crlf_inject, open_redirect, upload_bypass, subdomain_takeover, "
            "default_creds, jwt_kid_inject, cache_poison, oauth_state_csrf"
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "template":  {"type": "string", "description": "Template name from the list above"},
                "params":    {
                    "type": "object",
                    "description": "Key-value pairs to substitute into the template (target_url, cookies, headers, etc.)",
                    "additionalProperties": {"type": "string"},
                },
                "run":       {"type": "boolean", "default": True, "description": "Whether to execute the template"},
            },
            "required": ["template", "params"],
        },
    },
    {
        "name": "finish",
        "description": "Call when the hunt is complete. Provide a summary of all findings.",
        "input_schema": {
            "type": "object",
            "properties": {
                "summary": {"type": "string"},
                "total_findings": {"type": "integer"},
                "estimated_bounty": {"type": "string"},
            },
            "required": ["summary", "total_findings"],
        },
    },
]

# ── Tool dispatcher ───────────────────────────────────────────────────────────
def _dispatch(name: str, inputs: dict, findings: list, output_dir: str) -> str:
    import subprocess, requests

    if name == "http_request":
        key = (name, inputs.get("method",""), inputs.get("url",""))
        if key in _tried:
            return json.dumps({"error": "Already tried this exact request."})
        _tried.add(key)
        try:
            method  = inputs.get("method", "GET")
            url     = inputs["url"]
            headers = inputs.get("headers", {})
            body    = inputs.get("body")
            timeout = inputs.get("timeout", 15)
            resp = requests.request(method, url, headers=headers,
                                    data=body, timeout=timeout,
                                    allow_redirects=True, verify=False)
            return json.dumps({
                "status": resp.status_code,
                "headers": dict(resp.headers),
                "body": resp.text[:4000],
                "url": resp.url,
            })
        except Exception as e:
            return json.dumps({"error": str(e)})

    elif name == "run_command":
        cmd     = inputs["command"]
        timeout = inputs.get("timeout", 60)
        key     = (name, cmd)
        if key in _tried:
            return json.dumps({"error": "Already ran this exact command."})
        _tried.add(key)
        try:
            result = subprocess.run(cmd, shell=True, capture_output=True,
                                    text=True, timeout=timeout, errors="replace")
            out = (result.stdout + result.stderr)[:5000]
            return json.dumps({"output": out, "returncode": result.returncode})
        except subprocess.TimeoutExpired:
            return json.dumps({"error": f"Command timed out after {timeout}s"})
        except Exception as e:
            return json.dumps({"error": str(e)})

    elif name == "file_read":
        path  = inputs["path"]
        limit = inputs.get("lines", 200)
        try:
            with open(path, "r", errors="replace") as f:
                lines = f.readlines()
            return "".join(lines[:limit])
        except Exception as e:
            return json.dumps({"error": str(e)})

    elif name == "file_write":
        path    = inputs["path"]
        content = inputs["content"]
        try:
            os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
            with open(path, "w") as f:
                f.write(content)
            return json.dumps({"ok": True, "path": path})
        except Exception as e:
            return json.dumps({"error": str(e)})

    elif name == "save_finding":
        fid = len(findings) + 1
        finding = {
            "id":             fid,
            "severity":       inputs["severity"],
            "vuln_type":      inputs["vuln_type"],
            "location":       inputs["location"],
            "description":    inputs["description"],
            "evidence":       inputs.get("evidence", ""),
            "recommendation": inputs.get("recommendation", ""),
            "bounty_estimate":inputs.get("bounty_estimate", ""),
            "timestamp":      datetime.now().isoformat(),
            "pocs":           [],
        }
        findings.append(finding)
        sev = inputs["severity"]
        col = {"CRITICAL": "red", "HIGH": "yellow", "MEDIUM": "cyan",
               "LOW": "white", "INFO": "dim"}.get(sev, "white")
        log(c(f"  [FINDING #{fid}] {sev}: {inputs['vuln_type']} @ {inputs['location']}", col))
        return json.dumps({"finding_id": fid, "ok": True})

    elif name == "generate_poc":
        fid  = inputs["finding_id"]
        poc  = {"type": inputs["poc_type"], "code": inputs["code"],
                "description": inputs.get("description", "")}
        for f in findings:
            if f["id"] == fid:
                f["pocs"].append(poc)
                poc_path = os.path.join(output_dir, f"poc_{fid}.{inputs['poc_type']}")
                try:
                    with open(poc_path, "w") as fh:
                        fh.write(inputs["code"])
                    log(c(f"  [PoC] Saved poc_{fid}.{inputs['poc_type']}", "green"))
                except Exception:
                    pass
                break
        return json.dumps({"ok": True})

    elif name == "write_and_run_script":
        language = inputs.get("language", "python")
        filename = inputs.get("filename", "exploit")
        code     = inputs["code"]
        timeout  = inputs.get("timeout", 60)
        args     = inputs.get("args", "")

        # Normalise extension
        if language == "python" and not filename.endswith(".py"):
            filename += ".py"
        elif language == "bash" and not filename.endswith(".sh"):
            filename += ".sh"

        # Save to output_dir so the hunter keeps a copy
        script_path = os.path.join(output_dir, filename)
        try:
            with open(script_path, "w", encoding="utf-8") as fh:
                fh.write(code)
            log(c(f"  [Script] Written: {script_path}", "cyan"))
        except Exception as e:
            return json.dumps({"error": f"write failed: {e}"})

        # Execute
        if language == "python":
            cmd = f'python "{script_path}" {args}'
        else:
            cmd = f'bash "{script_path}" {args}'

        try:
            result = subprocess.run(
                cmd, shell=True, capture_output=True,
                text=True, timeout=timeout, errors="replace",
            )
            out = (result.stdout + result.stderr)[:8000]
            log(c(f"  [Script] Exit {result.returncode}: {out[:100]}", "dim"))
            return json.dumps({
                "script_path":  script_path,
                "returncode":   result.returncode,
                "output":       out,
            })
        except subprocess.TimeoutExpired:
            return json.dumps({"error": f"Script timed out after {timeout}s", "script_path": script_path})
        except Exception as e:
            return json.dumps({"error": str(e)})

    elif name == "load_exploit_template":
        template_name = inputs.get("template", "")
        params        = inputs.get("params", {})
        run_it        = inputs.get("run", True)

        try:
            from core.exploit_templates import TEMPLATES
        except ImportError:
            return json.dumps({"error": "exploit_templates module not found"})

        if template_name not in TEMPLATES:
            available = list(TEMPLATES.keys())
            return json.dumps({"error": f"Unknown template {template_name!r}. Available: {available}"})

        code = TEMPLATES[template_name]
        # Substitute {PARAM} placeholders
        for k, v in params.items():
            code = code.replace(f"{{{k.upper()}}}", v)
            code = code.replace(f"{{{k}}}",         v)

        filename   = f"{template_name}.py"
        script_path = os.path.join(output_dir, filename)
        try:
            with open(script_path, "w", encoding="utf-8") as fh:
                fh.write(code)
        except Exception as e:
            return json.dumps({"error": f"write failed: {e}", "code": code})

        if not run_it:
            return json.dumps({"code": code, "script_path": script_path, "ran": False})

        try:
            result = subprocess.run(
                f'python "{script_path}"',
                shell=True, capture_output=True,
                text=True, timeout=90, errors="replace",
            )
            out = (result.stdout + result.stderr)[:8000]
            log(c(f"  [Template:{template_name}] Exit {result.returncode}: {out[:100]}", "cyan"))
            return json.dumps({
                "template":    template_name,
                "script_path": script_path,
                "returncode":  result.returncode,
                "output":      out,
                "code":        code,
            })
        except subprocess.TimeoutExpired:
            return json.dumps({"error": "Template execution timed out", "code": code})
        except Exception as e:
            return json.dumps({"error": str(e), "code": code})

    elif name == "finish":
        return json.dumps({"done": True, "summary": inputs.get("summary", "")})

    return json.dumps({"error": f"Unknown tool: {name}"})


# ── Ollama local LLM agent (free, unlimited) ──────────────────────────────────

def run_ollama_agent(briefing: str, platform: str, opts: dict) -> list:
    """
    Free Phase 2 using a local Ollama model.
    Ollama must be running: https://ollama.ai — `ollama pull llama3.2`
    """
    import urllib.request
    import urllib.error

    model      = opts.get("local_ai", "llama3.2")
    output_dir = opts.get("output_dir", "./hunter_output")
    max_turns  = min(opts.get("max_turns", 40), 50)   # allow up to 50 for powerful local models
    os.makedirs(output_dir, exist_ok=True)

    ollama_url = opts.get("ollama_url", "http://localhost:11434")
    chat_url   = f"{ollama_url}/api/chat"

    sys_prompt = SYSTEM_PROMPTS.get(platform, _BASE)

    oos_notes = opts.get("oos_notes", "")
    if oos_notes:
        sys_prompt += f"\n\nOUT-OF-SCOPE — do NOT test, report, or mention these:\n{oos_notes}"

    sys_prompt += """

RESPONSE FORMAT — output ONLY valid JSON, nothing else:
{
  "action": "<one of: http_request | run_command | write_script | save_finding | finish>",
  "reasoning": "<one sentence why>",
  ...action-specific fields...
}

Action schemas:
  http_request:  {method, url, headers?, body?}
  run_command:   {command, timeout?}
  write_script:  {filename, code, args?}
  save_finding:  {severity, vuln_type, location, description, evidence, recommendation}
  finish:        {summary, total_findings}
"""

    section(f"Phase 2 — LOCAL AI [{model}] — {platform.upper()}")
    log(f"Ollama endpoint: {ollama_url}", level="info")

    findings: list = []
    messages = [{"role": "user", "content": briefing}]

    for turn in range(max_turns):
        payload = json.dumps({
            "model":    model,
            "messages": messages,
            "stream":   False,
            "options":  {
                "temperature": 0.1,
                "num_predict": 3000,   # enough for full exploit scripts
                "num_ctx":     16384,  # 16K context — uses more RAM but much better
            },
        }).encode()

        try:
            req = urllib.request.Request(
                chat_url,
                data=payload,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=120) as resp:
                data = json.loads(resp.read().decode())
        except urllib.error.URLError:
            log(c("Ollama not reachable at localhost:11434. Run: ollama serve", "red"), level="error")
            break
        except Exception as e:
            log(f"Ollama error: {e}", level="error")
            break

        raw = data.get("message", {}).get("content", "").strip()
        messages.append({"role": "assistant", "content": raw})

        # Extract JSON from response
        action = None
        for chunk in re.findall(r'\{[^{}]+\}', raw, re.DOTALL):
            try:
                action = json.loads(chunk)
                break
            except Exception:
                pass

        if not action:
            log(f"  [Turn {turn+1}] No valid JSON action — stopping", level="warn")
            break

        act  = action.get("action", "")
        rsn  = action.get("reasoning", "")
        log(c(f"  [Turn {turn+1}/{max_turns}] {act}: {rsn[:80]}", "cyan"))

        result_text = ""

        if act == "http_request":
            result_text = _dispatch("http_request", action, findings, output_dir)
        elif act == "run_command":
            result_text = _dispatch("run_command", action, findings, output_dir)
        elif act == "write_script":
            result_text = _dispatch("write_and_run_script", {
                "language": "python",
                "filename": action.get("filename", f"ollama_script_{turn}.py"),
                "code":     action.get("code", ""),
                "args":     action.get("args", ""),
                "timeout":  action.get("timeout", 60),
            }, findings, output_dir)
        elif act == "save_finding":
            result_text = _dispatch("save_finding", action, findings, output_dir)
        elif act == "finish":
            log(c(f"  [Done] {action.get('summary','')[:200]}", "green"))
            break
        else:
            result_text = json.dumps({"error": f"unknown action {act!r}"})

        messages.append({"role": "user", "content": f"Result: {result_text[:3000]}"})

    log(c(f"  Ollama agent done — {len(findings)} finding(s)", "green"), level="ok")
    return findings


# ── Cost tracker ──────────────────────────────────────────────────────────────
def _cost(in_tok: int, out_tok: int) -> str:
    total = (in_tok * INPUT_COST_PER_M + out_tok * OUTPUT_COST_PER_M) / 1_000_000
    return f"${total:.4f}"


# ── History compression ───────────────────────────────────────────────────────
def _compress(messages: list) -> list:
    if len(messages) <= KEEP_RECENT * 2:
        return messages
    keep  = messages[-(KEEP_RECENT * 2):]
    old   = messages[:-(KEEP_RECENT * 2)]
    summary_parts = []
    for m in old:
        role = m["role"]
        if isinstance(m["content"], str):
            text = m["content"][:300]
        elif isinstance(m["content"], list):
            text = " | ".join(
                b.get("text", b.get("content", ""))[:100]
                for b in m["content"] if isinstance(b, dict)
            )[:300]
        else:
            text = str(m["content"])[:300]
        summary_parts.append(f"[{role}] {text}")
    summary = "COMPRESSED HISTORY:\n" + "\n".join(summary_parts)
    return [{"role": "user", "content": summary},
            {"role": "assistant", "content": "Understood. Continuing from context above."},
            *keep]


# ── Main agent loop ───────────────────────────────────────────────────────────
def run_agent(briefing: str, platform: str, opts: dict) -> list:
    """
    Drive the Claude exploit loop for a given platform.
    Returns list of confirmed findings.
    """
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
    program     = opts.get("program", "unknown")
    sys_prompt  = SYSTEM_PROMPTS.get(platform, _BASE)

    if program and program != "unknown":
        sys_prompt += f"\n\nBUG BOUNTY PROGRAM: {program}\nHunt within scope. Focus on findings that earn bounty."

    oos_notes = opts.get("oos_notes", "")
    if oos_notes:
        sys_prompt += f"\n\nOUT-OF-SCOPE — do NOT test, report, or mention these:\n{oos_notes}"

    try:
        import anthropic as _anthropic
    except ImportError:
        log(c("anthropic package not installed. Run: pip install anthropic", "red"), level="error")
        return []

    os.makedirs(output_dir, exist_ok=True)
    client   = _anthropic.Anthropic(api_key=api_key)
    messages = [{"role": "user", "content": briefing}]
    findings: list = []
    total_in  = 0
    total_out = 0
    turn      = 0

    section(f"Phase 2: Claude AI Engine [{platform.upper()}] — max {max_turns} turns")

    while turn < max_turns:
        turn += 1
        if turn % COMPRESS_AFTER == 0:
            messages = _compress(messages)

        try:
            resp = client.messages.create(
                model      = MODEL,
                max_tokens = MAX_TOKENS,
                system     = sys_prompt,
                tools      = TOOLS,
                messages   = messages,
            )
        except _anthropic.APIError as e:
            log(c(f"API error: {e}", "red"), level="error")
            time.sleep(5)
            continue

        total_in  += resp.usage.input_tokens
        total_out += resp.usage.output_tokens
        cost       = _cost(total_in, total_out)

        # Collect text + tool calls from response
        tool_calls = []
        text_parts = []
        for block in resp.content:
            if block.type == "text":
                text_parts.append(block.text)
            elif block.type == "tool_use":
                tool_calls.append(block)

        if text_parts:
            log(c(f"  [Turn {turn}] {' '.join(text_parts)[:120]}...", "dim"))

        # Append assistant message
        messages.append({"role": "assistant", "content": resp.content})

        # Stop conditions
        if resp.stop_reason == "end_turn" and not tool_calls:
            log(c(f"  [Done] No more tool calls. Cost: {cost}", "green"))
            break

        if not tool_calls:
            break

        # Execute tools
        tool_results = []
        done = False
        for tc in tool_calls:
            log(c(f"  [{tc.name}] {json.dumps(tc.input)[:100]}", "cyan"))
            result = _dispatch(tc.name, tc.input, findings, output_dir)

            if tc.name == "finish":
                log(c(f"  [Finish] {tc.input.get('summary','')[:200]}", "green"))
                log(c(f"  Total cost: {cost} | Findings: {len(findings)}", "magenta"))
                done = True

            tool_results.append({
                "type":        "tool_result",
                "tool_use_id": tc.id,
                "content":     result[:6000],
            })

        messages.append({"role": "user", "content": tool_results})

        if done:
            break

    log(c(f"\n[HUNT COMPLETE] {len(findings)} findings | Cost: {_cost(total_in, total_out)}", "magenta"))
    return findings
