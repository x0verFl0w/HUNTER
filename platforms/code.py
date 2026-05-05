"""
HUNTER — Source-code review bug bounty platform.

Covers: secret scanning, git history audit, dependency vulnerability scanning,
Semgrep SAST, language-specific SAST (Bandit / gosec / Slither),
dangerous-function grep, configuration file audit, GitHub exposure check,
advanced injection patterns, crypto/randomness weaknesses, zip slip /
path traversal / prototype pollution, race conditions / TOCTOU, and
extended SSRF / ORM / GraphQL / stored-XSS checks.
"""

import json
import os
import re
import tempfile
from pathlib import Path
from typing import Any

from core.logger import c, log, section
from core.utils import (
    _cmd_exists,
    _read_file,
    _run,
    _run_json,
    _tmp_write,
    slugify,
)

# ---------------------------------------------------------------------------
# Language detection by file extension
# ---------------------------------------------------------------------------
_EXT_LANG: dict[str, str] = {
    ".py":   "python",
    ".js":   "javascript",
    ".ts":   "typescript",
    ".go":   "go",
    ".java": "java",
    ".rb":   "ruby",
    ".php":  "php",
    ".cs":   "csharp",
    ".cpp":  "cpp",
    ".c":    "c",
    ".rs":   "rust",
    ".sol":  "solidity",
}

# ---------------------------------------------------------------------------
# Dangerous pattern definitions
# ---------------------------------------------------------------------------
_DANGEROUS_PATTERNS: list[dict[str, Any]] = [
    # SQL injection
    {"category": "SQLi",                  "severity": "HIGH",     "pattern": r"execute\s*\(\s*[fF]?['\"].*\+|cursor\.execute\s*\(.*\+|query\s*\(.*\+"},
    {"category": "SQLi",                  "severity": "HIGH",     "pattern": r'execute\s*\(\s*f["\']'},
    # Command injection
    {"category": "CommandInjection",      "severity": "CRITICAL", "pattern": r"os\.system\s*\(|subprocess\.(call|run|Popen)\s*\(.*shell\s*=\s*True"},
    {"category": "CommandInjection",      "severity": "CRITICAL", "pattern": r"\bexec\s*\(|\beval\s*\("},
    {"category": "CommandInjection",      "severity": "CRITICAL", "pattern": r"shell_exec\s*\(|`[^`]+\$"},
    # Path traversal
    {"category": "PathTraversal",         "severity": "HIGH",     "pattern": r"open\s*\(.*request\.|open\s*\(.*param|readFile\s*\(.*req\."},
    # XSS
    {"category": "XSS",                   "severity": "HIGH",     "pattern": r"\.innerHTML\s*=|\.outerHTML\s*=|document\.write\s*\("},
    {"category": "XSS",                   "severity": "MEDIUM",   "pattern": r"v-html\s*="},
    # Insecure deserialization
    {"category": "InsecureDeserialization","severity": "CRITICAL","pattern": r"pickle\.loads\s*\(|yaml\.load\s*\([^)]*\)(?!\s*,\s*Loader)"},
    {"category": "InsecureDeserialization","severity": "CRITICAL","pattern": r"unserialize\s*\("},
    {"category": "InsecureDeserialization","severity": "HIGH",    "pattern": r"ObjectInputStream"},
    # SSRF
    {"category": "SSRF",                  "severity": "HIGH",     "pattern": r"requests\.get\s*\(\s*(?:user|request|param|input|url)"},
    {"category": "SSRF",                  "severity": "HIGH",     "pattern": r"urllib\.request\.urlopen\s*\(\s*(?:user|request|param|url)"},
    {"category": "SSRF",                  "severity": "HIGH",     "pattern": r"fetch\s*\(\s*(?:user|request|param|url)"},
    # XXE
    {"category": "XXE",                   "severity": "HIGH",     "pattern": r"xml\.etree|minidom\.parse|etree\.parse|SAXParser|DocumentBuilder"},
    # Hardcoded credentials
    {"category": "HardcodedCredentials",  "severity": "HIGH",     "pattern": r'(?:password|passwd|secret|api_key|apikey|token)\s*=\s*["\'][^"\']{6,}["\']'},
]

# Sensitive filenames committed in git history
_SENSITIVE_FILES = [
    r"\.env$", r"id_rsa$", r"\.pem$", r"\.key$",
    r"credentials\.json$", r"secrets\.yaml$", r"secrets\.yml$",
]

# Config audit targets
_CONFIG_PATTERNS: list[dict[str, str]] = [
    {"file_glob": ".env",              "pattern": r"[A-Z_]+=.+",              "note": ".env file with real values"},
    {"file_glob": "docker-compose*",   "pattern": r"password\s*:\s*.+",        "note": "docker-compose hardcoded password"},
    {"file_glob": "*.yaml,*.yml",      "pattern": r"env.*password|secretKeyRef","note": "Kubernetes secret in env var"},
    {"file_glob": "nginx.conf",        "pattern": r"autoindex\s+on|server_tokens\s+on","note": "nginx misconfiguration"},
    {"file_glob": "settings.py",       "pattern": r"DEBUG\s*=\s*True|SECRET_KEY\s*=\s*['\"][^'\"]{5,}","note": "Django debug/secret key exposure"},
    {"file_glob": "application.properties","pattern": r"datasource\.password\s*=\s*\S+","note": "Spring datasource password"},
    {"file_glob": "web.config",        "pattern": r"customErrors\s+mode=['\"]Off['\"]","note": "ASP.NET custom errors off"},
]


class CodePlatform:
    PLATFORM = "code"

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def run_recon(self, target: str, opts: dict) -> dict:
        """
        Full source-code review pipeline.

        Parameters
        ----------
        target : str
            Path to a local source directory, or a git clone URL.
        opts : dict
            Optional overrides (currently unused but forwarded for extensibility).

        Returns
        -------
        dict with keys:
            target_dir, languages, secrets, git_history_issues,
            dependency_vulns, semgrep_findings, sast_findings,
            dangerous_patterns, config_issues,
            advanced_injection, crypto_randomness, zip_path_proto,
            race_conditions, ssrf_orm_advanced, all_findings
        """
        section(f"Code recon → {target}")

        recon: dict[str, Any] = {
            "target_dir":          "",
            "languages":           [],
            "secrets":             [],
            "git_history_issues":  [],
            "dependency_vulns":    [],
            "semgrep_findings":    [],
            "sast_findings":       [],
            "dangerous_patterns":  [],
            "config_issues":       [],
            "advanced_injection":  [],
            "crypto_randomness":   [],
            "zip_path_proto":      [],
            "race_conditions":     [],
            "ssrf_orm_advanced":   [],
            "all_findings":        [],
        }

        # [0/9] Setup — clone if URL, detect languages
        target_dir = self._setup(target, opts)
        if not target_dir:
            log("Could not resolve target directory — aborting.", level="error")
            return recon
        recon["target_dir"] = target_dir
        recon["languages"]  = self._detect_languages(target_dir)
        log(f"[0/13] Languages detected: {recon['languages']}", level="ok")

        # [1/13] Secret scanning
        recon["secrets"] = self._secret_scan(target_dir)
        log(f"[1/13] Secrets: {len(recon['secrets'])} finding(s).", level="ok")

        # [2/13] Git history audit
        recon["git_history_issues"] = self._git_history_audit(target_dir)
        log(f"[2/13] Git history: {len(recon['git_history_issues'])} issue(s).", level="ok")

        # [3/13] Dependency vulnerability scan
        recon["dependency_vulns"] = self._dependency_scan(target_dir, recon["languages"])
        log(f"[3/13] Dependency vulns: {len(recon['dependency_vulns'])} finding(s).", level="ok")

        # [4/13] Semgrep SAST
        recon["semgrep_findings"] = self._semgrep_scan(target_dir)
        log(f"[4/13] Semgrep: {len(recon['semgrep_findings'])} finding(s).", level="ok")

        # [5/13] Language-specific SAST
        recon["sast_findings"] = self._language_sast(target_dir, recon["languages"])
        log(f"[5/13] Language SAST: {len(recon['sast_findings'])} finding(s).", level="ok")

        # [6/13] Dangerous function grep
        recon["dangerous_patterns"] = self._dangerous_grep(target_dir)
        log(f"[6/13] Dangerous patterns: {len(recon['dangerous_patterns'])} match(es).", level="ok")

        # [7/13] Config file audit
        recon["config_issues"] = self._config_audit(target_dir)
        log(f"[7/13] Config issues: {len(recon['config_issues'])} finding(s).", level="ok")

        # [8/13] GitHub exposure check
        exposure = self._github_exposure(target_dir, opts)
        if exposure:
            recon["config_issues"].extend(exposure)
            log(f"[8/13] GitHub exposure: {len(exposure)} finding(s).", level="ok")
        else:
            log("[8/13] GitHub exposure check complete.", level="ok")

        # [9/13] Advanced injection patterns
        recon["advanced_injection"] = self._step9_advanced_injection_patterns(target_dir)
        log(f"[9/13] Advanced injection: {len(recon['advanced_injection'])} finding(s).", level="ok")

        # [10/13] Cryptographic / randomness weaknesses
        recon["crypto_randomness"] = self._step10_crypto_randomness(target_dir)
        log(f"[10/13] Crypto/randomness: {len(recon['crypto_randomness'])} finding(s).", level="ok")

        # [11/13] Zip slip, path traversal in code, prototype pollution
        recon["zip_path_proto"] = self._step11_zip_path_proto(target_dir)
        log(f"[11/13] Zip/path/proto: {len(recon['zip_path_proto'])} finding(s).", level="ok")

        # [12/13] Race conditions and TOCTOU
        recon["race_conditions"] = self._step12_race_conditions_toctou(target_dir)
        log(f"[12/13] Race conditions: {len(recon['race_conditions'])} finding(s).", level="ok")

        # [13/13] SSRF / ORM / GraphQL / stored XSS (extended)
        recon["ssrf_orm_advanced"] = self._step13_ssrf_orm_advanced(target_dir)
        log(f"[13/13] SSRF/ORM advanced: {len(recon['ssrf_orm_advanced'])} finding(s).", level="ok")

        # Consolidate
        recon["all_findings"] = self._consolidate(recon)
        log(f"Total findings: {len(recon['all_findings'])}", level="ok" if recon["all_findings"] else "info")

        return recon

    # ------------------------------------------------------------------
    # build_briefing
    # ------------------------------------------------------------------

    def build_briefing(self, recon: dict) -> str:
        lines: list[str] = []
        a = lines.append

        a("=" * 70)
        a("HUNTER  —  Code Review Briefing")
        a("=" * 70)

        findings = recon.get("all_findings", [])
        crit     = [f for f in findings if f.get("severity") == "CRITICAL"]
        high     = [f for f in findings if f.get("severity") == "HIGH"]
        med      = [f for f in findings if f.get("severity") == "MEDIUM"]

        a(f"\nTarget dir  : {recon.get('target_dir', '?')}")
        a(f"Languages   : {', '.join(recon.get('languages', []))}")
        a(f"Findings    : {len(crit)} CRITICAL  |  {len(high)} HIGH  |  {len(med)} MEDIUM\n")

        # Secrets
        secrets = recon.get("secrets", [])
        if secrets:
            a("─" * 70)
            a("SECRETS / CREDENTIALS DETECTED")
            a("─" * 70)
            for s in secrets:
                file_  = s.get("file", s.get("path", "?"))
                line_  = s.get("line", s.get("startLine", "?"))
                desc   = s.get("description", s.get("rule", s.get("type", "?")))
                a(f"  [CRITICAL]  {file_}:{line_}  —  {desc}")

        # Git history
        gh = recon.get("git_history_issues", [])
        if gh:
            a("\n" + "─" * 70)
            a("GIT HISTORY ISSUES")
            a("─" * 70)
            for item in gh:
                a(f"  [HIGH]  {item.get('commit', '?')}  —  {item.get('file', item.get('description', '?'))}")

        # Dependency vulns
        deps = recon.get("dependency_vulns", [])
        if deps:
            a("\n" + "─" * 70)
            a("DEPENDENCY VULNERABILITIES")
            a("─" * 70)
            for v in deps:
                sev  = v.get("severity", "HIGH").upper()
                pkg  = v.get("package", v.get("name", "?"))
                vuln = v.get("vulnerability", v.get("id", "?"))
                desc = v.get("description", v.get("advisory", ""))[:100]
                a(f"  [{sev}]  {pkg}  —  {vuln}")
                if desc:
                    a(f"       {desc}")

        # Semgrep
        sg = recon.get("semgrep_findings", [])
        if sg:
            a("\n" + "─" * 70)
            a(f"SEMGREP FINDINGS  ({len(sg)} total)")
            a("─" * 70)
            for f in sg[:50]:  # cap display
                sev   = f.get("extra", {}).get("severity", "?").upper()
                msg   = f.get("extra", {}).get("message", "?")[:80]
                path  = f.get("path", "?")
                start = f.get("start", {}).get("line", "?")
                a(f"  [{sev}]  {path}:{start}  —  {msg}")
            if len(sg) > 50:
                a(f"  ... and {len(sg) - 50} more")

        # Language SAST
        sast = recon.get("sast_findings", [])
        if sast:
            a("\n" + "─" * 70)
            a("LANGUAGE-SPECIFIC SAST")
            a("─" * 70)
            for f in sast:
                sev    = f.get("severity", "?").upper()
                issue  = f.get("issue_text", f.get("details", f.get("description", "?")))[:80]
                file_  = f.get("filename", f.get("file", "?"))
                line_  = f.get("line_number", f.get("line", "?"))
                tool   = f.get("_tool", "")
                a(f"  [{sev}]  {file_}:{line_}  [{tool}]  —  {issue}")

        # Dangerous patterns
        dp = recon.get("dangerous_patterns", [])
        if dp:
            a("\n" + "─" * 70)
            a("DANGEROUS FUNCTION PATTERNS")
            a("─" * 70)
            for m in dp:
                sev  = m.get("severity", "HIGH")
                cat  = m.get("category", "?")
                file_ = m.get("file", "?")
                line_ = m.get("line", "?")
                snip  = m.get("snippet", "")[:80]
                a(f"  [{sev}]  {cat}  —  {file_}:{line_}")
                if snip:
                    a(f"       {snip}")

        # Config issues
        ci = recon.get("config_issues", [])
        if ci:
            a("\n" + "─" * 70)
            a("CONFIGURATION ISSUES")
            a("─" * 70)
            for f in ci:
                sev  = f.get("severity", "HIGH")
                file_ = f.get("file", "?")
                note  = f.get("note", f.get("detail", "?"))
                a(f"  [{sev}]  {file_}  —  {note}")

        # Advanced injection patterns
        adv_inj = recon.get("advanced_injection", [])
        if adv_inj:
            a("\n" + "─" * 70)
            a("ADVANCED INJECTION PATTERNS")
            a("─" * 70)
            for f in adv_inj:
                sev   = f.get("severity", "HIGH")
                cat   = f.get("category", "?")
                file_ = f.get("file", "?")
                line_ = f.get("line", "?")
                snip  = f.get("snippet", "")[:80]
                a(f"  [{sev}]  {cat}  —  {file_}:{line_}")
                if snip:
                    a(f"       {snip}")

        # Crypto / randomness
        crypto = recon.get("crypto_randomness", [])
        if crypto:
            a("\n" + "─" * 70)
            a("CRYPTOGRAPHIC / RANDOMNESS WEAKNESSES")
            a("─" * 70)
            for f in crypto:
                sev   = f.get("severity", "HIGH")
                cat   = f.get("category", "?")
                file_ = f.get("file", "?")
                line_ = f.get("line", "?")
                snip  = f.get("snippet", "")[:80]
                a(f"  [{sev}]  {cat}  —  {file_}:{line_}")
                if snip:
                    a(f"       {snip}")

        # Zip / path / proto pollution
        zpp = recon.get("zip_path_proto", [])
        if zpp:
            a("\n" + "─" * 70)
            a("ZIP SLIP / PATH TRAVERSAL / PROTOTYPE POLLUTION")
            a("─" * 70)
            for f in zpp:
                sev   = f.get("severity", "HIGH")
                cat   = f.get("category", "?")
                file_ = f.get("file", "?")
                line_ = f.get("line", "?")
                snip  = f.get("snippet", "")[:80]
                a(f"  [{sev}]  {cat}  —  {file_}:{line_}")
                if snip:
                    a(f"       {snip}")

        # Race conditions
        race = recon.get("race_conditions", [])
        if race:
            a("\n" + "─" * 70)
            a("RACE CONDITIONS / TOCTOU")
            a("─" * 70)
            for f in race:
                sev   = f.get("severity", "MEDIUM")
                cat   = f.get("category", "?")
                file_ = f.get("file", "?")
                line_ = f.get("line", "?")
                snip  = f.get("snippet", "")[:80]
                a(f"  [{sev}]  {cat}  —  {file_}:{line_}")
                if snip:
                    a(f"       {snip}")

        # SSRF / ORM advanced
        ssrf_adv = recon.get("ssrf_orm_advanced", [])
        if ssrf_adv:
            a("\n" + "─" * 70)
            a("SSRF / ORM RAW QUERIES / GRAPHQL / STORED XSS (EXTENDED)")
            a("─" * 70)
            for f in ssrf_adv:
                sev   = f.get("severity", "HIGH")
                cat   = f.get("category", "?")
                file_ = f.get("file", "?")
                line_ = f.get("line", "?")
                snip  = f.get("snippet", "")[:80]
                a(f"  [{sev}]  {cat}  —  {file_}:{line_}")
                if snip:
                    a(f"       {snip}")

        # All findings sorted
        if findings:
            a("\n" + "=" * 70)
            a("CONSOLIDATED FINDINGS  (CRITICAL → HIGH → MEDIUM)")
            a("=" * 70)
            sev_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
            sorted_f = sorted(findings, key=lambda x: sev_order.get(x.get("severity", "INFO"), 9))
            for f in sorted_f:
                sev    = f.get("severity", "INFO")
                title  = f.get("title", "")
                detail = f.get("detail", "")[:100]
                marker = {"CRITICAL": "!!", "HIGH": "! ", "MEDIUM": "- "}.get(sev, "  ")
                a(f"  {marker} [{sev}]  {title}")
                if detail:
                    a(f"       {detail}")

        a("\n" + "=" * 70)
        return "\n".join(lines)

    # ------------------------------------------------------------------
    # Step implementations
    # ------------------------------------------------------------------

    # [0/13] Setup
    @staticmethod
    def _setup(target: str, opts: dict) -> str:
        """Clone git URL if needed; return absolute path to source dir."""
        git_url_pat = re.compile(r"^(https?://|git@|git://|ssh://)")
        if git_url_pat.match(target):
            if not _cmd_exists("git"):
                log("git not found — cannot clone URL target.", level="error")
                return ""
            slug     = slugify(target)[:40]
            tmp_root = tempfile.mkdtemp(prefix="hunter_code_")
            local    = os.path.join(tmp_root, slug)
            log(f"Cloning {target} → {local} …", level="info")
            _run(f"git clone --depth=1 {target} {local}", timeout=300)
            return local if os.path.isdir(local) else ""

        path = os.path.abspath(target)
        if not os.path.isdir(path):
            log(f"Directory not found: {path}", level="error")
            return ""
        return path

    @staticmethod
    def _detect_languages(target_dir: str) -> list[str]:
        found: set[str] = set()
        for root, _dirs, files in os.walk(target_dir):
            # Skip hidden dirs and common noise
            _dirs[:] = [d for d in _dirs if not d.startswith(".") and d not in ("node_modules", "vendor", "__pycache__")]
            for fname in files:
                ext = os.path.splitext(fname)[1].lower()
                lang = _EXT_LANG.get(ext)
                if lang:
                    found.add(lang)
        return sorted(found)

    # [1/13] Secret scanning
    def _secret_scan(self, target_dir: str) -> list[dict]:
        findings: list[dict] = []

        # gitleaks
        if _cmd_exists("gitleaks"):
            fd, out_path = tempfile.mkstemp(prefix="hunter_gitleaks_", suffix=".json")
            os.close(fd)
            _run(
                f"gitleaks detect --source {target_dir} "
                f"--report-format json --report-path {out_path} --no-git",
                timeout=180,
            )
            raw = _read_file(out_path)
            try:
                os.unlink(out_path)
            except OSError:
                pass
            if raw:
                try:
                    data = json.loads(raw)
                    if isinstance(data, list):
                        for item in data:
                            item["_tool"] = "gitleaks"
                            findings.append(item)
                except json.JSONDecodeError:
                    pass
        else:
            log("gitleaks not found — skipping gitleaks secret scan.", level="warn")

        # trufflehog
        if _cmd_exists("trufflehog"):
            for item in _run_json(f"trufflehog filesystem {target_dir} --json", timeout=180):
                item["_tool"] = "trufflehog"
                findings.append(item)
        else:
            log("trufflehog not found — skipping trufflehog scan.", level="warn")

        # detect-secrets
        if _cmd_exists("detect-secrets"):
            fd, out_path = tempfile.mkstemp(prefix="hunter_ds_", suffix=".json")
            os.close(fd)
            _run(f"detect-secrets scan {target_dir} > {out_path}", timeout=120)
            raw = _read_file(out_path)
            try:
                os.unlink(out_path)
            except OSError:
                pass
            findings += self._parse_detect_secrets(raw)
        else:
            log("detect-secrets not found — skipping detect-secrets scan.", level="warn")

        # Grep fallback for common secret patterns
        findings += self._grep_secret_patterns(target_dir)

        return findings

    @staticmethod
    def _parse_detect_secrets(raw: str) -> list[dict]:
        results: list[dict] = []
        try:
            data = json.loads(raw)
        except (json.JSONDecodeError, TypeError):
            return results
        for file_path, secrets in data.get("results", {}).items():
            for s in secrets:
                results.append({
                    "file":        file_path,
                    "line":        s.get("line_number", "?"),
                    "description": s.get("type", "unknown"),
                    "_tool":       "detect-secrets",
                })
        return results

    @staticmethod
    def _grep_secret_patterns(target_dir: str) -> list[dict]:
        patterns = [
            (r"api_key\s*=\s*['\"][A-Za-z0-9_\-]{16,}['\"]",      "API key"),
            (r"secret_key\s*=\s*['\"][A-Za-z0-9_\-]{16,}['\"]",   "Secret key"),
            (r"password\s*=\s*['\"][^'\"]{6,}['\"]",               "Hardcoded password"),
            (r"-----BEGIN (RSA|EC|OPENSSH|PGP) PRIVATE KEY-----",  "Private key"),
            (r"AKIA[0-9A-Z]{16}",                                   "AWS Access Key ID"),
            (r"AIza[0-9A-Za-z\-_]{35}",                            "GCP API key"),
            (r"ghp_[0-9A-Za-z]{36}",                               "GitHub personal access token"),
            (r"sk_(live|test)_[0-9a-zA-Z]{24,}",                   "Stripe key"),
        ]
        findings: list[dict] = []
        for root, _dirs, files in os.walk(target_dir):
            _dirs[:] = [d for d in _dirs if not d.startswith(".") and d not in ("node_modules", "vendor", "__pycache__")]
            for fname in files:
                if os.path.splitext(fname)[1].lower() in (".exe", ".bin", ".png", ".jpg", ".gif", ".zip"):
                    continue
                fpath = os.path.join(root, fname)
                try:
                    content = _read_file(fpath)
                except Exception:
                    continue
                for i, line in enumerate(content.splitlines(), 1):
                    for pat, desc in patterns:
                        if re.search(pat, line, re.IGNORECASE):
                            findings.append({
                                "file":        fpath,
                                "line":        i,
                                "description": desc,
                                "snippet":     line.strip()[:120],
                                "_tool":       "grep-fallback",
                            })
                            break  # one match per line per file
        return findings

    # [2/13] Git history audit
    def _git_history_audit(self, target_dir: str) -> list[dict]:
        git_dir = os.path.join(target_dir, ".git")
        if not os.path.isdir(git_dir):
            log("No .git directory — skipping git history audit.", level="info")
            return []

        issues: list[dict] = []

        # gitleaks full-history scan
        if _cmd_exists("gitleaks"):
            fd, out_path = tempfile.mkstemp(prefix="hunter_gl_hist_", suffix=".json")
            os.close(fd)
            _run(
                f"gitleaks detect --source {target_dir} "
                f'--report-format json --report-path {out_path} --log-opts "--all"',
                timeout=300,
            )
            raw = _read_file(out_path)
            try:
                os.unlink(out_path)
            except OSError:
                pass
            if raw:
                try:
                    data = json.loads(raw)
                    if isinstance(data, list):
                        for item in data:
                            item["_tool"] = "gitleaks-history"
                            issues.append(item)
                except json.JSONDecodeError:
                    pass

        # Check git log for sensitive filenames committed
        log_out = _run(f"git -C {target_dir} log --all --name-only --pretty=format:'%H'", timeout=60)
        current_commit = ""
        for line in log_out.splitlines():
            line = line.strip()
            if re.match(r"^[0-9a-f]{40}$", line):
                current_commit = line
            elif line:
                for pat in _SENSITIVE_FILES:
                    if re.search(pat, line, re.IGNORECASE):
                        issues.append({
                            "commit":      current_commit,
                            "file":        line,
                            "description": f"Sensitive file in git history: {line}",
                            "_tool":       "git-log",
                        })
                        break

        return issues

    # [3/13] Dependency vulnerability scan
    def _dependency_scan(self, target_dir: str, languages: list[str]) -> list[dict]:
        vulns: list[dict] = []

        # Python — safety
        req_files = self._find_files(target_dir, "requirements*.txt")
        if "python" in languages and req_files:
            for req_file in req_files:
                if _cmd_exists("safety"):
                    items = _run_json(f"safety check -r {req_file} --json", timeout=120)
                    # safety JSON is a list of vuln lists: [[name, spec, installed, advisory, id], ...]
                    for v in items:
                        if isinstance(v, list) and len(v) >= 4:
                            vulns.append({
                                "package":       v[0],
                                "installed":     v[2],
                                "vulnerability": v[4] if len(v) > 4 else "?",
                                "description":   v[3],
                                "severity":      "HIGH",
                                "_tool":         "safety",
                            })
                else:
                    log("safety not found — skipping Python safety check.", level="warn")

                if _cmd_exists("pip-audit") or _cmd_exists("pip_audit"):
                    cli = "pip-audit" if _cmd_exists("pip-audit") else "pip_audit"
                    for item in _run_json(f"{cli} -r {req_file} --format json", timeout=120):
                        for vuln in item.get("vulnerabilities", []):
                            vulns.append({
                                "package":       item.get("name", "?"),
                                "installed":     item.get("version", "?"),
                                "vulnerability": vuln.get("id", "?"),
                                "description":   vuln.get("description", ""),
                                "severity":      "HIGH",
                                "_tool":         "pip-audit",
                            })

        # Node.js
        pkg_json_files = self._find_files(target_dir, "package.json")
        if "javascript" in languages or "typescript" in languages:
            for pkg_json in pkg_json_files:
                pkg_dir = os.path.dirname(pkg_json)
                if not _cmd_exists("npm"):
                    log("npm not found — skipping npm audit.", level="warn")
                    break
                raw = _run(f"npm audit --json", timeout=120)
                # npm audit JSON: {"vulnerabilities": {...}}
                try:
                    data = json.loads(raw)
                    for name, info in data.get("vulnerabilities", {}).items():
                        sev = info.get("severity", "high").upper()
                        for via in info.get("via", []):
                            if isinstance(via, dict):
                                vulns.append({
                                    "package":       name,
                                    "vulnerability": via.get("url", via.get("source", "?")),
                                    "description":   via.get("title", ""),
                                    "severity":      sev,
                                    "_tool":         "npm-audit",
                                })
                except (json.JSONDecodeError, AttributeError):
                    pass

        # Go
        go_mod = self._find_files(target_dir, "go.mod")
        if "go" in languages and go_mod and _cmd_exists("govulncheck"):
            out = _run(f"govulncheck ./...", timeout=120)
            for line in out.splitlines():
                m = re.search(r"(GO-\d+-\d+|CVE-\d+-\d+).*?:\s*(.+)", line)
                if m:
                    vulns.append({
                        "package":       "go",
                        "vulnerability": m.group(1),
                        "description":   m.group(2).strip(),
                        "severity":      "HIGH",
                        "_tool":         "govulncheck",
                    })

        # Java — check for Log4j
        pom_files  = self._find_files(target_dir, "pom.xml")
        build_grad = self._find_files(target_dir, "build.gradle")
        for f in pom_files + build_grad:
            content = _read_file(f)
            if "log4j" in content.lower():
                m = re.search(r"log4j[^\"'\n]*[\"']([0-9]+\.[0-9]+\.[0-9]+)[\"']", content, re.IGNORECASE)
                version = m.group(1) if m else "unknown"
                if version != "unknown":
                    parts = version.split(".")
                    major, minor, patch = int(parts[0]), int(parts[1]), int(parts[2]) if len(parts) > 2 else 0
                    if major == 2 and (minor < 17 or (minor == 17 and patch < 1)):
                        vulns.append({
                            "package":       f"log4j-{version}",
                            "vulnerability": "CVE-2021-44228 (Log4Shell)",
                            "description":   "Log4j 2.x < 2.17.1 is vulnerable to Log4Shell RCE",
                            "severity":      "CRITICAL",
                            "_tool":         "maven-grep",
                        })

        # Ruby
        gemfile_locks = self._find_files(target_dir, "Gemfile.lock")
        if "ruby" in languages and gemfile_locks and _cmd_exists("bundle"):
            out = _run(f"bundle audit check --update", timeout=120)
            for line in out.splitlines():
                m = re.search(r"(Name|Advisory|Criticality|URL):\s+(.+)", line)
                if m and m.group(1) == "Advisory":
                    vulns.append({
                        "package":       "ruby-gem",
                        "vulnerability": m.group(2).strip(),
                        "severity":      "HIGH",
                        "_tool":         "bundle-audit",
                    })

        return vulns

    # [4/13] Semgrep SAST
    def _semgrep_scan(self, target_dir: str) -> list[dict]:
        if not _cmd_exists("semgrep"):
            log("semgrep not found — SAST scan skipped.", level="warn")
            return []

        all_findings: list[dict] = []
        rulesets = [
            "auto",
            "p/security-audit",
            "p/owasp-top-ten",
            "p/secrets",
        ]

        seen_keys: set[str] = set()
        for ruleset in rulesets:
            fd, out_path = tempfile.mkstemp(prefix="hunter_semgrep_", suffix=".json")
            os.close(fd)
            _run(
                f"semgrep --config={ruleset} --json {target_dir} > {out_path} 2>/dev/null",
                timeout=300,
            )
            raw = _read_file(out_path)
            try:
                os.unlink(out_path)
            except OSError:
                pass
            try:
                data = json.loads(raw)
            except (json.JSONDecodeError, TypeError):
                continue
            for result in data.get("results", []):
                # Deduplicate by path+check_id+line
                path    = result.get("path", "")
                cid     = result.get("check_id", "")
                line    = result.get("start", {}).get("line", 0)
                key     = f"{path}:{cid}:{line}"
                if key not in seen_keys:
                    seen_keys.add(key)
                    result["_ruleset"] = ruleset
                    all_findings.append(result)

        return all_findings

    # [5/13] Language-specific SAST
    def _language_sast(self, target_dir: str, languages: list[str]) -> list[dict]:
        findings: list[dict] = []

        # Python — Bandit
        if "python" in languages:
            if _cmd_exists("bandit"):
                fd, out_path = tempfile.mkstemp(prefix="hunter_bandit_", suffix=".json")
                os.close(fd)
                _run(f"bandit -r {target_dir} -f json -o {out_path} -q", timeout=180)
                raw = _read_file(out_path)
                try:
                    os.unlink(out_path)
                except OSError:
                    pass
                try:
                    data = json.loads(raw)
                    for issue in data.get("results", []):
                        issue["_tool"]     = "bandit"
                        issue["severity"]  = issue.get("issue_severity", "MEDIUM").upper()
                        findings.append(issue)
                except (json.JSONDecodeError, TypeError):
                    pass
            else:
                log("bandit not found — Python SAST skipped.", level="warn")

        # Go — gosec
        if "go" in languages:
            if _cmd_exists("gosec"):
                fd, out_path = tempfile.mkstemp(prefix="hunter_gosec_", suffix=".json")
                os.close(fd)
                _run(f"gosec -fmt json -out {out_path} ./...", timeout=180)
                raw = _read_file(out_path)
                try:
                    os.unlink(out_path)
                except OSError:
                    pass
                try:
                    data = json.loads(raw)
                    for issue in data.get("Issues", []):
                        issue["_tool"]     = "gosec"
                        issue["severity"]  = issue.get("severity", "MEDIUM").upper()
                        issue["filename"]  = issue.get("file", "")
                        issue["line_number"] = issue.get("line", "?")
                        issue["issue_text"] = issue.get("details", "")
                        findings.append(issue)
                except (json.JSONDecodeError, TypeError):
                    pass
            else:
                log("gosec not found — Go SAST skipped.", level="warn")

        # Solidity — Slither
        if "solidity" in languages:
            if _cmd_exists("slither"):
                out = _run(f"slither {target_dir} 2>&1", timeout=300)
                findings += self._parse_slither(out)
            else:
                log("slither not found — Solidity SAST skipped.", level="warn")

        return findings

    @staticmethod
    def _parse_slither(output: str) -> list[dict]:
        """Parse Slither text output for issues."""
        findings: list[dict] = []
        high_keywords = [
            ("reentrancy", "Reentrancy vulnerability", "CRITICAL"),
            ("integer overflow", "Integer overflow/underflow", "HIGH"),
            ("access control", "Access control issue", "HIGH"),
            ("uninitialized storage", "Uninitialized storage pointer", "HIGH"),
            ("tx.origin", "tx.origin used for authentication", "HIGH"),
            ("delegatecall", "Dangerous delegatecall", "CRITICAL"),
            ("selfdestruct", "Unprotected selfdestruct", "CRITICAL"),
        ]
        for line in output.splitlines():
            lower = line.lower()
            for keyword, description, sev in high_keywords:
                if keyword in lower:
                    findings.append({
                        "_tool":      "slither",
                        "severity":   sev,
                        "issue_text": description,
                        "filename":   "solidity",
                        "line_number": "?",
                        "details":    line.strip()[:200],
                    })
                    break
        return findings

    # [6/13] Dangerous function grep
    def _dangerous_grep(self, target_dir: str) -> list[dict]:
        matches: list[dict] = []
        skip_exts = {".exe", ".bin", ".png", ".jpg", ".gif", ".zip", ".tar", ".gz",
                     ".pdf", ".pyc", ".class", ".o", ".so", ".dll"}

        for root, _dirs, files in os.walk(target_dir):
            _dirs[:] = [d for d in _dirs if not d.startswith(".") and d not in ("node_modules", "vendor", "__pycache__")]
            for fname in files:
                ext = os.path.splitext(fname)[1].lower()
                if ext in skip_exts:
                    continue
                fpath = os.path.join(root, fname)
                try:
                    content = _read_file(fpath)
                except Exception:
                    continue
                for i, line in enumerate(content.splitlines(), 1):
                    for pat_def in _DANGEROUS_PATTERNS:
                        if re.search(pat_def["pattern"], line, re.IGNORECASE):
                            matches.append({
                                "category": pat_def["category"],
                                "severity": pat_def["severity"],
                                "file":     fpath,
                                "line":     i,
                                "snippet":  line.strip()[:120],
                            })
                            break  # first matching pattern wins per line
        return matches

    # [7/13] Configuration file audit
    def _config_audit(self, target_dir: str) -> list[dict]:
        issues: list[dict] = []

        for pattern_def in _CONFIG_PATTERNS:
            globs   = pattern_def["file_glob"].split(",")
            pattern = pattern_def["pattern"]
            note    = pattern_def["note"]

            for g in globs:
                g = g.strip()
                for root, _dirs, files in os.walk(target_dir):
                    _dirs[:] = [d for d in _dirs if not d.startswith(".") and d not in ("node_modules", "vendor")]
                    for fname in files:
                        import fnmatch
                        if fnmatch.fnmatch(fname, g) or fname == g:
                            fpath   = os.path.join(root, fname)
                            content = _read_file(fpath)
                            if re.search(pattern, content, re.IGNORECASE):
                                issues.append({
                                    "file":     fpath,
                                    "note":     note,
                                    "severity": "HIGH",
                                    "detail":   "",
                                })

        # Extra: .env files that are not example files
        for root, _dirs, files in os.walk(target_dir):
            _dirs[:] = [d for d in _dirs if not d.startswith(".") and d not in ("node_modules", "vendor")]
            for fname in files:
                if fname.startswith(".env") and "example" not in fname.lower() and "sample" not in fname.lower():
                    fpath   = os.path.join(root, fname)
                    content = _read_file(fpath)
                    # Check for non-empty values
                    if re.search(r"[A-Z_]+=\S+", content):
                        issues.append({
                            "file":     fpath,
                            "note":     ".env file with real values detected",
                            "severity": "CRITICAL",
                            "detail":   "",
                        })

        return issues

    # [8/13] GitHub exposure check
    @staticmethod
    def _github_exposure(target_dir: str, opts: dict) -> list[dict]:
        git_dir = os.path.join(target_dir, ".git")
        if not os.path.isdir(git_dir):
            return []

        # Get remote origin
        remote_out = _run(f"git -C {target_dir} remote get-url origin", timeout=10)
        if "github.com" not in remote_out:
            return []

        # Parse owner/repo
        m = re.search(r"github\.com[:/](.+?/[^/]+?)(?:\.git)?$", remote_out)
        if not m:
            return []
        repo_slug = m.group(1)

        issues: list[dict] = []
        token = opts.get("github_token") or os.environ.get("GITHUB_TOKEN", "")
        headers = f'-H "Authorization: token {token}"' if token else ""

        # Check repo visibility
        api_out = _run(f'curl -s {headers} https://api.github.com/repos/{repo_slug}', timeout=15)
        try:
            repo_data = json.loads(api_out)
            if repo_data.get("private") is False:
                issues.append({
                    "file":     f"https://github.com/{repo_slug}",
                    "note":     "Repository is PUBLIC",
                    "severity": "HIGH",
                    "detail":   "Ensure no sensitive data is present in public repo",
                })
        except (json.JSONDecodeError, TypeError):
            pass

        # Branch protection
        default_branch = "main"
        try:
            default_branch = repo_data.get("default_branch", "main")
        except Exception:
            pass
        bp_out = _run(
            f'curl -s {headers} https://api.github.com/repos/{repo_slug}/branches/{default_branch}/protection',
            timeout=15,
        )
        try:
            bp_data = json.loads(bp_out)
            if bp_data.get("message") == "Branch not protected":
                issues.append({
                    "file":     f"https://github.com/{repo_slug}/branches",
                    "note":     f"Default branch '{default_branch}' has NO branch protection rules",
                    "severity": "MEDIUM",
                    "detail":   "Enable branch protection to prevent force-pushes and require PR reviews",
                })
        except (json.JSONDecodeError, TypeError):
            pass

        # Check for GitHub Actions secrets exposure (public workflow files)
        workflows_dir = os.path.join(target_dir, ".github", "workflows")
        if os.path.isdir(workflows_dir):
            for fname in os.listdir(workflows_dir):
                fpath   = os.path.join(workflows_dir, fname)
                content = _read_file(fpath)
                # Secrets printed to logs
                if re.search(r"echo.*\$\{\{.*secrets\.", content):
                    issues.append({
                        "file":     fpath,
                        "note":     "GitHub Actions workflow may echo secrets to logs",
                        "severity": "HIGH",
                        "detail":   "Review workflow for secret leakage",
                    })
                # pull_request_target without careful checks can be dangerous
                if "pull_request_target" in content and "github.event.pull_request.head.sha" in content:
                    issues.append({
                        "file":     fpath,
                        "note":     "Potentially unsafe use of pull_request_target trigger",
                        "severity": "HIGH",
                        "detail":   "CVE-style: untrusted code may access secrets",
                    })

        return issues

    # [9/13] Advanced injection patterns
    def _step9_advanced_injection_patterns(self, target_dir: str) -> list[dict]:
        """
        Extended code injection pattern analysis:
        ReDoS, LDAP injection, XPath injection, template injection,
        log injection/forging, email header injection.
        """
        findings: list[dict] = []
        skip_exts = {".exe", ".bin", ".png", ".jpg", ".gif", ".zip", ".tar", ".gz",
                     ".pdf", ".pyc", ".class", ".o", ".so", ".dll"}

        # Pattern definitions: (regex, category, severity, description)
        patterns: list[tuple[str, str, str, str]] = [
            # ReDoS — catastrophic backtracking regex constructs
            (
                r"\(a\+\)\+|\(a\|a\)\+|\(\[a-z\]\+\)\*|\(a\+\)\*\$",
                "ReDoS", "MEDIUM",
                "Regex with catastrophic backtracking construct",
            ),
            # ReDoS — user-input fed into regex compiler
            (
                r"re\.compile\s*\(\s*(?:user|request|param|input)|"
                r"Pattern\.compile\s*\(\s*(?:user|request|param|input)|"
                r"new\s+RegExp\s*\(\s*(?:user|request|param|input)",
                "ReDoS", "MEDIUM",
                "User-controlled input passed to regex compiler",
            ),
            # LDAP injection
            (
                r"ldap_search\s*\(|LdapConnection|DirContext\.search|ldap://",
                "LDAPInjection", "HIGH",
                "LDAP operation with potential string concatenation of user input",
            ),
            # XPath injection
            (
                r"XPath\.evaluate\s*\(|xpath\.select\s*\(|\$xml->xpath\s*\(|\.evaluate\s*\(",
                "XPathInjection", "HIGH",
                "XPath evaluation with potentially user-controlled string",
            ),
            # Template injection
            (
                r"render_template_string\s*\(\s*(?:user|request|param|input)|"
                r"Template\s*\(\s*(?:user|request|param|input)\s*\)\.render\s*\(|"
                r"env\.from_string\s*\(\s*(?:user|request|param|input)|"
                r"Mustache\.render\s*\(\s*(?:user|request|param|input)|"
                r"Handlebars\.compile\s*\(\s*(?:user|request|param|input)",
                "TemplateInjection", "CRITICAL",
                "User-controlled input passed directly to template engine",
            ),
            # Log injection / forging — user input embedded in log calls without sanitization
            (
                r"(?:logger\.info|logger\.warn|logger\.error|logger\.debug|"
                r"console\.log|log\.Write|log\.Printf|log\.Println)\s*\([^)]*"
                r"(?:user|request|param|input|req\.|body\.|query\.)",
                "LogInjection", "MEDIUM",
                "User input embedded in log call — check for \\n/\\r (log forging)",
            ),
            # Email header injection — SMTP send with user-supplied headers
            (
                r"(?:sendmail|smtp\.send|smtplib\.SMTP|mail\s*\(|send_mail\s*\(|"
                r"ActionMailer|nodemailer\.createTransport)\s*[\s\S]{0,200}"
                r"(?:To|From|Subject|Cc|Bcc)\s*[=:]\s*(?:user|request|param|input|\$_(?:GET|POST|REQUEST))",
                "EmailHeaderInjection", "HIGH",
                "SMTP send with user-supplied header value — check for CRLF stripping",
            ),
        ]

        for root, _dirs, files in os.walk(target_dir):
            _dirs[:] = [d for d in _dirs if not d.startswith(".") and d not in ("node_modules", "vendor", "__pycache__")]
            for fname in files:
                ext = os.path.splitext(fname)[1].lower()
                if ext in skip_exts:
                    continue
                fpath = os.path.join(root, fname)
                try:
                    content = _read_file(fpath)
                except Exception:
                    continue
                for i, line in enumerate(content.splitlines(), 1):
                    for pat, category, severity, desc in patterns:
                        if re.search(pat, line, re.IGNORECASE):
                            findings.append({
                                "category":    category,
                                "severity":    severity,
                                "file":        fpath,
                                "line":        i,
                                "snippet":     line.strip()[:120],
                                "description": desc,
                                "_tool":       "hunter-adv-injection",
                            })
                            break

        return findings

    # [10/13] Cryptographic / randomness weakness analysis
    def _step10_crypto_randomness(self, target_dir: str) -> list[dict]:
        """
        Detect insecure randomness, weak hashing for passwords, ECB mode,
        hardcoded IV, weak key length, and non-constant-time comparisons.
        """
        findings: list[dict] = []
        skip_exts = {".exe", ".bin", ".png", ".jpg", ".gif", ".zip", ".tar", ".gz",
                     ".pdf", ".pyc", ".class", ".o", ".so", ".dll"}

        patterns: list[tuple[str, str, str, str]] = [
            # Insecure randomness in security contexts
            (
                r"(?:Math\.random|random\.random\(\)|rand\(\)|srand\(\)|"
                r"mt_rand\(\)|new\s+Random\(\))\s*[\s\S]{0,80}"
                r"(?:token|session|csrf|otp|password|reset|nonce)",
                "InsecureRandomness", "HIGH",
                "Insecure PRNG used in security-sensitive context (token/session/OTP/CSRF)",
            ),
            # Timestamp used as random seed
            (
                r"(?:srand|seed)\s*\(\s*(?:time\s*\(\s*\)|Date\.now\(\)|System\.currentTimeMillis\(\)|"
                r"datetime\.now\(\)|time\.time\(\))",
                "InsecureRandomness", "HIGH",
                "Timestamp used as PRNG seed — predictable randomness",
            ),
            # MD5 for password storage
            (
                r"md5\s*\(\s*(?:password|passwd|pass)|"
                r"MD5\.hexdigest\s*\(\s*(?:password|passwd|pass)|"
                r"MessageDigest\.getInstance\s*\(\s*[\"']MD5[\"']\s*\)[\s\S]{0,200}"
                r"(?:password|passwd|auth|user)",
                "WeakHashPassword", "CRITICAL",
                "MD5 used for password hashing — critically weak, use bcrypt/argon2",
            ),
            # SHA1 for password storage
            (
                r"sha1\s*\(\s*(?:password|passwd|pass)|"
                r"SHA1\.hexdigest\s*\(\s*(?:password|passwd|pass)|"
                r"MessageDigest\.getInstance\s*\(\s*[\"']SHA-?1[\"']\s*\)[\s\S]{0,200}"
                r"(?:password|passwd|auth|user)",
                "WeakHashPassword", "HIGH",
                "SHA-1 used for password hashing — use bcrypt/argon2",
            ),
            # AES in ECB mode
            (
                r"AES/ECB|Cipher\.getInstance\s*\(\s*[\"']AES[\"']\s*\)",
                "WeakCryptoECB", "HIGH",
                "AES/ECB mode (or unspecified mode defaulting to ECB) — use AES/GCM or AES/CBC with random IV",
            ),
            # Hardcoded IV in AES
            (
                r"IvParameterSpec\s*\(\s*new\s+byte\s*\[\s*\]\s*\{[^}]*0[^}]*\}|"
                r"IV\s*=\s*[\"'][0-9a-fA-F]{16,32}[\"']|"
                r"iv\s*=\s*b[\"'][\\x00]{8,}[\"']",
                "HardcodedIV", "HIGH",
                "Hardcoded or all-zero IV used for AES — IV must be random per encryption",
            ),
            # Weak AES key length (128-bit) flag for highly sensitive contexts
            (
                r"KeyGenerator\.getInstance\s*\(\s*[\"']AES[\"']\s*\)[\s\S]{0,100}kg\.init\s*\(\s*128\s*\)",
                "WeakKeyLength", "MEDIUM",
                "AES-128 detected — consider AES-256 for highly sensitive data",
            ),
            # Non-constant-time comparison for hashes/tokens
            (
                r"(?:password_hash|hmac|digest|token|signature)\s*==\s*|"
                r"==\s*(?:password_hash|hmac|digest|token|signature)",
                "NonConstantTimeCompare", "MEDIUM",
                "== used to compare secret/hash/HMAC — use hmac.compare_digest or MessageDigest.isEqual",
            ),
        ]

        for root, _dirs, files in os.walk(target_dir):
            _dirs[:] = [d for d in _dirs if not d.startswith(".") and d not in ("node_modules", "vendor", "__pycache__")]
            for fname in files:
                ext = os.path.splitext(fname)[1].lower()
                if ext in skip_exts:
                    continue
                fpath = os.path.join(root, fname)
                try:
                    content = _read_file(fpath)
                except Exception:
                    continue
                for i, line in enumerate(content.splitlines(), 1):
                    for pat, category, severity, desc in patterns:
                        if re.search(pat, line, re.IGNORECASE):
                            findings.append({
                                "category":    category,
                                "severity":    severity,
                                "file":        fpath,
                                "line":        i,
                                "snippet":     line.strip()[:120],
                                "description": desc,
                                "_tool":       "hunter-crypto",
                            })
                            break

        return findings

    # [11/13] Zip slip, path traversal in code, prototype pollution
    def _step11_zip_path_proto(self, target_dir: str) -> list[dict]:
        """
        Detect zip slip vulnerabilities, path traversal in file-open calls,
        prototype pollution in JS/Node, PHP type juggling, and mass assignment.
        """
        findings: list[dict] = []
        skip_exts = {".exe", ".bin", ".png", ".jpg", ".gif", ".zip", ".tar", ".gz",
                     ".pdf", ".pyc", ".class", ".o", ".so", ".dll"}

        patterns: list[tuple[str, str, str, str]] = [
            # Zip slip — extraction without path normalization
            (
                r"ZipFile\s*\(|zipfile\.ZipFile\s*\(|ZipInputStream\s*\(|"
                r"unzip\s*\(|tar\.extractall\s*\(|tarfile\.extract\s*\(",
                "ZipSlip", "HIGH",
                "Archive extraction detected — verify entry names are normalized (no ../ traversal)",
            ),
            # Path traversal via open/readFile with user-controlled path
            (
                r"open\s*\(\s*request\.form\s*\[|open\s*\(\s*request\.args\s*\[|"
                r"readFile\s*\(\s*req\.query\.|fs\.readFileSync\s*\(\s*(?:user|req|param|input)",
                "PathTraversalCode", "HIGH",
                "File open/read with user-controlled path — validate with path.resolve + startsWith(baseDir)",
            ),
            # Prototype pollution — unsafe merge/assign with user input
            (
                r"merge\s*\(\s*(?:obj|target|dest)[^)]*(?:user|input|req|body|param)|"
                r"Object\.assign\s*\(\s*\{\s*\}[^)]*(?:user|input|req|body)|"
                r"extend\s*\(\s*\{\s*\}[^)]*(?:user|input|req|body)",
                "PrototypePollution", "HIGH",
                "Unsafe object merge/assign with user input — use Object.create(null) or prototype check",
            ),
            # Prototype pollution — __proto__ / constructor.prototype in accepted keys
            (
                r"__proto__|constructor\.prototype",
                "PrototypePollution", "HIGH",
                "__proto__ or constructor.prototype key found — potential prototype pollution vector",
            ),
            # PHP type juggling — == with user input in auth
            (
                r"\$_(?:GET|POST|REQUEST|COOKIE)\s*\[.+\]\s*==(?!=)\s*|"
                r"==(?!=)\s*\$_(?:GET|POST|REQUEST|COOKIE)\s*\[",
                "TypeJuggling", "HIGH",
                "PHP loose comparison (==) with user input in auth context — use === (strict)",
            ),
            # Rails mass assignment — params.permit! or User.new(params)
            (
                r"params\.permit!\s*\(\s*\)|"
                r"(?:User|Account|Admin)\s*\.new\s*\(\s*params\s*\)|"
                r"(?:User|Account|Admin)\s*\.create\s*\(\s*params\s*\)",
                "MassAssignment", "HIGH",
                "Rails mass assignment without strong params — use params.require().permit()",
            ),
            # Spring mass assignment — @ModelAttribute without @InitBinder
            (
                r"@ModelAttribute\b",
                "MassAssignment", "HIGH",
                "@ModelAttribute detected — ensure @InitBinder blacklists sensitive fields",
            ),
            # Django mass assignment — create(**request.POST.dict())
            (
                r"\.create\s*\(\s*\*\*\s*request\.(?:POST|data|GET)\.dict\s*\(\s*\)|"
                r"\.objects\.create\s*\(\s*\*\*\s*request\.",
                "MassAssignment", "HIGH",
                "Django mass assignment via **request.POST.dict() — whitelist allowed fields explicitly",
            ),
        ]

        for root, _dirs, files in os.walk(target_dir):
            _dirs[:] = [d for d in _dirs if not d.startswith(".") and d not in ("node_modules", "vendor", "__pycache__")]
            for fname in files:
                ext = os.path.splitext(fname)[1].lower()
                if ext in skip_exts:
                    continue
                fpath = os.path.join(root, fname)
                try:
                    content = _read_file(fpath)
                except Exception:
                    continue
                for i, line in enumerate(content.splitlines(), 1):
                    for pat, category, severity, desc in patterns:
                        if re.search(pat, line, re.IGNORECASE):
                            findings.append({
                                "category":    category,
                                "severity":    severity,
                                "file":        fpath,
                                "line":        i,
                                "snippet":     line.strip()[:120],
                                "description": desc,
                                "_tool":       "hunter-zip-proto",
                            })
                            break

        return findings

    # [12/13] Race conditions and TOCTOU
    def _step12_race_conditions_toctou(self, target_dir: str) -> list[dict]:
        """
        Detect TOCTOU patterns, database race conditions without transactions,
        unprotected global state mutations, and insecure temp file usage.
        """
        findings: list[dict] = []
        skip_exts = {".exe", ".bin", ".png", ".jpg", ".gif", ".zip", ".tar", ".gz",
                     ".pdf", ".pyc", ".class", ".o", ".so", ".dll"}

        patterns: list[tuple[str, str, str, str]] = [
            # TOCTOU — exists check followed by open/delete
            (
                r"os\.path\.exists\s*\(|File\.exists\s*\(\s*\)|access\s*\(",
                "TOCTOU", "MEDIUM",
                "File existence check — verify no TOCTOU gap before subsequent file operation",
            ),
            # Database race — SELECT then UPDATE without transaction/FOR UPDATE
            (
                r"SELECT\s+.+\s+WHERE\s+[\s\S]{0,200}UPDATE\s+(?!.*FOR UPDATE)(?!.*BEGIN)(?!.*TRANSACTION)",
                "DBRaceCondition", "MEDIUM",
                "SELECT followed by UPDATE without SELECT FOR UPDATE or transaction — race condition risk",
            ),
            # Global state mutation without locks in request handlers
            (
                r"(?:global\s+\w+|self\.__class__\.\w+)\s*=[^=][\s\S]{0,50}"
                r"(?:def\s+(?:get|post|put|delete|handle|view|route)|@app\.route|@router\.\w+)",
                "GlobalStateMutation", "MEDIUM",
                "Global/class-level variable mutated in request handler without apparent lock",
            ),
            # Singleton/shared state without threading.Lock or sync.Mutex
            (
                r"threading\.Thread|goroutine|asyncio\.create_task|"
                r"concurrent\.futures",
                "SharedStateConcurrency", "MEDIUM",
                "Concurrent execution detected — verify shared state is protected by Lock/Mutex",
            ),
            # Insecure temp file — predictable name
            (
                r"tempfile\.mktemp\s*\(|File\.createTempFile\s*\(",
                "InsecureTempFile", "MEDIUM",
                "Insecure temp file creation with predictable name — use mkstemp() or Files.createTempFile()",
            ),
            # Double-fetch pattern (C/Rust kernel code)
            (
                r"copy_from_user\s*\(.+copy_from_user\s*\(",
                "DoubleFetch", "MEDIUM",
                "copy_from_user called twice on same address — potential double-fetch race",
            ),
        ]

        for root, _dirs, files in os.walk(target_dir):
            _dirs[:] = [d for d in _dirs if not d.startswith(".") and d not in ("node_modules", "vendor", "__pycache__")]
            for fname in files:
                ext = os.path.splitext(fname)[1].lower()
                if ext in skip_exts:
                    continue
                fpath = os.path.join(root, fname)
                try:
                    content = _read_file(fpath)
                except Exception:
                    continue
                for i, line in enumerate(content.splitlines(), 1):
                    for pat, category, severity, desc in patterns:
                        if re.search(pat, line, re.IGNORECASE | re.DOTALL):
                            findings.append({
                                "category":    category,
                                "severity":    severity,
                                "file":        fpath,
                                "line":        i,
                                "snippet":     line.strip()[:120],
                                "description": desc,
                                "_tool":       "hunter-race",
                            })
                            break

        return findings

    # [13/13] Extended SSRF / ORM raw queries / GraphQL injection / stored XSS
    def _step13_ssrf_orm_advanced(self, target_dir: str) -> list[dict]:
        """
        Extended SSRF detection, ORM raw query injection, GraphQL resolver
        injection, and stored XSS via unsafe template rendering.
        """
        findings: list[dict] = []
        skip_exts = {".exe", ".bin", ".png", ".jpg", ".gif", ".zip", ".tar", ".gz",
                     ".pdf", ".pyc", ".class", ".o", ".so", ".dll"}

        patterns: list[tuple[str, str, str, str]] = [
            # SSRF — HTTP client with user-controlled URL (extended)
            (
                r"requests\.(?:get|post|put|delete|head|request)\s*\(\s*(?:url|user|request|param|input)|"
                r"urllib\.request\.urlopen\s*\(\s*(?:url|user|request|param|input)|"
                r"http\.(?:get|post)\s*\(\s*(?:url|user|request|param|input)|"
                r"RestTemplate\.getForObject\s*\(\s*(?:url|user|request|param|input)|"
                r"WebClient\.get\s*\(\s*\)\.uri\s*\(\s*(?:url|user|request|param|input)",
                "SSRF", "HIGH",
                "HTTP client call with potentially user-controlled URL — validate against allowlist",
            ),
            # ORM raw queries — Django
            (
                r"\.objects\.raw\s*\(\s*f[\"']|"
                r"\.objects\.raw\s*\(\s*[\"'][^\"']*\s*%\s*(?:user|request|param|input)|"
                r"\.objects\.raw\s*\(\s*[\"'][^\"']*\s*\+\s*(?:user|request|param|input)",
                "ORMRawQuery", "CRITICAL",
                "Django ORM raw() with user input — use parameterized queries",
            ),
            # ORM raw queries — JPA / SQLAlchemy / Rails / GORM
            (
                r"createNativeQuery\s*\(\s*[\"'][^\"']*\s*\+\s*(?:user|request|param|input)|"
                r"db\.execute\s*\(\s*f[\"']|"
                r"DB\.Raw\s*\(\s*[\"'][^\"']*\s*\+\s*(?:user|request|param|input)|"
                r"find_by_sql\s*\(\s*[\"'][^\"']*\s*\+\s*(?:user|request|param)|"
                r"\.query\s*\(\s*[\"'][^\"']*\s*\+\s*(?:user|request|param|input)",
                "ORMRawQuery", "CRITICAL",
                "ORM raw/native query with user input concatenation — use parameterized queries",
            ),
            # GraphQL resolver building DB queries from arguments without sanitization
            (
                r"resolve[rR]esolver|@Resolver\b|graphql\.resolve|"
                r"(?:resolve|resolver)\s*\([^)]*\)\s*\{[\s\S]{0,300}"
                r"(?:query|execute|raw|find_by_sql|createNativeQuery)\s*\(",
                "GraphQLInjection", "HIGH",
                "GraphQL resolver building database query — verify arguments are sanitized/parameterized",
            ),
            # Stored XSS — Jinja2 |safe with user data
            (
                r"\|\s*safe\b[\s\S]{0,100}(?:user|request|input|param)|"
                r"(?:user|request|input|param)[\s\S]{0,100}\|\s*safe\b",
                "StoredXSS", "HIGH",
                "Jinja2 |safe filter applied to potentially user-controlled data — XSS risk",
            ),
            # Stored XSS — React dangerouslySetInnerHTML
            (
                r"dangerouslySetInnerHTML\s*=\s*\{\s*\{[\s\S]{0,100}"
                r"(?:user|request|input|param|data|content|html)",
                "StoredXSS", "HIGH",
                "React dangerouslySetInnerHTML with potentially user-controlled data — XSS risk",
            ),
            # Stored XSS — Vue v-html with user data
            (
                r"v-html\s*=\s*[\"'][^\"']*(?:user|request|input|param)|"
                r"v-html\s*=\s*\{\s*(?:user|request|input|param)",
                "StoredXSS", "HIGH",
                "Vue v-html with potentially user-controlled data — XSS risk",
            ),
        ]

        for root, _dirs, files in os.walk(target_dir):
            _dirs[:] = [d for d in _dirs if not d.startswith(".") and d not in ("node_modules", "vendor", "__pycache__")]
            for fname in files:
                ext = os.path.splitext(fname)[1].lower()
                if ext in skip_exts:
                    continue
                fpath = os.path.join(root, fname)
                try:
                    content = _read_file(fpath)
                except Exception:
                    continue
                for i, line in enumerate(content.splitlines(), 1):
                    for pat, category, severity, desc in patterns:
                        if re.search(pat, line, re.IGNORECASE):
                            findings.append({
                                "category":    category,
                                "severity":    severity,
                                "file":        fpath,
                                "line":        i,
                                "snippet":     line.strip()[:120],
                                "description": desc,
                                "_tool":       "hunter-ssrf-orm",
                            })
                            break

        return findings

    # ------------------------------------------------------------------
    # Consolidation
    # ------------------------------------------------------------------

    def _consolidate(self, recon: dict) -> list[dict]:
        findings: list[dict] = []

        for s in recon.get("secrets", []):
            file_  = s.get("file", s.get("path", "?"))
            line_  = s.get("line", s.get("startLine", "?"))
            desc   = s.get("description", s.get("rule", s.get("type", "Secret")))
            findings.append({
                "severity": "CRITICAL",
                "title":    f"Secret detected: {desc}",
                "detail":   f"{file_}:{line_}",
            })

        for item in recon.get("git_history_issues", []):
            findings.append({
                "severity": "HIGH",
                "title":    f"Sensitive file in git history: {item.get('file', '?')}",
                "detail":   f"commit {item.get('commit', '?')[:8]}",
            })

        for v in recon.get("dependency_vulns", []):
            sev  = v.get("severity", "HIGH").upper()
            pkg  = v.get("package", "?")
            vuln = v.get("vulnerability", "?")
            findings.append({
                "severity": sev,
                "title":    f"Vulnerable dependency: {pkg} — {vuln}",
                "detail":   v.get("description", "")[:100],
            })

        for f in recon.get("semgrep_findings", []):
            sev  = f.get("extra", {}).get("severity", "MEDIUM").upper()
            msg  = f.get("extra", {}).get("message", "?")[:80]
            path = f.get("path", "?")
            line = f.get("start", {}).get("line", "?")
            findings.append({
                "severity": sev,
                "title":    f"Semgrep: {msg}",
                "detail":   f"{path}:{line}",
            })

        for f in recon.get("sast_findings", []):
            sev   = f.get("severity", "MEDIUM").upper()
            issue = f.get("issue_text", f.get("details", f.get("description", "?")))[:80]
            file_ = f.get("filename", f.get("file", "?"))
            line_ = f.get("line_number", f.get("line", "?"))
            tool  = f.get("_tool", "")
            findings.append({
                "severity": sev,
                "title":    f"SAST ({tool}): {issue}",
                "detail":   f"{file_}:{line_}",
            })

        for m in recon.get("dangerous_patterns", []):
            findings.append({
                "severity": m.get("severity", "HIGH"),
                "title":    f"Dangerous pattern: {m.get('category')}",
                "detail":   f"{m.get('file')}:{m.get('line')} — {m.get('snippet', '')[:80]}",
            })

        for ci in recon.get("config_issues", []):
            findings.append({
                "severity": ci.get("severity", "HIGH"),
                "title":    f"Config issue: {ci.get('note', '?')}",
                "detail":   ci.get("file", ""),
            })

        for f in recon.get("advanced_injection", []):
            findings.append({
                "severity": f.get("severity", "HIGH"),
                "title":    f"Advanced injection: {f.get('category')} — {f.get('description', '')}",
                "detail":   f"{f.get('file')}:{f.get('line')} — {f.get('snippet', '')[:80]}",
            })

        for f in recon.get("crypto_randomness", []):
            findings.append({
                "severity": f.get("severity", "HIGH"),
                "title":    f"Crypto weakness: {f.get('category')} — {f.get('description', '')}",
                "detail":   f"{f.get('file')}:{f.get('line')} — {f.get('snippet', '')[:80]}",
            })

        for f in recon.get("zip_path_proto", []):
            findings.append({
                "severity": f.get("severity", "HIGH"),
                "title":    f"Zip/path/proto: {f.get('category')} — {f.get('description', '')}",
                "detail":   f"{f.get('file')}:{f.get('line')} — {f.get('snippet', '')[:80]}",
            })

        for f in recon.get("race_conditions", []):
            findings.append({
                "severity": f.get("severity", "MEDIUM"),
                "title":    f"Race condition: {f.get('category')} — {f.get('description', '')}",
                "detail":   f"{f.get('file')}:{f.get('line')} — {f.get('snippet', '')[:80]}",
            })

        for f in recon.get("ssrf_orm_advanced", []):
            findings.append({
                "severity": f.get("severity", "HIGH"),
                "title":    f"SSRF/ORM/XSS: {f.get('category')} — {f.get('description', '')}",
                "detail":   f"{f.get('file')}:{f.get('line')} — {f.get('snippet', '')[:80]}",
            })

        return findings

    # ------------------------------------------------------------------
    # Utility
    # ------------------------------------------------------------------

    @staticmethod
    def _find_files(base_dir: str, glob_pattern: str) -> list[str]:
        """Walk base_dir and return all files matching a glob pattern."""
        import fnmatch
        results: list[str] = []
        for root, _dirs, files in os.walk(base_dir):
            _dirs[:] = [d for d in _dirs if d not in ("node_modules", "vendor", "__pycache__", ".git")]
            for fname in files:
                if fnmatch.fnmatch(fname, glob_pattern):
                    results.append(os.path.join(root, fname))
        return results
