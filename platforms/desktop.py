"""
HUNTER — Desktop Application Platform
Analyses Windows/macOS/Linux binaries and installers for bug-bounty
relevant vulnerabilities: missing binary protections, DLL hijacking,
Electron misconfigurations, update mechanism flaws, and SAST findings.
"""

import json
import os
import re
import shutil
import tempfile
from typing import Any

from core.logger import c, log, section
from core.utils import _cmd_exists, _read_file, _run, _run_json, _tmp_write, slugify

# ---------------------------------------------------------------------------
# Severity constants
# ---------------------------------------------------------------------------

CRITICAL = "CRITICAL"
HIGH     = "HIGH"
MEDIUM   = "MEDIUM"
LOW      = "LOW"
INFO     = "INFO"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _finding(severity: str, category: str, detail: str, location: str = "") -> dict:
    return {
        "severity": severity,
        "category": category,
        "detail":   detail,
        "location": location,
    }


def _grep_file(path: str, pattern: str, flags: int = re.IGNORECASE) -> list[str]:
    """Return lines matching *pattern* in *path* (up to 50 matches)."""
    content = _read_file(path)
    if not content:
        return []
    matches = []
    for line in content.splitlines():
        if re.search(pattern, line, flags):
            matches.append(line.strip())
            if len(matches) >= 50:
                break
    return matches


def _grep_dir(directory: str, pattern: str, extensions: tuple[str, ...] = ()) -> list[tuple[str, int, str]]:
    """
    Recursively search *directory* for lines matching *pattern*.
    Returns list of (filepath, lineno, line).
    """
    results: list[tuple[str, int, str]] = []
    for root, _dirs, files in os.walk(directory):
        for fname in files:
            if extensions and not any(fname.endswith(ext) for ext in extensions):
                continue
            fpath = os.path.join(root, fname)
            try:
                with open(fpath, "r", encoding="utf-8", errors="replace") as fh:
                    for lineno, line in enumerate(fh, 1):
                        if re.search(pattern, line, re.IGNORECASE):
                            results.append((fpath, lineno, line.strip()))
                            if len(results) >= 200:
                                return results
            except OSError:
                continue
    return results


# ---------------------------------------------------------------------------
# Strings / secret patterns
# ---------------------------------------------------------------------------

SECRET_PATTERNS: list[tuple[str, str, str]] = [
    # (regex, severity, label)
    (r"AIza[0-9A-Za-z\-_]{35}",                HIGH,   "Google API Key"),
    (r"AKIA[0-9A-Z]{16}",                       CRITICAL, "AWS Access Key"),
    (r"sk-[A-Za-z0-9]{32,}",                   HIGH,   "OpenAI / Stripe Secret Key"),
    (r"(?i)password\s*[=:]\s*['\"]?[\w!@#$%^&*()\-+=]{6,}",
                                                HIGH,   "Hardcoded Password"),
    (r"(?i)(mysql|postgres|mongodb|redis|mssql)://[^'\"\s]+",
                                                HIGH,   "Database Connection String"),
    (r"file://[^\s\"']+",                       MEDIUM, "File URI Reference"),
    (r"(?i)(?:internal|corp|intranet)\.[a-z0-9\-]+\.[a-z]{2,}",
                                                MEDIUM, "Internal Hostname"),
    (r"(?i)debug\s*[=:]\s*true",                LOW,    "Debug Flag Enabled"),
    (r"https?://[^\s\"']{10,}",                 INFO,   "URL Found"),
    (r"(?i)select\s+.+\s+from\s+",             MEDIUM, "Embedded SQL Query"),
    (r"Bearer\s+[A-Za-z0-9\-_.~+/]{20,}",      HIGH,   "Bearer Token"),
    (r"-----BEGIN (?:RSA |EC )?PRIVATE KEY-----", CRITICAL, "Private Key"),
]


# ---------------------------------------------------------------------------
# Main platform class
# ---------------------------------------------------------------------------

class DesktopPlatform:
    """Desktop application vulnerability scanner for bug bounty programmes."""

    PLATFORM = "desktop"

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def run_recon(self, target: str, opts: dict) -> dict:
        """
        Perform full desktop application recon on *target* (binary or installer).
        Returns a recon dict consumed by build_briefing().
        """
        section(f"[0/10] Desktop recon — binary identification ({target})")

        recon: dict[str, Any] = {
            "target":              target,
            "binary_type":         "unknown",
            "strings_findings":    [],
            "protections":         {},
            "dll_issues":          [],
            "electron_issues":     [],
            "update_issues":       [],
            "sast_findings":       [],
            "windows_privesc":     [],
            "linux_privesc":       [],
            "memory_protocol":     [],
            "anti_analysis":       [],
            "all_findings":        [],
        }

        if not os.path.exists(target):
            log(f"Target path does not exist: {target}", level="error")
            return recon

        # ── [0/10] Binary identification ────────────────────────────────
        binary_type, version = self._identify_binary(target)
        recon["binary_type"] = binary_type
        log(f"Binary type: {binary_type}  Version: {version or 'unknown'}", level="ok")

        # ── [1/10] Strings extraction & secrets scan ─────────────────────
        section("[1/10] Strings extraction & secrets scan")
        recon["strings_findings"] = self._scan_strings(target, binary_type)

        # ── [2/10] Binary protections ────────────────────────────────────
        section("[2/10] Binary protections")
        recon["protections"] = self._check_protections(target, binary_type)

        # ── [3/10] DLL hijacking ─────────────────────────────────────────
        section("[3/10] DLL hijacking opportunities")
        recon["dll_issues"] = self._check_dll_hijacking(target, binary_type)

        # ── [4/10] Electron analysis ─────────────────────────────────────
        section("[4/10] Electron app analysis")
        electron_dir, recon["electron_issues"] = self._analyse_electron(target, binary_type)

        # ── [5/10] Update mechanism ──────────────────────────────────────
        section("[5/10] Update mechanism analysis")
        recon["update_issues"] = self._check_update_mechanism(target, binary_type)

        # ── [6/10] SAST on bundled source ────────────────────────────────
        section("[6/10] SAST on bundled source")
        sast_src = electron_dir if electron_dir else (
            os.path.dirname(os.path.abspath(target)) if os.path.isfile(target) else target
        )
        recon["sast_findings"] = self._run_sast(sast_src, binary_type)

        # ── [7/10] Windows privilege escalation ──────────────────────────
        section("[7/10] Windows privilege escalation vectors")
        recon["windows_privesc"] = self._step7_windows_privesc(target, binary_type)

        # ── [8/10] Linux privilege escalation ────────────────────────────
        section("[8/10] Linux privilege escalation vectors")
        recon["linux_privesc"] = self._step8_linux_privesc(target, binary_type)

        # ── [9/10] Memory & protocol analysis ────────────────────────────
        section("[9/10] Memory-mapped files, named pipes & IPC")
        recon["memory_protocol"] = self._step9_memory_protocol(target, binary_type)

        # ── [10/10] Anti-analysis protections ────────────────────────────
        section("[10/10] Anti-analysis & obfuscation checks")
        recon["anti_analysis"] = self._step10_anti_analysis(target, binary_type)

        # ── Aggregate ────────────────────────────────────────────────────
        all_findings: list[dict] = []
        for key in (
            "strings_findings", "dll_issues", "electron_issues",
            "update_issues", "sast_findings", "windows_privesc",
            "linux_privesc", "memory_protocol", "anti_analysis",
        ):
            all_findings.extend(recon[key])

        # Add protection findings
        all_findings.extend(self._protections_to_findings(recon["protections"]))

        # Deduplicate by (category, location)
        seen: set[tuple[str, str]] = set()
        deduped: list[dict] = []
        for f in all_findings:
            key_tuple = (f.get("category", ""), f.get("location", ""))
            if key_tuple not in seen:
                seen.add(key_tuple)
                deduped.append(f)

        sev_order = {CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, INFO: 4}
        deduped.sort(key=lambda x: sev_order.get(x.get("severity", INFO), 4))
        recon["all_findings"] = deduped

        log(f"Total unique findings: {len(deduped)}", level="ok")
        return recon

    # ------------------------------------------------------------------
    # Step implementations
    # ------------------------------------------------------------------

    def _identify_binary(self, target: str) -> tuple[str, str]:
        """
        Return (binary_type, version_string).
        binary_type: pe, elf, macho, electron, deb, rpm, dmg, zip, unknown
        """
        fname = os.path.basename(target).lower()

        # Extension-based quick check
        if fname.endswith(".deb"):
            return "deb", ""
        if fname.endswith(".rpm"):
            return "rpm", ""
        if fname.endswith(".dmg"):
            return "dmg", ""
        if fname.endswith(".apk"):
            return "apk", ""
        if fname.endswith(".zip"):
            return "zip", ""

        # Use 'file' command for deeper inspection
        file_out = _run(f'file "{target}"') if _cmd_exists("file") else ""
        binary_type = "unknown"
        if "PE32" in file_out or "PE32+" in file_out:
            binary_type = "pe"
        elif "ELF" in file_out:
            binary_type = "elf"
        elif "Mach-O" in file_out:
            binary_type = "macho"
        elif not file_out:
            # Fallback: check magic bytes
            try:
                with open(target, "rb") as fh:
                    magic = fh.read(4)
                if magic[:2] == b"MZ":
                    binary_type = "pe"
                elif magic[:4] == b"\x7fELF":
                    binary_type = "elf"
                elif magic[:4] in (b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe",
                                   b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe"):
                    binary_type = "macho"
            except OSError:
                pass

        # Electron detection
        strings_sample = _run(f'strings "{target}" 2>/dev/null | head -500') if _cmd_exists("strings") else ""
        if "electron" in strings_sample.lower() or "app.asar" in strings_sample.lower():
            binary_type = "electron"
        # Check adjacent files
        parent = os.path.dirname(os.path.abspath(target))
        if os.path.exists(os.path.join(parent, "resources", "app.asar")) or \
           os.path.exists(os.path.join(parent, "app.asar")):
            binary_type = "electron"

        # Version extraction
        version = ""
        if _cmd_exists("strings"):
            ver_out = _run(f'strings "{target}" 2>/dev/null | grep -iE "version[^a-z]" | head -5')
            if ver_out:
                m = re.search(r"(\d+\.\d+[\.\d]*)", ver_out)
                if m:
                    version = m.group(1)

        return binary_type, version

    # -- [1/10] Strings & secrets --------------------------------------------

    def _scan_strings(self, target: str, binary_type: str) -> list[dict]:
        findings: list[dict] = []

        # Extract strings from binary
        if _cmd_exists("strings"):
            strings_raw = _run(f'strings "{target}" 2>/dev/null', timeout=60)
        else:
            # Attempt Python fallback: extract printable sequences >= 4 chars
            try:
                with open(target, "rb") as fh:
                    data = fh.read()
                strings_raw = re.sub(
                    rb"[^\x20-\x7e]", b"\n",
                    data,
                ).decode("ascii", errors="replace")
            except OSError:
                strings_raw = ""

        # Write strings to temp file for trufflehog
        if strings_raw:
            tmp_strings = os.path.join(tempfile.gettempdir(), f"hunter_strings_{slugify(target)}.txt")
            with open(tmp_strings, "w", encoding="utf-8", errors="replace") as fh:
                fh.write(strings_raw)

            # Scan strings for secret patterns
            for line in strings_raw.splitlines():
                for pattern, sev, label in SECRET_PATTERNS:
                    if re.search(pattern, line):
                        findings.append(_finding(
                            sev,
                            f"Hardcoded Secret: {label}",
                            f"Found in binary strings: {line[:120]}",
                            os.path.basename(target),
                        ))

        # TruffleHog on the binary directory
        target_dir = os.path.dirname(os.path.abspath(target)) if os.path.isfile(target) else target
        if _cmd_exists("trufflehog"):
            log("Running trufflehog filesystem scan …")
            th_raw = _run(f'trufflehog filesystem "{target_dir}" --json 2>/dev/null', timeout=120)
            for line in th_raw.splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    obj = json.loads(line)
                    det = obj.get("DetectorName", "unknown")
                    raw = obj.get("Raw", "")[:100]
                    src = obj.get("SourceMetadata", {}).get("Data", {})
                    loc = str(src)[:80]
                    findings.append(_finding(
                        HIGH,
                        f"TruffleHog:{det}",
                        f"Secret detected: {raw}",
                        loc,
                    ))
                except json.JSONDecodeError:
                    continue

        log(f"Strings scan: {len(findings)} finding(s).", level="ok")
        return findings

    # -- [2/10] Binary protections -------------------------------------------

    def _check_protections(self, target: str, binary_type: str) -> dict:
        """
        Return a dict of protection name → (present: bool, severity: str, note: str).
        """
        protections: dict[str, dict] = {}

        if binary_type == "pe":
            objdump_out = _run(f'objdump -p "{target}" 2>/dev/null') if _cmd_exists("objdump") else ""

            protections["ASLR"] = {
                "present":  "DYNAMIC_BASE" in objdump_out,
                "severity": MEDIUM,
                "note":     "Address Space Layout Randomization — missing increases exploit reliability.",
            }
            protections["DEP/NX"] = {
                "present":  "NX_COMPAT" in objdump_out,
                "severity": MEDIUM,
                "note":     "Data Execution Prevention — missing allows shellcode on stack/heap.",
            }
            protections["SafeSEH"] = {
                "present":  "SafeSEH" in objdump_out,
                "severity": MEDIUM,
                "note":     "Safe Structured Exception Handling — missing allows SEH chain overwrites.",
            }
            protections["CFG"] = {
                "present":  "GUARD_CF" in objdump_out,
                "severity": LOW,
                "note":     "Control Flow Guard — missing weakens return-oriented programming mitigations.",
            }

            # Authenticode signature check
            if _cmd_exists("osslsigncode"):
                sig_out = _run(f'osslsigncode verify "{target}" 2>&1')
                signed = "Signature" in sig_out and "failed" not in sig_out.lower()
            else:
                signed = False
            protections["Authenticode"] = {
                "present":  signed,
                "severity": MEDIUM,
                "note":     "Authenticode signature — unsigned binary allows silent replacement.",
            }

        elif binary_type == "elf":
            objdump_out = _run(f'objdump -p "{target}" 2>/dev/null') if _cmd_exists("objdump") else ""
            readelf_out = _run(f'readelf -l "{target}" 2>/dev/null') if _cmd_exists("readelf") else ""

            protections["NX"] = {
                "present":  "GNU_STACK" in readelf_out and "RWE" not in readelf_out,
                "severity": MEDIUM,
                "note":     "Non-executable stack — missing allows shellcode execution on stack.",
            }
            protections["PIE"] = {
                "present":  "DYN" in (_run(f'readelf -h "{target}" 2>/dev/null')),
                "severity": MEDIUM,
                "note":     "Position Independent Executable — missing makes ASLR ineffective.",
            }
            protections["RPATH"] = {
                "present":  "RPATH" not in objdump_out,  # True = not vulnerable
                "severity": HIGH,
                "note":     "RPATH set — attacker-controlled library search path allows DLL-style hijacking.",
            }
            protections["Stack Canary"] = {
                "present":  "__stack_chk_fail" in (_run(f'nm "{target}" 2>/dev/null')),
                "severity": MEDIUM,
                "note":     "Stack canary — missing allows stack smashing without detection.",
            }

        elif binary_type in ("macho", "electron"):
            codesign_out = _run(f'codesign -v "{target}" 2>&1') if _cmd_exists("codesign") else ""
            protections["Code Signature"] = {
                "present":  "satisfies its Designated Requirement" in codesign_out or codesign_out == "",
                "severity": MEDIUM,
                "note":     "macOS code signature — missing or invalid allows binary tampering.",
            }
            protections["Hardened Runtime"] = {
                "present":  "runtime" in codesign_out.lower(),
                "severity": MEDIUM,
                "note":     "Hardened Runtime — missing enables dylib injection and memory attacks.",
            }

        log(f"Protections checked: {len(protections)}", level="ok")
        return protections

    def _protections_to_findings(self, protections: dict) -> list[dict]:
        findings: list[dict] = []
        for name, info in protections.items():
            if not info.get("present", True):
                findings.append(_finding(
                    info.get("severity", MEDIUM),
                    f"Missing Protection: {name}",
                    info.get("note", ""),
                    "binary",
                ))
        return findings

    # -- [3/10] DLL hijacking ------------------------------------------------

    def _check_dll_hijacking(self, target: str, binary_type: str) -> list[dict]:
        issues: list[dict] = []
        if binary_type not in ("pe", "electron"):
            return issues

        if not _cmd_exists("strings"):
            return issues

        strings_raw = _run(f'strings "{target}" 2>/dev/null', timeout=60)
        dll_names: list[str] = []
        for line in strings_raw.splitlines():
            if re.search(r"\.dll$", line, re.IGNORECASE):
                dll_names.append(line.strip())

        # Unique DLL names
        dll_names = list(dict.fromkeys(dll_names))
        parent_dir = os.path.dirname(os.path.abspath(target)) if os.path.isfile(target) else target

        missing_dlls: list[str] = []
        for dll in dll_names[:50]:
            dll_path = os.path.join(parent_dir, dll)
            # Flag known-safe system DLLs less aggressively
            system_dlls = {
                "kernel32.dll", "user32.dll", "ntdll.dll", "advapi32.dll",
                "msvcrt.dll", "ole32.dll", "shell32.dll", "ws2_32.dll",
                "gdi32.dll", "comctl32.dll", "comdlg32.dll", "version.dll",
                "wininet.dll", "urlmon.dll", "shlwapi.dll",
            }
            if dll.lower() in system_dlls:
                continue
            if not os.path.exists(dll_path):
                missing_dlls.append(dll)

        if missing_dlls:
            issues.append(_finding(
                HIGH,
                "DLL Hijacking — Missing DLLs",
                f"Binary references DLLs not found in application directory: "
                f"{', '.join(missing_dlls[:10])}. "
                "Plant these in the application directory to hijack execution.",
                parent_dir,
            ))

        # Check for LoadLibrary with relative paths (strings heuristic)
        if re.search(r'LoadLibrary[AW]?\s*\(.*"(?:[^\\/:*?"<>|]+\.dll)"', strings_raw, re.IGNORECASE):
            issues.append(_finding(
                HIGH,
                "DLL Hijacking — Relative LoadLibrary",
                "Binary appears to call LoadLibrary with a relative DLL path — "
                "DLL planting attack possible.",
                os.path.basename(target),
            ))

        # Installer temp-dir DLL planting
        if re.search(r"[Tt]emp|%[Tt][Ee][Mm][Pp]%", strings_raw):
            issues.append(_finding(
                MEDIUM,
                "DLL Hijacking — Temp Dir Usage",
                "Binary or installer references %TEMP% directory — "
                "verify DLLs are not loaded from temp locations during install.",
                os.path.basename(target),
            ))

        log(f"DLL hijacking: {len(issues)} issue(s).", level="ok")
        return issues

    # -- [4/10] Electron analysis --------------------------------------------

    def _analyse_electron(self, target: str, binary_type: str) -> tuple[str, list[dict]]:
        """
        Returns (extracted_dir, issues).
        extracted_dir is the path to extracted app source (empty string if N/A).
        """
        issues: list[dict] = []

        # Locate app.asar
        asar_paths: list[str] = []
        parent_dir = os.path.dirname(os.path.abspath(target)) if os.path.isfile(target) else target

        candidates = [
            os.path.join(parent_dir, "resources", "app.asar"),
            os.path.join(parent_dir, "app.asar"),
            os.path.join(parent_dir, "Contents", "Resources", "app.asar"),
        ]
        for c_path in candidates:
            if os.path.isfile(c_path):
                asar_paths.append(c_path)

        if not asar_paths and binary_type != "electron":
            return "", []

        if not asar_paths:
            log("Electron binary detected but no app.asar found adjacent to target.", level="warn")
            return "", []

        asar_file = asar_paths[0]
        out_dir = os.path.join(tempfile.gettempdir(), f"hunter_asar_{slugify(target)}")
        os.makedirs(out_dir, exist_ok=True)

        # Extract asar
        extracted = False
        if _cmd_exists("asar"):
            result = _run(f'asar extract "{asar_file}" "{out_dir}"', timeout=60)
            extracted = os.path.exists(os.path.join(out_dir, "package.json"))
        if not extracted and _cmd_exists("npx"):
            _run(f'npx asar extract "{asar_file}" "{out_dir}"', timeout=90)
            extracted = os.path.exists(os.path.join(out_dir, "package.json"))

        if not extracted:
            log("Could not extract app.asar — asar/npx not available.", level="warn")
            issues.append(_finding(
                INFO,
                "Electron: asar Not Extracted",
                "app.asar found but could not be extracted (install asar or npx).",
                asar_file,
            ))
            return "", issues

        log(f"Extracted asar to {out_dir}", level="ok")

        # Parse package.json for security-relevant settings
        pkg_json_path = os.path.join(out_dir, "package.json")
        pkg = {}
        try:
            with open(pkg_json_path, "r", encoding="utf-8", errors="replace") as fh:
                pkg = json.load(fh)
        except (json.JSONDecodeError, OSError):
            pass

        # Flatten BrowserWindow / webPreferences from package.json / main.js
        main_js_path = os.path.join(out_dir, pkg.get("main", "main.js"))
        main_src = _read_file(main_js_path) if os.path.isfile(main_js_path) else ""
        combined_src = main_src

        # Also scan index.js / index.ts
        for alt_main in ("index.js", "src/main.js", "app/main.js"):
            alt_path = os.path.join(out_dir, alt_main)
            if os.path.isfile(alt_path):
                combined_src += "\n" + _read_file(alt_path)

        checks = [
            ("nodeIntegration\\s*:\\s*true",           HIGH,    "nodeIntegration: true",
             "nodeIntegration enabled — renderer processes have full Node.js access (RCE if XSS occurs)."),
            ("contextIsolation\\s*:\\s*false",         HIGH,    "contextIsolation: false",
             "contextIsolation disabled — renderer can directly access Electron/Node APIs."),
            ("webSecurity\\s*:\\s*false",              HIGH,    "webSecurity: false",
             "webSecurity disabled — SOP bypassed, cross-origin data theft possible."),
            ("allowRunningInsecureContent\\s*:\\s*true", HIGH, "allowRunningInsecureContent: true",
             "Insecure (HTTP) content allowed in HTTPS page — MITM downgrade vector."),
            ("enableRemoteModule\\s*:\\s*true",        HIGH,    "enableRemoteModule: true",
             "Remote module enabled — deprecated, exposes Node.js objects to renderer."),
            ("sandbox\\s*:\\s*false",                  MEDIUM,  "sandbox: false",
             "Renderer sandbox disabled — reduces exploit difficulty for renderer-side RCE."),
        ]

        for pattern, sev, label, note in checks:
            if re.search(pattern, combined_src, re.IGNORECASE):
                issues.append(_finding(sev, f"Electron: {label}", note, main_js_path))

        # Scan extracted JS for dangerous patterns
        dangerous_patterns = [
            (r"\beval\s*\(",                    HIGH,   "eval() Usage",
             "eval() in renderer — XSS in page leads to direct code execution."),
            (r"innerHTML\s*=",                  MEDIUM, "innerHTML Assignment",
             "innerHTML assignment — potential XSS sink without sanitisation."),
            (r"require\s*\(\s*['\"]child_process",  CRITICAL, "child_process in Renderer",
             "child_process required in renderer — combined with nodeIntegration allows OS command execution."),
            (r"shell\.openExternal\s*\(",       HIGH,   "shell.openExternal",
             "shell.openExternal with user input leads to arbitrary URL opening / RCE on some OS."),
            (r"ipcMain\.on\s*\(",               MEDIUM, "IPC Channel",
             "IPC channel registered — verify user-supplied data is not passed to exec/spawn."),
        ]

        js_hits = _grep_dir(out_dir, r"eval\(|innerHTML\s*=|child_process|shell\.openExternal|ipcMain\.on",
                            (".js", ".ts", ".jsx", ".tsx"))
        for fpath, lineno, line in js_hits[:30]:
            for pattern, sev, label, note in dangerous_patterns:
                if re.search(pattern, line, re.IGNORECASE):
                    issues.append(_finding(
                        sev,
                        f"Electron Source: {label}",
                        f"{note}  Line: {line[:120]}",
                        f"{os.path.relpath(fpath, out_dir)}:{lineno}",
                    ))

        # Hardcoded secrets in extracted JS
        for fpath, lineno, line in _grep_dir(
            out_dir,
            r'AKIA|AIza|sk-|password\s*[=:]\s*["\']|Bearer\s+',
            (".js", ".ts", ".json"),
        )[:20]:
            issues.append(_finding(
                HIGH,
                "Electron Source: Hardcoded Secret",
                f"Possible secret in source: {line[:120]}",
                f"{os.path.relpath(fpath, out_dir)}:{lineno}",
            ))

        log(f"Electron analysis: {len(issues)} issue(s).", level="ok")
        return out_dir, issues

    # -- [5/10] Update mechanism --------------------------------------------

    def _check_update_mechanism(self, target: str, binary_type: str) -> list[dict]:
        issues: list[dict] = []

        if not _cmd_exists("strings"):
            return issues

        strings_raw = _run(f'strings "{target}" 2>/dev/null', timeout=60)

        # Find update-related URLs
        update_urls: list[str] = []
        for line in strings_raw.splitlines():
            if re.search(r"(?:update|upgrade|release|download|autoupdate)", line, re.IGNORECASE):
                url_m = re.search(r"https?://[^\s\"']{10,}", line)
                if url_m:
                    update_urls.append(url_m.group(0))

        # Check for HTTP (non-HTTPS) update URLs
        for url in update_urls:
            if url.startswith("http://"):
                issues.append(_finding(
                    CRITICAL,
                    "Update via HTTP (MITM RCE)",
                    f"Update fetched over plain HTTP — MITM attacker can replace update "
                    f"package with malicious binary. URL: {url}",
                    os.path.basename(target),
                ))

        # Signature verification heuristic: look for absence of verify/signature strings near update
        update_src = "\n".join(
            l for l in strings_raw.splitlines()
            if re.search(r"update|download|upgrade", l, re.IGNORECASE)
        )
        has_sig_check = bool(re.search(
            r"(?:verify|signature|checksum|sha256|sha512|hmac|pgp|gpg)",
            update_src, re.IGNORECASE,
        ))
        if update_urls and not has_sig_check:
            issues.append(_finding(
                CRITICAL,
                "Missing Update Signature Verification",
                "Update mechanism found but no signature/checksum verification detected "
                "in binary strings — downloaded updates may not be verified before execution.",
                os.path.basename(target),
            ))
        elif update_urls and has_sig_check:
            log("Update signature verification strings detected.", level="ok")

        log(f"Update mechanism: {len(issues)} issue(s).", level="ok")
        return issues

    # -- [6/10] SAST ---------------------------------------------------------

    def _run_sast(self, source_dir: str, binary_type: str) -> list[dict]:
        findings: list[dict] = []

        if not os.path.isdir(source_dir):
            return findings

        # semgrep
        if _cmd_exists("semgrep"):
            log("Running semgrep …")
            semgrep_out = _run(
                f'semgrep --config=auto "{source_dir}" --json 2>/dev/null',
                timeout=300,
            )
            try:
                data = json.loads(semgrep_out)
                for result in data.get("results", [])[:50]:
                    sev_str = result.get("extra", {}).get("severity", "WARNING").upper()
                    sev_map = {"ERROR": HIGH, "WARNING": MEDIUM, "INFO": LOW}
                    sev = sev_map.get(sev_str, MEDIUM)
                    msg  = result.get("extra", {}).get("message", "")[:300]
                    path = result.get("path", "")
                    line = result.get("start", {}).get("line", "?")
                    findings.append(_finding(
                        sev,
                        f"Semgrep:{result.get('check_id', 'rule')}",
                        msg,
                        f"{path}:{line}",
                    ))
            except (json.JSONDecodeError, KeyError):
                pass

        # bandit (Python source)
        if _cmd_exists("bandit") and binary_type not in ("pe", "elf", "macho"):
            log("Running bandit …")
            bandit_out = _run(
                f'bandit -r "{source_dir}" -f json 2>/dev/null',
                timeout=180,
            )
            try:
                data = json.loads(bandit_out)
                for result in data.get("results", [])[:50]:
                    sev_str = result.get("issue_severity", "LOW").upper()
                    sev_map = {"HIGH": HIGH, "MEDIUM": MEDIUM, "LOW": LOW}
                    sev = sev_map.get(sev_str, LOW)
                    text = result.get("issue_text", "")[:300]
                    fname = result.get("filename", "")
                    lineno = result.get("line_number", "?")
                    findings.append(_finding(
                        sev,
                        f"Bandit:{result.get('test_id', '')}",
                        text,
                        f"{fname}:{lineno}",
                    ))
            except (json.JSONDecodeError, KeyError):
                pass

        # Manual dangerous-pattern scan
        danger_hits = _grep_dir(
            source_dir,
            r"\bexec\s*\(|\beval\s*\(|child_process\.exec|os\.system\s*\(|subprocess\.call",
            (".js", ".ts", ".py", ".rb", ".php"),
        )
        for fpath, lineno, line in danger_hits[:20]:
            findings.append(_finding(
                HIGH,
                "Dangerous Function: exec/eval",
                f"Dangerous function call that may accept user input: {line[:120]}",
                f"{fpath}:{lineno}",
            ))

        # Path traversal
        path_hits = _grep_dir(
            source_dir,
            r"(?:path\.join|open|readFile)\s*\([^)]*req\.|user_input|argv",
            (".js", ".ts", ".py"),
        )
        for fpath, lineno, line in path_hits[:10]:
            findings.append(_finding(
                MEDIUM,
                "Potential Path Traversal",
                f"File operation with potentially user-supplied path: {line[:120]}",
                f"{fpath}:{lineno}",
            ))

        log(f"SAST: {len(findings)} finding(s).", level="ok")
        return findings

    # -- [7/10] Windows privilege escalation ----------------------------------

    def _step7_windows_privesc(self, target: str, binary_type: str) -> list[dict]:
        """Windows privilege escalation vectors."""
        issues: list[dict] = []

        # Unquoted service paths
        log("Checking for unquoted service paths …")
        svc_paths_raw = _run(
            'wmic service get name,pathname,startmode 2>/dev/null',
            timeout=30,
        )
        if not svc_paths_raw:
            svc_paths_raw = _run(
                'wmic service get pathname 2>/dev/null',
                timeout=20,
            )
        for line in svc_paths_raw.splitlines():
            # A path with a space not enclosed in quotes is exploitable
            # Pattern: contains space, does not start with " or contain no quotes around the path segment
            if re.search(r"[A-Za-z]:\\[^\"]+\s[^\"]+\.(exe|bat|cmd)", line, re.IGNORECASE):
                if '"' not in line:
                    issues.append(_finding(
                        HIGH,
                        "Windows PrivEsc: Unquoted Service Path",
                        f"Service path with spaces not quoted — Windows will try intermediate "
                        f"paths first: {line.strip()[:200]}. Plant executable at earlier path segment "
                        "to execute as SYSTEM.",
                        "service_paths",
                    ))

        # Weak service permissions: service binary in user-writable location
        if os.path.isfile(target) and binary_type == "pe":
            icacls_out = _run(f'icacls "{target}" 2>/dev/null', timeout=15)
            if re.search(r"(Everyone|BUILTIN\\Users|NT AUTHORITY\\Authenticated Users)\s*:.*[FW]",
                         icacls_out, re.IGNORECASE):
                issues.append(_finding(
                    CRITICAL,
                    "Windows PrivEsc: Weak Service Binary Permissions",
                    f"Service binary at {target} is writable by non-admin group — "
                    "replace binary with malicious executable to gain SYSTEM privileges.",
                    target,
                ))

        # AlwaysInstallElevated registry check
        aie_hkcu = _run(
            'reg query HKCU\\Software\\Policies\\Microsoft\\Windows\\Installer '
            '/v AlwaysInstallElevated 2>/dev/null',
            timeout=10,
        )
        aie_hklm = _run(
            'reg query HKLM\\Software\\Policies\\Microsoft\\Windows\\Installer '
            '/v AlwaysInstallElevated 2>/dev/null',
            timeout=10,
        )
        if "0x1" in aie_hkcu and "0x1" in aie_hklm:
            issues.append(_finding(
                CRITICAL,
                "Windows PrivEsc: AlwaysInstallElevated Enabled",
                "AlwaysInstallElevated is set to 1 in both HKCU and HKLM — "
                "any .msi package will install with SYSTEM privileges. "
                "Create malicious MSI: msfvenom -p windows/x64/shell_reverse_tcp -f msi.",
                "registry",
            ))

        # Scheduled tasks running as SYSTEM with user-writable scripts
        schtasks_out = _run(
            'schtasks /query /fo CSV /v 2>/dev/null',
            timeout=30,
        )
        for line in schtasks_out.splitlines():
            if re.search(r"SYSTEM", line, re.IGNORECASE):
                # Extract the task action path
                path_m = re.search(r'"([A-Za-z]:\\[^"]+\.(exe|bat|cmd|ps1))"', line)
                if path_m:
                    task_path = path_m.group(1)
                    if os.path.isfile(task_path):
                        icacls_task = _run(f'icacls "{task_path}" 2>/dev/null', timeout=10)
                        if re.search(
                            r"(Everyone|BUILTIN\\Users)\s*:.*[FW]", icacls_task, re.IGNORECASE
                        ):
                            issues.append(_finding(
                                CRITICAL,
                                "Windows PrivEsc: SYSTEM Scheduled Task with Writable Script",
                                f"Scheduled task runs as SYSTEM but script is user-writable: "
                                f"{task_path} — modify script to execute arbitrary commands as SYSTEM.",
                                task_path,
                            ))

        # Registry autorun writable paths
        autorun_out = _run(
            'reg query HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run 2>/dev/null',
            timeout=10,
        )
        for line in autorun_out.splitlines():
            path_m = re.search(r'"([A-Za-z]:\\[^"]+\.(exe|bat|cmd))"', line)
            if path_m:
                ar_path = path_m.group(1)
                if os.path.isfile(ar_path):
                    icacls_ar = _run(f'icacls "{ar_path}" 2>/dev/null', timeout=10)
                    if re.search(
                        r"(Everyone|BUILTIN\\Users)\s*:.*[FW]", icacls_ar, re.IGNORECASE
                    ):
                        issues.append(_finding(
                            HIGH,
                            "Windows PrivEsc: Writable Autorun Path",
                            f"Autorun registry entry points to user-writable binary: {ar_path} — "
                            "replace or modify to execute code on next login.",
                            ar_path,
                        ))

        # DLL search order hijacking: missing DLLs in app directory
        if binary_type == "pe" and _cmd_exists("strings"):
            parent_dir = os.path.dirname(os.path.abspath(target)) if os.path.isfile(target) else target
            strings_raw = _run(f'strings "{target}" 2>/dev/null', timeout=30)
            for line in strings_raw.splitlines():
                if re.search(r"\.dll$", line, re.IGNORECASE):
                    dll = line.strip()
                    dll_in_app = os.path.join(parent_dir, dll)
                    # Candidate for search-order hijack if not present in app dir
                    system_dlls = {
                        "kernel32.dll", "user32.dll", "ntdll.dll", "advapi32.dll",
                        "msvcrt.dll", "ole32.dll", "shell32.dll", "ws2_32.dll",
                    }
                    if dll.lower() not in system_dlls and not os.path.exists(dll_in_app):
                        issues.append(_finding(
                            HIGH,
                            "Windows PrivEsc: DLL Search Order Hijacking",
                            f"DLL '{dll}' not found in application directory — Windows will search "
                            "current directory and user-writable PATH locations first. "
                            "Plant malicious DLL in app directory to hijack execution.",
                            parent_dir,
                        ))
                        break  # One finding per binary is sufficient

        log(f"Windows privesc: {len(issues)} issue(s).", level="ok")
        return issues

    # -- [8/10] Linux privilege escalation -----------------------------------

    def _step8_linux_privesc(self, target: str, binary_type: str) -> list[dict]:
        """Linux privilege escalation vectors."""
        issues: list[dict] = []

        if binary_type not in ("elf", "unknown"):
            log("Skipping Linux privesc checks for non-ELF binary type.", level="info")
            return issues

        # SUID/SGID binaries
        log("Scanning for SUID/SGID binaries …")
        suid_out = _run(
            'find / -perm -u=s -type f 2>/dev/null',
            timeout=60,
        )
        suid_bins = [l.strip() for l in suid_out.splitlines() if l.strip()]
        if suid_bins:
            # Filter out known legitimate SUID binaries
            expected_suid = {
                "/usr/bin/sudo", "/usr/bin/su", "/usr/bin/passwd", "/bin/su",
                "/usr/bin/newgrp", "/usr/bin/gpasswd", "/usr/bin/chsh",
                "/usr/bin/chfn", "/bin/ping", "/usr/bin/pkexec",
            }
            unexpected_suid = [b for b in suid_bins if b not in expected_suid]
            if unexpected_suid:
                issues.append(_finding(
                    HIGH,
                    "Linux PrivEsc: Non-Standard SUID Binaries",
                    f"SUID binaries found outside standard set — check each against GTFOBins "
                    f"for privilege escalation: {', '.join(unexpected_suid[:10])}",
                    "filesystem",
                ))

        # World-writable files in sensitive locations
        log("Checking world-writable files in /etc, /usr/bin, /usr/sbin …")
        writable_out = _run(
            'find /etc /usr/bin /usr/sbin -writable 2>/dev/null',
            timeout=30,
        )
        writable_files = [l.strip() for l in writable_out.splitlines() if l.strip()]
        if writable_files:
            issues.append(_finding(
                HIGH,
                "Linux PrivEsc: World-Writable Files in Sensitive Directories",
                f"Files in /etc or /usr/bin that are world-writable — modify to inject "
                f"malicious content: {', '.join(writable_files[:10])}",
                "filesystem",
            ))

        # Sudo NOPASSWD misconfigurations
        sudoers_paths = ["/etc/sudoers"]
        sudoers_d = _run('find /etc/sudoers.d -type f 2>/dev/null', timeout=10)
        for sp in sudoers_d.splitlines():
            if sp.strip():
                sudoers_paths.append(sp.strip())

        for sp in sudoers_paths:
            if os.path.isfile(sp):
                content = _read_file(sp)
                if content and re.search(r"NOPASSWD", content):
                    issues.append(_finding(
                        HIGH,
                        "Linux PrivEsc: Sudo NOPASSWD Entry",
                        f"sudoers file {sp} contains NOPASSWD — "
                        "affected user can run listed commands as root without password.",
                        sp,
                    ))

        # Cron jobs with world-writable scripts
        cron_dirs = ["/etc/cron.d", "/etc/cron.daily", "/etc/cron.weekly",
                     "/etc/cron.monthly", "/etc/crontab"]
        for cron_path in cron_dirs:
            if os.path.isfile(cron_path):
                content = _read_file(cron_path)
                scripts = re.findall(r"(/\S+\.sh|\S+/\S+)", content or "")
                for script in scripts[:10]:
                    if os.path.isfile(script):
                        stat_out = _run(f'stat -c "%a %n" "{script}" 2>/dev/null', timeout=5)
                        if stat_out and re.match(r"[67][67][67]", stat_out.strip()):
                            issues.append(_finding(
                                HIGH,
                                "Linux PrivEsc: World-Writable Cron Script",
                                f"Cron script is world-writable: {script} — "
                                "modify to execute arbitrary code at cron schedule time.",
                                script,
                            ))
            elif os.path.isdir(cron_path):
                for fname in os.listdir(cron_path):
                    fpath = os.path.join(cron_path, fname)
                    content = _read_file(fpath)
                    scripts = re.findall(r"(/\S+\.sh|\S+/\S+)", content or "")
                    for script in scripts[:5]:
                        if os.path.isfile(script):
                            stat_out = _run(f'stat -c "%a %n" "{script}" 2>/dev/null', timeout=5)
                            if stat_out and re.match(r"[67][67][67]", stat_out.strip()):
                                issues.append(_finding(
                                    HIGH,
                                    "Linux PrivEsc: World-Writable Cron Script",
                                    f"Cron script is world-writable: {script}",
                                    script,
                                ))

        # PATH hijacking: setuid binary using relative command paths
        if os.path.isfile(target) and _cmd_exists("strings"):
            strings_raw = _run(f'strings "{target}" 2>/dev/null', timeout=30)
            # Look for exec calls without full path (common commands without /)
            relative_cmds = re.findall(
                r'"(?!/)([a-z]{2,15})"',
                strings_raw,
            )
            common_cmds = {"ls", "cat", "cp", "mv", "rm", "mkdir", "chmod", "ping",
                           "grep", "awk", "sed", "find", "curl", "wget", "python",
                           "python3", "bash", "sh", "id", "whoami"}
            found_relative = [c for c in set(relative_cmds) if c in common_cmds]
            if found_relative and os.access(target, os.X_OK):
                stat_out = _run(f'stat -c "%a" "{target}" 2>/dev/null', timeout=5)
                if stat_out and int(stat_out.strip() or "0", 8) & 0o4000:
                    issues.append(_finding(
                        HIGH,
                        "Linux PrivEsc: SUID Binary Uses Relative Command Path",
                        f"SUID binary references commands without full path: {found_relative[:5]} — "
                        "PATH hijacking: place malicious binary earlier in $PATH to run as root.",
                        target,
                    ))

        # LD_PRELOAD: check if any setuid program doesn't clear environment
        if _cmd_exists("readelf") and os.path.isfile(target):
            readelf_dyn = _run(f'readelf -d "{target}" 2>/dev/null', timeout=15)
            if "NEEDED" in readelf_dyn:
                stat_out = _run(f'stat -c "%a" "{target}" 2>/dev/null', timeout=5)
                if stat_out and int(stat_out.strip() or "0", 8) & 0o4000:
                    # Check for PT_INTERP which uses ld.so — if not statically linked,
                    # LD_PRELOAD can apply unless binary uses secure-execution
                    if "Shared library" in _run(f'file "{target}" 2>/dev/null', timeout=5):
                        issues.append(_finding(
                            CRITICAL,
                            "Linux PrivEsc: SUID Binary May Be LD_PRELOAD Vulnerable",
                            f"SUID binary {os.path.basename(target)} is dynamically linked — "
                            "if it does not trigger secure-execution mode, LD_PRELOAD injection "
                            "allows code execution as the setuid owner.",
                            target,
                        ))

        # RPATH issues
        if _cmd_exists("objdump") and os.path.isfile(target):
            objdump_out = _run(f'objdump -p "{target}" 2>/dev/null', timeout=15)
            rpath_m = re.search(r"RPATH\s+(.+)", objdump_out)
            if rpath_m:
                rpath_val = rpath_m.group(1).strip()
                if "." in rpath_val.split(":") or any(
                    not os.path.isabs(p) for p in rpath_val.split(":")
                ):
                    issues.append(_finding(
                        HIGH,
                        "Linux PrivEsc: Dangerous RPATH (Relative or Dot)",
                        f"Binary has RPATH containing '.' or relative path: {rpath_val} — "
                        "place malicious .so in current directory to hijack library loading.",
                        target,
                    ))
                else:
                    # Even absolute RPATH in user-writable dir is exploitable
                    for rpath_entry in rpath_val.split(":"):
                        if os.path.isdir(rpath_entry):
                            stat_out = _run(
                                f'stat -c "%a" "{rpath_entry}" 2>/dev/null', timeout=5
                            )
                            if stat_out and int(stat_out.strip() or "0", 8) & 0o002:
                                issues.append(_finding(
                                    HIGH,
                                    "Linux PrivEsc: RPATH Points to World-Writable Directory",
                                    f"RPATH entry {rpath_entry} is world-writable — "
                                    "plant malicious .so to hijack library loading.",
                                    target,
                                ))

        log(f"Linux privesc: {len(issues)} issue(s).", level="ok")
        return issues

    # -- [9/10] Memory-mapped files, named pipes & IPC -----------------------

    def _step9_memory_protocol(self, target: str, binary_type: str) -> list[dict]:
        """Memory-mapped files, named pipes, IPC, and protocol handler vulnerabilities."""
        issues: list[dict] = []

        if not _cmd_exists("strings") or not os.path.isfile(target):
            return issues

        strings_raw = _run(f'strings "{target}" 2>/dev/null', timeout=60)

        # Memory-mapped files with weak ACLs (Windows)
        if binary_type == "pe":
            if re.search(r"CreateFileMapping", strings_raw):
                # Check if PAGE_READWRITE and FILE_MAP_ALL_ACCESS appear
                if re.search(r"(PAGE_READWRITE|FILE_MAP_ALL_ACCESS|0x04|0xF001F)", strings_raw):
                    # Check for NULL security attributes (world-accessible)
                    if re.search(r"(NULL|nullptr|0,\s*0,\s*0)", strings_raw):
                        issues.append(_finding(
                            HIGH,
                            "IPC: Shared Memory with Potential NULL DACL",
                            "CreateFileMapping with PAGE_READWRITE/FILE_MAP_ALL_ACCESS and NULL "
                            "security descriptor — shared memory may be accessible to all users, "
                            "enabling cross-process data theft or injection.",
                            os.path.basename(target),
                        ))

            # Named pipes with NULL DACL
            if re.search(r"CreateNamedPipe", strings_raw):
                if re.search(r"(SECURITY_ATTRIBUTES.*NULL|NULL.*SECURITY_ATTRIBUTES|lpSecurityDescriptor\s*=\s*NULL)",
                             strings_raw):
                    issues.append(_finding(
                        HIGH,
                        "IPC: Named Pipe with NULL DACL",
                        "CreateNamedPipe with NULL security descriptor — any process (including "
                        "low-privilege) can connect to the pipe, enabling impersonation or data injection.",
                        os.path.basename(target),
                    ))
                else:
                    issues.append(_finding(
                        MEDIUM,
                        "IPC: Named Pipe Detected",
                        "CreateNamedPipe found — verify pipe DACL restricts access to intended "
                        "callers only. NULL DACL allows any process to connect.",
                        os.path.basename(target),
                    ))

        # IPC via localhost sockets without authentication
        localhost_sockets = re.findall(
            r"(127\.0\.0\.1|localhost):\d{4,5}",
            strings_raw,
        )
        if localhost_sockets:
            if not re.search(r"(auth|token|secret|password|credential|hmac)", strings_raw, re.IGNORECASE):
                issues.append(_finding(
                    MEDIUM,
                    "IPC: Localhost Socket Without Visible Authentication",
                    f"Application communicates on localhost ({', '.join(set(localhost_sockets[:5]))}) "
                    "without apparent authentication strings — localhost SSRF or local privilege "
                    "escalation may be possible from other local processes.",
                    os.path.basename(target),
                ))

        # Custom protocol handler argument injection
        url_protocol_patterns = [
            r"URL Protocol",
            r"shell\\open\\command",
            r"\"[a-zA-Z][a-zA-Z0-9+\-.]+\":\s*\{[^}]*\"command\"",
        ]
        for pattern in url_protocol_patterns:
            if re.search(pattern, strings_raw, re.IGNORECASE):
                # Check if CreateProcess or ShellExecute is also present
                if re.search(r"(CreateProcess|ShellExecute|WinExec|system\s*\()", strings_raw):
                    issues.append(_finding(
                        HIGH,
                        "IPC: Custom Protocol Handler — Argument Injection Risk",
                        "Custom URL protocol handler detected alongside process-launch APIs — "
                        "if URL components are passed to CreateProcess/ShellExecute without "
                        "sanitisation, attackers can execute arbitrary commands via crafted URLs.",
                        os.path.basename(target),
                    ))
                break

        # Environment variable injection
        if re.search(r"getenv\s*\(\s*['\"]?PATH['\"]?\s*\)", strings_raw):
            issues.append(_finding(
                HIGH,
                "IPC: getenv(PATH) Usage",
                "Binary calls getenv(\"PATH\") — if used for dynamic library or command loading "
                "without full paths, $PATH manipulation (e.g. LD_PRELOAD / PATH hijacking) "
                "can lead to code execution.",
                os.path.basename(target),
            ))

        # Insecure temp file creation
        tmp_patterns = [
            (r"(tmpnam|tempnam|mktemp)\s*\(", "tmpnam/tempnam/mktemp — predictable temp file name, symlink attack possible."),
            (r"open\s*\([^,]+/tmp/[^,]+,\s*O_CREAT(?!.*O_EXCL)", "open() to /tmp without O_EXCL — TOCTOU race condition, symlink attack."),
        ]
        for pattern, note in tmp_patterns:
            if re.search(pattern, strings_raw):
                issues.append(_finding(
                    MEDIUM,
                    "Insecure Temp File Creation",
                    note,
                    os.path.basename(target),
                ))

        log(f"Memory/protocol checks: {len(issues)} issue(s).", level="ok")
        return issues

    # -- [10/10] Anti-analysis & obfuscation checks --------------------------

    def _step10_anti_analysis(self, target: str, binary_type: str) -> list[dict]:
        """Anti-debugging, VM detection, obfuscation, and code signing checks."""
        issues: list[dict] = []

        if not os.path.isfile(target):
            return issues

        strings_raw = ""
        if _cmd_exists("strings"):
            strings_raw = _run(f'strings "{target}" 2>/dev/null', timeout=60)

        # Anti-debug checks
        anti_debug_indicators: list[str] = []
        anti_debug_patterns = {
            "IsDebuggerPresent":         "Windows API anti-debug",
            "CheckRemoteDebuggerPresent": "Windows remote debugger check",
            "NtQueryInformationProcess": "NtQueryInformationProcess anti-debug",
            "ptrace":                    "Linux ptrace anti-debug",
            "PTRACE_TRACEME":            "Linux PTRACE_TRACEME self-trace trick",
            "sysctl":                    "macOS sysctl anti-debug (kinfo_proc)",
            "kstat":                     "Solaris/macOS kstat anti-debug",
        }
        for indicator, description in anti_debug_patterns.items():
            if indicator in strings_raw:
                anti_debug_indicators.append(f"{indicator} ({description})")

        if anti_debug_indicators:
            issues.append(_finding(
                INFO,
                "Anti-Analysis: Anti-Debug Protections Present",
                f"Anti-debugging APIs detected — bypass required before dynamic analysis: "
                f"{'; '.join(anti_debug_indicators)}",
                os.path.basename(target),
            ))

        # Timing-based anti-debug
        timing_indicators: list[str] = []
        for api in ("GetTickCount", "QueryPerformanceCounter", "rdtsc", "clock_gettime"):
            if api in strings_raw:
                timing_indicators.append(api)
        if timing_indicators:
            issues.append(_finding(
                INFO,
                "Anti-Analysis: Timing-Based Anti-Debug",
                f"Timing APIs found that may be used for debugger detection: "
                f"{', '.join(timing_indicators)} — single-step debugging will trigger timing checks.",
                os.path.basename(target),
            ))

        # VM detection
        vm_indicators: list[str] = []
        vm_patterns = {
            "VMware":                    "VMware string",
            "VirtualBox":                "VirtualBox string",
            "VBOX":                      "VirtualBox abbreviation",
            "QEMU":                      "QEMU string",
            "Hyper-V":                   "Hyper-V string",
            "HARDWARE\\\\ACPI\\\\DSDT\\\\VBOX__": "VirtualBox ACPI registry key",
            "vboxguest":                 "VirtualBox guest driver",
            "vmtoolsd":                  "VMware Tools daemon",
            "innotek":                   "VirtualBox vendor string",
        }
        for indicator, description in vm_patterns.items():
            if indicator in strings_raw:
                vm_indicators.append(f"{indicator} ({description})")
        if vm_indicators:
            issues.append(_finding(
                INFO,
                "Anti-Analysis: VM Detection Logic Present",
                f"Virtual machine detection strings found — analysis in VM may be detected "
                f"and analysis-evasion behaviour triggered: {'; '.join(vm_indicators[:5])}",
                os.path.basename(target),
            ))

        # Obfuscation / packing check
        upx_check = _run(f'strings "{target}" 2>/dev/null | grep -i upx', timeout=15) if _cmd_exists("strings") else ""
        if upx_check:
            issues.append(_finding(
                MEDIUM,
                "Anti-Analysis: Binary Packed with UPX",
                "UPX packer signature detected — binary is packed, reducing static analysis "
                "quality. Unpack with: upx -d {target} before further analysis.",
                os.path.basename(target),
            ))
        elif strings_raw and len(strings_raw.splitlines()) < 50:
            issues.append(_finding(
                MEDIUM,
                "Anti-Analysis: Low String Count (Possible Custom Packer/Obfuscation)",
                "Binary yields very few strings — may be packed with a custom packer or "
                "heavily obfuscated. Dynamic analysis recommended.",
                os.path.basename(target),
            ))
        else:
            issues.append(_finding(
                LOW,
                "Anti-Analysis: Binary Not Obfuscated",
                "No packer signature detected and binary yields normal string count — "
                "binary is likely not obfuscated, making static reverse engineering straightforward.",
                os.path.basename(target),
            ))

        # Code signing extended checks (supplement step 2 protections)
        if binary_type == "pe":
            if _cmd_exists("osslsigncode"):
                sig_out = _run(f'osslsigncode verify "{target}" 2>&1', timeout=15)
                if "certificate" in sig_out.lower():
                    # Check for expired cert
                    if re.search(r"(expired|not.*valid|invalid)", sig_out, re.IGNORECASE):
                        issues.append(_finding(
                            MEDIUM,
                            "Code Signing: Expired or Invalid Certificate",
                            f"Binary has a code signing certificate but it appears expired or "
                            f"invalid: {sig_out[:200]} — Windows SmartScreen may warn users.",
                            os.path.basename(target),
                        ))
                    # Check for self-signed (no chain to trusted root)
                    if re.search(r"(self.signed|no.*chain|untrusted)", sig_out, re.IGNORECASE):
                        issues.append(_finding(
                            MEDIUM,
                            "Code Signing: Self-Signed Certificate",
                            "Binary is signed with a self-signed certificate — not trusted by "
                            "default Windows certificate stores, users will see security warnings.",
                            os.path.basename(target),
                        ))

        log(f"Anti-analysis checks: {len(issues)} issue(s).", level="ok")
        return issues

    # ------------------------------------------------------------------
    # Briefing
    # ------------------------------------------------------------------

    def build_briefing(self, recon: dict) -> str:
        target      = recon.get("target", "unknown")
        binary_type = recon.get("binary_type", "unknown")
        findings    = recon.get("all_findings", [])
        protections = recon.get("protections", {})

        sev_counts: dict[str, int] = {CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0}
        for f in findings:
            s = f.get("severity", INFO)
            sev_counts[s] = sev_counts.get(s, 0) + 1

        lines: list[str] = [
            "# HUNTER — Desktop Application Recon Briefing",
            "",
            f"**Target:** {target}",
            f"**Binary type:** {binary_type}",
            "",
            "## Binary Protections",
        ]

        for prot_name, info in protections.items():
            status = "PRESENT" if info.get("present") else "MISSING"
            emoji  = "OK" if info.get("present") else "VULN"
            lines.append(f"- [{emoji}] **{prot_name}**: {status} — {info.get('note', '')}")

        lines += [
            "",
            "## Severity Summary",
            f"- CRITICAL : {sev_counts[CRITICAL]}",
            f"- HIGH     : {sev_counts[HIGH]}",
            f"- MEDIUM   : {sev_counts[MEDIUM]}",
            f"- LOW      : {sev_counts[LOW]}",
            "",
            "## Findings",
        ]

        for sev in (CRITICAL, HIGH, MEDIUM, LOW, INFO):
            sev_findings = [f for f in findings if f.get("severity") == sev]
            if not sev_findings:
                continue
            lines.append(f"\n### {sev}")
            for f in sev_findings:
                cat = f.get("category", "")
                loc = f.get("location", "")
                det = f.get("detail", "")
                lines.append(f"- **[{cat}]** `{loc}` — {det}")

        lines += [
            "",
            "## Tool Coverage",
            f"- Strings findings        : {len(recon.get('strings_findings', []))}",
            f"- DLL issues              : {len(recon.get('dll_issues', []))}",
            f"- Electron issues         : {len(recon.get('electron_issues', []))}",
            f"- Update issues           : {len(recon.get('update_issues', []))}",
            f"- SAST findings           : {len(recon.get('sast_findings', []))}",
            f"- Windows privesc         : {len(recon.get('windows_privesc', []))}",
            f"- Linux privesc           : {len(recon.get('linux_privesc', []))}",
            f"- Memory/protocol issues  : {len(recon.get('memory_protocol', []))}",
            f"- Anti-analysis findings  : {len(recon.get('anti_analysis', []))}",
            "",
            "## Suggested Next Steps",
            "1. Attempt DLL planting in application directory for missing DLLs.",
            "2. If Electron: test nodeIntegration + XSS for RCE chain.",
            "3. Intercept update requests — attempt MITM with Burp/mitmproxy.",
            "4. Verify Authenticode/code signature integrity.",
            "5. Test SAST findings with PoC inputs — prioritise eval/exec calls.",
            "6. On Windows: verify AlwaysInstallElevated and unquoted service paths.",
            "7. On Linux: check SUID binaries against GTFOBins for privesc paths.",
            "8. Test named pipe and shared memory for cross-process data injection.",
            "9. If anti-debug detected: use ScyllaHide / frida-gadget to bypass before dynamic analysis.",
            "10. If packed: unpack with upx -d or use x64dbg OEP detection before reversing.",
        ]

        return "\n".join(lines)
