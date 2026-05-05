"""
HUNTER — iOS IPA platform module
Full static analysis of an IPA for bug bounty hunting.
Local-first: all analysis runs locally before any API call.

On Linux/Windows most otool checks fall back to strings + grep.
On macOS the full otool/nm/plutil toolchain is used automatically.
"""

import json
import os
import plistlib
import re
import subprocess
import tempfile
import xml.etree.ElementTree as ET
from typing import Any, Dict, List, Tuple

from core.utils import _cmd_exists, _run, _run_json, _tmp_write, slugify, _read_file
from core.logger import log, c, section

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

PRIVACY_PLIST_KEYS = [
    "NSCameraUsageDescription",
    "NSMicrophoneUsageDescription",
    "NSLocationWhenInUseUsageDescription",
    "NSLocationAlwaysUsageDescription",
    "NSLocationAlwaysAndWhenInUseUsageDescription",
    "NSContactsUsageDescription",
    "NSPhotoLibraryUsageDescription",
    "NSPhotoLibraryAddUsageDescription",
    "NSMotionUsageDescription",
    "NSHealthShareUsageDescription",
    "NSHealthUpdateUsageDescription",
    "NSBluetoothAlwaysUsageDescription",
    "NSBluetoothPeripheralUsageDescription",
    "NSFaceIDUsageDescription",
    "NSCalendarsUsageDescription",
    "NSRemindersUsageDescription",
    "NSSpeechRecognitionUsageDescription",
    "NSUserTrackingUsageDescription",
]

SENSITIVE_BG_MODES = {
    "location", "voip", "bluetooth-central", "bluetooth-peripheral",
    "audio", "fetch", "remote-notification",
}

SECRET_PATTERNS: List[Tuple[str, str]] = [
    (r'AIza[0-9A-Za-z\-_]{35}',              "Google API key"),
    (r'AKIA[0-9A-Z]{16}',                    "AWS Access Key ID"),
    (r'aws_access_key(?:_id)?\s*[=:]\s*\S+', "AWS access key assignment"),
    (r'aws_secret(?:_access_key)?\s*[=:]\s*\S+', "AWS secret key assignment"),
    (r'sk-[A-Za-z0-9]{20,}',                "Stripe/OpenAI secret key"),
    (r'api_?key\s*[=:]\s*["\'][^"\']{8,}',  "Generic API key"),
    (r'secret_?key\s*[=:]\s*["\'][^"\']{8,}', "Generic secret key"),
    (r'private_?key\s*[=:]\s*["\'][^"\']{8,}', "Generic private key"),
    (r'password\s*[=:]\s*["\'][^"\']{4,}',  "Hardcoded password"),
    (r'token\s*[=:]\s*["\'][^"\']{8,}',     "Hardcoded token"),
    (r'secret\s*[=:]\s*["\'][^"\']{8,}',    "Hardcoded secret"),
    (r'firebaseio\.com',                      "Firebase URL"),
    (r'googleapis\.com',                      "Google API URL"),
    (r'eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}', "JWT token"),
    (r'-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----', "Private key block"),
    (r'(?:10|172\.(?:1[6-9]|2\d|3[01])|192\.168)\.\d{1,3}\.\d{1,3}', "Internal IP"),
]

STORAGE_PATTERNS: List[Tuple[str, str]] = [
    (r'NSUserDefaults',                       "NSUserDefaults usage (may store sensitive data)"),
    (r'NSLog\s*\(@?["\'][^"\']*(?:password|token|secret|key|auth|cred)', "Sensitive NSLog statement"),
    (r'NSLog\s*\(@?["\'][^"\']*%@',          "NSLog with format parameter (data leak risk)"),
]

NETWORK_PATTERNS: List[Tuple[str, str]] = [
    (r'http://[^\s"\'<>]{8,}',               "Cleartext HTTP URL"),
    (r'SecTrustEvaluate',                    "SecTrustEvaluate (potential SSL pinning)"),
    (r'pinnedCertificates',                  "Certificate pinning reference"),
    (r'kSecTrustResultProceed',              "Custom trust evaluation"),
    (r'didReceiveChallenge|didReceiveAuthenticationChallenge',
     "Custom authentication challenge handler"),
]

KNOWN_TRACKING_FRAMEWORKS = {
    "FirebaseAnalytics": "Firebase Analytics",
    "Crashlytics":       "Crashlytics (Firebase Crashlytics)",
    "AppsFlyerLib":      "AppsFlyer",
    "Adjust":            "Adjust SDK",
    "Amplitude":         "Amplitude Analytics",
    "Mixpanel":          "Mixpanel",
    "Branch":            "Branch.io",
    "OneSignal":         "OneSignal Push",
    "Segment":           "Segment Analytics",
    "FBSDKCoreKit":      "Facebook Core SDK",
    "TwitterCore":       "Twitter/X Core SDK",
}

VULNERABLE_FRAMEWORKS = {
    "AFNetworking": "AFNetworking (check version; <2.6.0 had SSL bypass bug)",
    "OpenSSL":      "Embedded OpenSSL (verify it is up to date)",
    "libcrypto":    "Embedded libcrypto (verify version is current)",
    "libssl":       "Embedded libssl (verify version is current)",
}

JAILBREAK_STRINGS = [
    "cydia://",
    "/Applications/Cydia.app",
    "MobileSubstrate",
    "substrate",
    "Cydia",
    "Unc0ver",
    "checkra1n",
    "/etc/apt",
    "/bin/bash",
    "/usr/sbin/sshd",
    "Sileo",
    "Zebra",
]

# ---------------------------------------------------------------------------
# Helper utilities
# ---------------------------------------------------------------------------

def _grep_dir(directory: str, pattern: str, extensions: List[str] = None,
               ignore_case: bool = False) -> List[str]:
    """Recursively grep *directory* for *pattern*. Returns matching lines."""
    if not os.path.isdir(directory):
        return []
    flag = "-ri" if ignore_case else "-r"
    ext_filter = ""
    if extensions:
        includes = " ".join(f"--include='*.{e}'" for e in extensions)
        ext_filter = f" {includes}"
    raw = _run(f'grep {flag} --text -m 500 -E "{pattern}"{ext_filter} "{directory}" 2>/dev/null')
    return [l for l in raw.splitlines() if l.strip()]


def _grep_file(path: str, pattern: str, ignore_case: bool = False) -> List[str]:
    """Grep a single file for *pattern*."""
    if not os.path.isfile(path):
        return []
    flag = "-i" if ignore_case else ""
    raw = _run(f'grep {flag} --text -E "{pattern}" "{path}" 2>/dev/null')
    return [l for l in raw.splitlines() if l.strip()]


def _find_files(root: str, name_pattern: str) -> List[str]:
    """Return all files under *root* matching *name_pattern*."""
    raw = _run(f'find "{root}" -name "{name_pattern}" -type f 2>/dev/null')
    return [l for l in raw.splitlines() if l.strip()]


def _strings_output(binary_path: str) -> str:
    """
    Run `strings` on *binary_path* and return the raw output.
    On macOS prefers `strings -a`; falls back to GNU strings.
    """
    if not os.path.isfile(binary_path):
        return ""
    if _cmd_exists("strings"):
        return _run(f'strings -a "{binary_path}" 2>/dev/null', timeout=120)
    return ""


def _parse_plist(plist_path: str) -> Dict[str, Any]:
    """
    Parse a plist file (binary or XML) and return a dict.
    Tries plutil (macOS), then plistlib (Python stdlib), then manual XML.
    Returns empty dict on failure.
    """
    if not os.path.isfile(plist_path):
        return {}

    # Try plutil (macOS) — convert to JSON first
    if _cmd_exists("plutil"):
        json_path = plist_path + ".hunter.json"
        _run(f'plutil -convert json -o "{json_path}" "{plist_path}" 2>/dev/null')
        if os.path.isfile(json_path):
            try:
                with open(json_path, "r", errors="replace") as fh:
                    data = json.load(fh)
                os.remove(json_path)
                return data
            except Exception:
                try:
                    os.remove(json_path)
                except Exception:
                    pass

    # Try Python plistlib (handles binary and XML plists)
    try:
        with open(plist_path, "rb") as fh:
            return plistlib.load(fh)
    except Exception:
        pass

    # Fall back: treat as XML
    raw = _read_file(plist_path)
    if not raw:
        return {}
    try:
        # Plist XML: alternate <key><value> pairs
        root = ET.fromstring(raw)
        dict_el = root.find("dict")
        if dict_el is None:
            dict_el = root
        result: Dict[str, Any] = {}
        children = list(dict_el)
        i = 0
        while i < len(children) - 1:
            key_el = children[i]
            val_el = children[i + 1]
            if key_el.tag == "key":
                val_tag = val_el.tag
                if val_tag == "string":
                    result[key_el.text or ""] = val_el.text or ""
                elif val_tag == "integer":
                    try:
                        result[key_el.text or ""] = int(val_el.text or "0")
                    except ValueError:
                        result[key_el.text or ""] = val_el.text
                elif val_tag == "true":
                    result[key_el.text or ""] = True
                elif val_tag == "false":
                    result[key_el.text or ""] = False
                elif val_tag in ("array", "dict"):
                    result[key_el.text or ""] = val_el  # raw element
                else:
                    result[key_el.text or ""] = val_el.text or ""
            i += 2
        return result
    except Exception:
        return {}


def _check_binary_protections_otool(binary: str) -> Dict[str, Any]:
    """Use otool (macOS) to check binary protection features."""
    result = {
        "pie":         "unknown",
        "stack_canary":"unknown",
        "arc":         "unknown",
        "bitcode":     "unknown",
        "encrypted":   "unknown",
        "tool":        "otool",
    }

    # PIE — check MH_PIE flag in header
    hv_out = _run(f'otool -hv "{binary}" 2>/dev/null')
    result["pie"] = "enabled" if "PIE" in hv_out else "disabled"

    # Stack canary — look for ___stack_chk_guard in nm output
    nm_out = _run(f'nm "{binary}" 2>/dev/null')
    result["stack_canary"] = "present" if "___stack_chk_guard" in nm_out else "absent"

    # ARC — look for objc_autorelease or objc_release
    result["arc"] = "enabled" if ("_objc_autorelease" in nm_out or "_objc_release" in nm_out) else "disabled"

    # Bitcode — look for LLVM segment
    load_cmds = _run(f'otool -l "{binary}" 2>/dev/null')
    result["bitcode"] = "present" if "__LLVM" in load_cmds else "absent"

    # Encryption — cryptid value
    crypt_section = re.search(r'cryptid\s+(\d+)', load_cmds)
    if crypt_section:
        cryptid = int(crypt_section.group(1))
        result["encrypted"] = "yes" if cryptid == 1 else "no (decrypted/stripped)"
    else:
        result["encrypted"] = "no encryption header found"

    return result


def _check_binary_protections_strings(binary: str) -> Dict[str, Any]:
    """
    Fallback binary protection check using `strings` + grep.
    Works on Linux and Windows.
    """
    result = {
        "pie":         "unknown (strings fallback)",
        "stack_canary":"unknown (strings fallback)",
        "arc":         "unknown (strings fallback)",
        "bitcode":     "unknown (strings fallback)",
        "encrypted":   "unknown (strings fallback)",
        "tool":        "strings",
    }
    raw = _strings_output(binary)
    if not raw:
        return result

    result["stack_canary"] = "present" if "___stack_chk_guard" in raw else "absent"
    result["arc"]          = "enabled" if "_objc_autorelease" in raw or "_objc_release" in raw else "unknown"
    result["bitcode"]      = "present" if "__LLVM" in raw else "unknown"
    result["pie"]          = "unknown (requires otool/readelf)"
    result["encrypted"]    = "unknown (requires otool)"
    return result


def _scan_for_patterns(source: str, patterns: List[Tuple[str, str]],
                        label: str, is_file: bool = False,
                        ignore_case: bool = False) -> List[str]:
    """
    If *is_file*, search within the string *source* directly.
    Otherwise treat *source* as a directory path and grep recursively.
    """
    findings: List[str] = []
    for pat, desc in patterns:
        if is_file:
            hits = re.findall(pat, source, re.IGNORECASE if ignore_case else 0)
            if hits:
                samples = list(dict.fromkeys(str(h)[:100] for h in hits))[:3]
                for s in samples:
                    findings.append(f"[{label}] {desc}: {s}")
        else:
            hits = _grep_dir(source, pat, ignore_case=ignore_case)
            if hits:
                samples = list(dict.fromkeys(h.strip() for h in hits))[:3]
                for s in samples:
                    findings.append(f"[{label}] {desc}: {s[:120]}")
    return findings


def _extract_urls(text: str) -> List[str]:
    """Extract all http/https URLs from a text blob. Deduplicates."""
    urls = re.findall(r'https?://[^\s"\'<>\x00-\x1f]{8,}', text)
    return list(dict.fromkeys(u.rstrip(".,;)") for u in urls))


# ---------------------------------------------------------------------------
# Main platform class
# ---------------------------------------------------------------------------

class IosPlatform:
    PLATFORM = "ios"

    # ------------------------------------------------------------------
    # run_recon
    # ------------------------------------------------------------------

    def run_recon(self, target: str, opts: dict) -> dict:
        ipa = os.path.abspath(target)
        if not os.path.isfile(ipa):
            log(f"IPA not found: {ipa}", level="error")
            return {"ipa_path": ipa, "error": "IPA file not found", "all_findings": []}

        slug     = slugify(os.path.basename(ipa))
        work_dir = tempfile.mkdtemp(prefix=f"hunter_ios_{slug}_")
        log(f"Work directory: {work_dir}", level="info")

        recon: Dict[str, Any] = {
            "ipa_path":                  ipa,
            "work_dir":                  work_dir,
            "bundle_id":                 "",
            "version":                   "",
            "min_ios_version":           "",
            "ats_issues":                [],
            "binary_protections":        {},
            "url_schemes":               [],
            "secrets":                   [],
            "storage_issues":            [],
            "network_issues":            [],
            "libraries":                 [],
            "privacy_permissions":       [],
            "background_modes":          [],
            "webview_issues":            [],
            "pasteboard_keyboard_issues":[],
            "screenshot_jailbreak_issues":[],
            "firebase_api_issues":       [],
            "icloud_keychain_issues":    [],
            "universal_links_oauth_issues":[],
            "all_findings":              [],
        }

        all_findings: List[str] = []

        # ── [0/8] IPA extraction ─────────────────────────────────────────
        section("iOS [0/13] IPA Extraction")
        log("Extracting IPA with unzip …", level="info")
        _run(f'unzip -o "{ipa}" -d "{work_dir}"', timeout=120)

        # Locate .app bundle inside Payload/
        payload_dir = os.path.join(work_dir, "Payload")
        app_bundle  = ""
        if os.path.isdir(payload_dir):
            for entry in os.listdir(payload_dir):
                if entry.endswith(".app"):
                    app_bundle = os.path.join(payload_dir, entry)
                    break

        if not app_bundle or not os.path.isdir(app_bundle):
            # Fallback: find any .app dir
            raw_find = _run(f'find "{work_dir}" -maxdepth 3 -name "*.app" -type d 2>/dev/null')
            candidates = [l for l in raw_find.splitlines() if l.strip()]
            if candidates:
                app_bundle = candidates[0]

        if not app_bundle:
            log("Could not locate .app bundle in IPA", level="error")
            all_findings.append("[ERROR] .app bundle not found inside IPA")
            recon["all_findings"] = all_findings
            return recon

        log(f"App bundle: {app_bundle}", level="ok")

        # Locate main binary (same name as .app folder, without extension)
        app_name    = os.path.splitext(os.path.basename(app_bundle))[0]
        main_binary = os.path.join(app_bundle, app_name)
        if not os.path.isfile(main_binary):
            # Try searching for a Mach-O with the same stem
            candidates = _find_files(app_bundle, app_name)
            main_binary = candidates[0] if candidates else ""

        if main_binary and os.path.isfile(main_binary):
            log(f"Main binary: {main_binary}", level="ok")
        else:
            log(f"Main binary not found at expected path: {main_binary}", level="warn")
            main_binary = ""

        # ── [1/8] Info.plist analysis ────────────────────────────────────
        section("iOS [1/13] Info.plist Analysis")
        plist_path = os.path.join(app_bundle, "Info.plist")
        if not os.path.isfile(plist_path):
            candidates = _find_files(app_bundle, "Info.plist")
            plist_path = candidates[0] if candidates else ""

        plist: Dict[str, Any] = {}
        ats_issues: List[str] = []

        if plist_path:
            log(f"Parsing: {plist_path}", level="info")
            plist = _parse_plist(plist_path)
        else:
            log("Info.plist not found", level="warn")
            all_findings.append("[WARN] Info.plist not found in app bundle")

        # Bundle info
        recon["bundle_id"]       = str(plist.get("CFBundleIdentifier", ""))
        recon["version"]         = str(plist.get("CFBundleShortVersionString",
                                        plist.get("CFBundleVersion", "")))
        recon["min_ios_version"] = str(plist.get("MinimumOSVersion", ""))

        # ATS — NSAppTransportSecurity
        ats = plist.get("NSAppTransportSecurity")
        if isinstance(ats, dict):
            if ats.get("NSAllowsArbitraryLoads") is True:
                ats_issues.append("[HIGH] NSAllowsArbitraryLoads=true — all HTTP cleartext allowed")
            if ats.get("NSAllowsLocalNetworking") is True:
                ats_issues.append("[INFO] NSAllowsLocalNetworking=true")
            exceptions = ats.get("NSExceptionDomains") or {}
            if isinstance(exceptions, dict):
                for domain, exc_cfg in exceptions.items():
                    if isinstance(exc_cfg, dict):
                        if exc_cfg.get("NSExceptionAllowsInsecureHTTPLoads") is True:
                            ats_issues.append(
                                f"[HIGH] ATS exception — cleartext HTTP allowed for: {domain}"
                            )
                        if exc_cfg.get("NSExceptionMinimumTLSVersion") in ("TLSv1.0", "TLSv1.1"):
                            tls_ver = exc_cfg["NSExceptionMinimumTLSVersion"]
                            ats_issues.append(
                                f"[MEDIUM] ATS exception — {tls_ver} allowed for: {domain}"
                            )

        # URL schemes
        url_types = plist.get("CFBundleURLTypes") or []
        url_schemes: List[str] = []
        if isinstance(url_types, list):
            for ut in url_types:
                schemes = ut.get("CFBundleURLSchemes") or []
                if isinstance(schemes, list):
                    url_schemes.extend(schemes)
        recon["url_schemes"] = url_schemes
        if url_schemes:
            ats_issues.append(f"[INFO] Registered URL schemes: {', '.join(url_schemes)}")
            for scheme in url_schemes:
                if scheme in ("http", "https", "ftp"):
                    ats_issues.append(f"[INFO] Generic URL scheme registered: {scheme}")

        # Privacy permission descriptions
        privacy_perms: List[str] = []
        for key in PRIVACY_PLIST_KEYS:
            if key in plist:
                privacy_perms.append(key.replace("UsageDescription", "").replace("NS", ""))
        recon["privacy_permissions"] = privacy_perms
        if privacy_perms:
            ats_issues.append(f"[INFO] Privacy usage descriptions: {', '.join(privacy_perms)}")

        # Background modes
        bg_modes = plist.get("UIBackgroundModes") or []
        if isinstance(bg_modes, list):
            sensitive_bg = [m for m in bg_modes if m in SENSITIVE_BG_MODES]
            recon["background_modes"] = sensitive_bg
            if sensitive_bg:
                ats_issues.append(f"[INFO] Sensitive UIBackgroundModes: {', '.join(sensitive_bg)}")

        # App exits on suspend
        if plist.get("UIApplicationExitsOnSuspend") is True:
            ats_issues.append("[INFO] UIApplicationExitsOnSuspend=true")

        # NSFaceID
        if "NSFaceIDUsageDescription" in plist:
            ats_issues.append("[INFO] Face ID usage declared")

        recon["ats_issues"] = ats_issues
        all_findings.extend(ats_issues)
        log(f"Plist/ATS findings: {len(ats_issues)}", level="ok" if ats_issues else "info")

        # ── [2/8] Binary protections ─────────────────────────────────────
        section("iOS [2/13] Binary Protections")
        bin_prot: Dict[str, Any] = {}
        if main_binary:
            if _cmd_exists("otool"):
                log("Using otool for binary analysis …", level="info")
                bin_prot = _check_binary_protections_otool(main_binary)
            else:
                log("otool not available — using strings fallback", level="warn")
                bin_prot = _check_binary_protections_strings(main_binary)

            # Translate to findings
            if bin_prot.get("pie") == "disabled":
                all_findings.append("[HIGH] PIE (ASLR) disabled — binary is not position-independent")
            if bin_prot.get("stack_canary") == "absent":
                all_findings.append("[HIGH] Stack canary absent — buffer overflow protection missing")
            if bin_prot.get("arc") == "disabled":
                all_findings.append("[MEDIUM] ARC disabled — manual memory management (use-after-free risk)")
            if "decrypted" in str(bin_prot.get("encrypted", "")):
                all_findings.append("[INFO] Binary appears decrypted/not encrypted (no DRM)")
        else:
            log("No main binary — binary protection check skipped", level="warn")
            all_findings.append("[WARN] Main binary not located — binary protection checks skipped")
            bin_prot = {"note": "main binary not found"}

        recon["binary_protections"] = bin_prot
        log("Binary protection check complete", level="ok")

        # ── [3/8] Secrets scan ───────────────────────────────────────────
        section("iOS [3/13] Secrets Scan")
        secrets: List[str] = []

        # Scan strings from binary
        bin_strings = ""
        if main_binary:
            log("Running strings on binary …", level="info")
            bin_strings = _strings_output(main_binary)

        if bin_strings:
            for pat, desc in SECRET_PATTERNS:
                hits = re.findall(pat, bin_strings, re.IGNORECASE)
                if hits:
                    for h in list(dict.fromkeys(hits))[:3]:
                        secrets.append(f"[binary] {desc}: {str(h)[:100]}")

        # Grep across all extracted files (plist, config, etc.)
        secrets.extend(_scan_for_patterns(work_dir, SECRET_PATTERNS, "file", ignore_case=True))

        # Scan all plist files for sensitive keys
        plist_files = _find_files(work_dir, "*.plist")
        for pf in plist_files[:20]:
            pf_raw = _read_file(pf)
            for sensitive_key in ("password", "token", "secret", "auth", "apikey", "api_key"):
                if sensitive_key in pf_raw.lower():
                    secrets.append(f"[MEDIUM] Plist contains '{sensitive_key}' key: {os.path.basename(pf)}")

        # trufflehog
        if _cmd_exists("trufflehog"):
            log("Running trufflehog …", level="info")
            th_results = _run_json(
                f'trufflehog filesystem "{work_dir}" --json 2>/dev/null', timeout=300
            )
            for r in th_results[:20]:
                det  = r.get("DetectorName", r.get("detector_name", "secret"))
                raw  = r.get("Raw", r.get("raw", ""))[:80]
                secrets.append(f"[trufflehog] {det}: {raw}")
        else:
            log("trufflehog not available — skipped", level="warn")

        # Extract all URLs from binary strings
        if bin_strings:
            urls = _extract_urls(bin_strings)
            recon["extracted_urls"] = urls[:200]
            http_urls = [u for u in urls if u.startswith("http://")]
            for u in http_urls[:10]:
                secrets.append(f"[MEDIUM] Cleartext HTTP URL in binary: {u}")

        recon["secrets"] = secrets
        for s in secrets:
            sev = "[HIGH]" if any(k in s for k in ("BEGIN", "trufflehog", "AWS", "private")) else "[MEDIUM]"
            all_findings.append(f"{sev} Secret: {s[:150]}")
        log(f"Secrets found: {len(secrets)}", level="ok" if secrets else "info")

        # ── [4/8] Insecure data storage ──────────────────────────────────
        section("iOS [4/13] Insecure Data Storage")
        storage: List[str] = []

        # Plist files with sensitive keys
        for pf in plist_files[:30]:
            pf_data = _parse_plist(pf)
            for key in pf_data:
                if any(sk in key.lower() for sk in ("password", "token", "secret", "auth", "key")):
                    storage.append(
                        f"[HIGH] Sensitive key '{key}' in plist: {os.path.relpath(pf, work_dir)}"
                    )

        # Database files inside the bundle
        db_files = (
            _find_files(work_dir, "*.sqlite")
            + _find_files(work_dir, "*.db")
            + _find_files(work_dir, "*.realm")
        )
        for db in db_files:
            storage.append(f"[MEDIUM] Database file in bundle: {os.path.basename(db)}")

        # NSUserDefaults / NSLog patterns in strings
        if bin_strings:
            if "NSUserDefaults" in bin_strings:
                storage.append("[INFO] NSUserDefaults usage found in binary")
            nslog_hits = re.findall(r'NSLog\s*\(\s*@"[^"]*(?:password|token|key|secret)[^"]*"', bin_strings, re.I)
            for h in nslog_hits[:3]:
                storage.append(f"[HIGH] Sensitive NSLog in binary: {h[:100]}")

        # Grep extracted files for NSUserDefaults/NSLog patterns
        storage.extend(_scan_for_patterns(work_dir, STORAGE_PATTERNS, "MEDIUM"))

        recon["storage_issues"] = storage
        all_findings.extend(storage)
        log(f"Storage issues: {len(storage)}", level="ok" if storage else "info")

        # ── [5/8] Network analysis ────────────────────────────────────────
        section("iOS [5/13] Network Analysis")
        net_issues: List[str] = []

        # Cleartext HTTP in strings output
        if bin_strings:
            http_bin = re.findall(r'http://[^\s"\'<>\x00-\x1f]{8,}', bin_strings)
            for url in list(dict.fromkeys(http_bin))[:10]:
                net_issues.append(f"[HIGH] Cleartext HTTP URL in binary: {url[:120]}")

        # SSL pinning indicators
        ssl_pin_patterns = [
            (r'SecTrustEvaluate',                 "SecTrustEvaluate — custom TLS evaluation"),
            (r'SecTrustSetAnchorCertificates',    "SecTrustSetAnchorCertificates — pinning"),
            (r'pinnedCertificates',               "pinnedCertificates — NSURLSession pinning"),
            (r'URLSession.*didReceiveChallenge',  "URLSession authentication challenge override"),
            (r'kSecTrustResultProceed',           "kSecTrustResultProceed — trust override"),
        ]
        if bin_strings:
            for pat, desc in ssl_pin_patterns:
                if re.search(pat, bin_strings):
                    net_issues.append(f"[INFO] SSL pinning indicator: {desc}")

        # Cert bypass patterns
        bypass_patterns = [
            r'continueWithoutCredential',
            r'allowsInvalidSSLCertificate',
            r'SSLPinningModeNone',
        ]
        if bin_strings:
            for pat in bypass_patterns:
                if re.search(pat, bin_strings, re.I):
                    net_issues.append(f"[HIGH] Potential SSL bypass: {pat}")

        # Grep all files for network patterns
        net_issues.extend(_scan_for_patterns(work_dir, NETWORK_PATTERNS, "MEDIUM"))

        recon["network_issues"] = net_issues
        all_findings.extend(net_issues)
        log(f"Network issues: {len(net_issues)}", level="ok" if net_issues else "info")

        # ── [6/8] URL scheme & deep link analysis ────────────────────────
        section("iOS [6/13] URL Scheme & Deep Link Analysis")
        scheme_issues: List[str] = []

        for scheme in url_schemes:
            # Flag schemes that could be hijacked (generic or reused names)
            if len(scheme) <= 4 or scheme.lower() in ("fb", "tw", "gg", "app"):
                scheme_issues.append(
                    f"[MEDIUM] Short/generic URL scheme may be hijackable: {scheme}://"
                )
            else:
                scheme_issues.append(f"[INFO] URL scheme: {scheme}://")

        # Deep link handling in strings
        if bin_strings:
            deeplink_handlers = re.findall(r'application:openURL:(?:sourceApplication|options)', bin_strings)
            if deeplink_handlers:
                scheme_issues.append("[INFO] Deep link handler (openURL) detected in binary")
            # Open redirect check
            if re.search(r'openURL:.*http', bin_strings, re.I):
                scheme_issues.append("[MEDIUM] URL scheme handler may open arbitrary URLs — check for open redirect")

        # Universal links
        entitlements_files = _find_files(app_bundle, "*.entitlements")
        associated_domains_list: List[str] = []
        for ef in entitlements_files:
            ef_data = _parse_plist(ef)
            associated_domains = ef_data.get("com.apple.developer.associated-domains") or []
            if isinstance(associated_domains, list) and associated_domains:
                associated_domains_list.extend(str(d) for d in associated_domains)
                scheme_issues.append(
                    f"[INFO] Universal Links (Associated Domains): {', '.join(str(d) for d in associated_domains[:5])}"
                )

        recon["associated_domains"] = associated_domains_list
        all_findings.extend(scheme_issues)
        log(f"URL scheme findings: {len(scheme_issues)}", level="ok" if scheme_issues else "info")

        # ── [7/8] Third-party libraries ───────────────────────────────────
        section("iOS [7/13] Third-Party Libraries")
        libraries: List[str] = []

        # List Frameworks/ directory
        frameworks_dir = os.path.join(app_bundle, "Frameworks")
        if os.path.isdir(frameworks_dir):
            for entry in sorted(os.listdir(frameworks_dir)):
                libraries.append(entry)
                # Flag known tracking SDKs
                for fw_name, fw_desc in KNOWN_TRACKING_FRAMEWORKS.items():
                    if fw_name.lower() in entry.lower():
                        all_findings.append(f"[INFO] Tracking SDK: {fw_desc} ({entry})")
                # Flag potentially vulnerable frameworks
                for fw_name, fw_desc in VULNERABLE_FRAMEWORKS.items():
                    if fw_name.lower() in entry.lower():
                        all_findings.append(f"[MEDIUM] Potentially vulnerable framework: {fw_desc}")

        # Embedded dylibs
        dylib_files = _find_files(app_bundle, "*.dylib")
        for dl in dylib_files:
            dl_name = os.path.basename(dl)
            libraries.append(dl_name)
            for fw_name, fw_desc in VULNERABLE_FRAMEWORKS.items():
                if fw_name.lower() in dl_name.lower():
                    all_findings.append(f"[MEDIUM] Potentially vulnerable dylib: {fw_desc} ({dl_name})")

        # Check Frameworks from strings output if directory empty
        if not libraries and bin_strings:
            fw_matches = re.findall(r'(?:Frameworks|PlugIns)/([A-Za-z0-9_]+\.(?:framework|dylib))', bin_strings)
            libraries = list(dict.fromkeys(fw_matches))[:30]

        recon["libraries"] = libraries

        # mobsfscan
        if _cmd_exists("mobsfscan"):
            log("Running mobsfscan …", level="info")
            msf_out = os.path.join(work_dir, "mobsfscan.json")
            _run(f'mobsfscan --json -o "{msf_out}" "{app_bundle}"', timeout=300)
            if os.path.isfile(msf_out):
                try:
                    with open(msf_out, "r", errors="replace") as fh:
                        msf_data = json.load(fh)
                    results_block = msf_data.get("results", {})
                    for rule_id, details in list(results_block.items())[:30]:
                        severity = details.get("metadata", {}).get("severity", "INFO").upper()
                        title    = details.get("metadata", {}).get("description", rule_id)
                        all_findings.append(f"[{severity}] mobsfscan: {title}")
                except Exception:
                    pass
        else:
            log("mobsfscan not available — skipped", level="warn")

        log(f"Libraries found: {len(libraries)}", level="ok" if libraries else "info")

        # ── [8/13] WebView security ───────────────────────────────────────
        section("iOS [8/13] WebView Security Analysis")
        wv_issues = self._step8_webview_security(bin_strings, work_dir, app_bundle)
        recon["webview_issues"] = wv_issues
        all_findings.extend(wv_issues)
        log(f"WebView issues: {len(wv_issues)}", level="ok" if wv_issues else "info")

        # ── [9/13] Pasteboard & keyboard ─────────────────────────────────
        section("iOS [9/13] Pasteboard & Keyboard Cache Analysis")
        pb_issues = self._step9_pasteboard_keyboard(bin_strings, work_dir)
        recon["pasteboard_keyboard_issues"] = pb_issues
        all_findings.extend(pb_issues)
        log(f"Pasteboard/keyboard issues: {len(pb_issues)}", level="ok" if pb_issues else "info")

        # ── [10/13] Screenshot & jailbreak detection ──────────────────────
        section("iOS [10/13] Screenshot Protection & Jailbreak Detection")
        sj_issues = self._step10_screenshot_jailbreak(bin_strings, work_dir)
        recon["screenshot_jailbreak_issues"] = sj_issues
        all_findings.extend(sj_issues)
        log(f"Screenshot/jailbreak issues: {len(sj_issues)}", level="ok" if sj_issues else "info")

        # ── [11/13] Firebase & API keys ───────────────────────────────────
        section("iOS [11/13] Firebase & API Key Analysis")
        fb_issues = self._step11_firebase_api_keys(bin_strings, work_dir, plist_files)
        recon["firebase_api_issues"] = fb_issues
        all_findings.extend(fb_issues)
        log(f"Firebase/API key issues: {len(fb_issues)}", level="ok" if fb_issues else "info")

        # ── [12/13] iCloud & keychain ─────────────────────────────────────
        section("iOS [12/13] iCloud & Keychain Analysis")
        kc_issues = self._step12_icloud_keychain(bin_strings, work_dir, app_bundle, plist_files, db_files)
        recon["icloud_keychain_issues"] = kc_issues
        all_findings.extend(kc_issues)
        log(f"iCloud/keychain issues: {len(kc_issues)}", level="ok" if kc_issues else "info")

        # ── [13/13] Universal links & OAuth ──────────────────────────────
        section("iOS [13/13] Universal Links & OAuth Analysis")
        ul_issues = self._step13_universal_links_oauth(
            bin_strings, associated_domains_list, url_schemes, work_dir
        )
        recon["universal_links_oauth_issues"] = ul_issues
        all_findings.extend(ul_issues)
        log(f"Universal links/OAuth issues: {len(ul_issues)}", level="ok" if ul_issues else "info")

        # ── Finalise ─────────────────────────────────────────────────────
        seen: set = set()
        deduped: List[str] = []
        for f in all_findings:
            k = f.strip()
            if k not in seen:
                seen.add(k)
                deduped.append(k)

        recon["all_findings"] = deduped
        log(f"Total findings: {len(deduped)}", level="ok")
        return recon

    # ------------------------------------------------------------------
    # _step8_webview_security
    # ------------------------------------------------------------------

    def _step8_webview_security(
        self, bin_strings: str, work_dir: str, app_bundle: str
    ) -> List[str]:
        """
        Deep WKWebView / UIWebView analysis: deprecated API, file:// access,
        navigation policy, evaluateJavaScript with user input, and
        allowUniversalAccessFromFileURLs misconfigurations.
        """
        findings: List[str] = []

        if not bin_strings:
            findings.append("[INFO] No binary strings available for WebView analysis")
            return findings

        # UIWebView (deprecated) detection
        if re.search(r'\bUIWebView\b', bin_strings):
            findings.append(
                "[MEDIUM] UIWebView detected — deprecated since iOS 12, "
                "removed in iOS 15+; migrate to WKWebView"
            )

        # WKWebView detection
        has_wkwebview = bool(re.search(r'\bWKWebView\b', bin_strings))
        if has_wkwebview:
            findings.append("[INFO] WKWebView usage detected in binary")

        # loadFileURL — check if allowingReadAccessTo is too broad
        load_file_url_hits = _grep_dir(work_dir, r'loadFileURL', ignore_case=False)
        if load_file_url_hits:
            for h in load_file_url_hits[:2]:
                findings.append(
                    f"[HIGH] WKWebView loads file:// URL via loadFileURL — "
                    f"verify allowingReadAccessTo is not set to document root (cross-origin file read): "
                    f"{h.strip()[:120]}"
                )

        # decidePolicyForNavigationAction — if not implemented all navigations allowed
        policy_hits = re.findall(r'decidePolicyForNavigationAction', bin_strings)
        if not policy_hits:
            if has_wkwebview:
                findings.append(
                    "[MEDIUM] WKWebView present but decidePolicyForNavigationAction not found — "
                    "all navigations are allowed by default; verify navigation policy is enforced"
                )

        # evaluateJavaScript with user-controlled input
        eval_js_hits = _grep_dir(work_dir, r'evaluateJavaScript', ignore_case=False)
        if eval_js_hits:
            for h in eval_js_hits[:2]:
                findings.append(
                    f"[HIGH] evaluateJavaScript detected — if input is user-controlled this is XSS: "
                    f"{h.strip()[:120]}"
                )

        # allowUniversalAccessFromFileURLs in WKWebViewConfiguration
        univ_access_hits = re.findall(
            r'allowUniversalAccessFromFileURLs|allowFileAccessFromFileURLs', bin_strings
        )
        if univ_access_hits:
            findings.append(
                "[CRITICAL] allowUniversalAccessFromFileURLs or allowFileAccessFromFileURLs found "
                "in WKWebViewConfiguration — cross-origin file access enabled"
            )

        # WebView handling deep links by loading them directly
        deep_link_load = re.findall(r'loadRequest.*openURL|openURL.*loadRequest', bin_strings, re.I)
        if deep_link_load:
            findings.append(
                "[MEDIUM] WebView appears to load URLs from deep link handlers — "
                "verify URL is sanitized before loading"
            )

        # allowsBackForwardNavigationGestures with user-controlled URLs
        if re.search(r'allowsBackForwardNavigationGestures', bin_strings):
            findings.append(
                "[INFO] allowsBackForwardNavigationGestures enabled — "
                "ensure user-controlled URLs cannot navigate to sensitive internal pages"
            )

        return findings

    # ------------------------------------------------------------------
    # _step9_pasteboard_keyboard
    # ------------------------------------------------------------------

    def _step9_pasteboard_keyboard(self, bin_strings: str, work_dir: str) -> List[str]:
        """
        Detect sensitive data written to UIPasteboard, insecure UITextField
        configurations, and keyboard cache exposure on sensitive fields.
        """
        findings: List[str] = []

        if not bin_strings:
            findings.append("[INFO] No binary strings available for pasteboard/keyboard analysis")
            return findings

        # UIPasteboard — general pasteboard with sensitive content
        if re.search(r'\bUIPasteboard\b', bin_strings):
            # Check if sensitive data strings near pasteboard usage
            sensitive_paste = re.findall(
                r'(?:password|token|secret|auth|key|credential).*UIPasteboard|'
                r'UIPasteboard.*(?:password|token|secret|auth|key|credential)',
                bin_strings, re.I
            )
            if sensitive_paste:
                findings.append(
                    "[MEDIUM] UIPasteboard.general usage with sensitive data context detected — "
                    "verify tokens/passwords are not written to general pasteboard"
                )
            else:
                findings.append(
                    "[INFO] UIPasteboard usage found — verify no sensitive data is placed on general pasteboard"
                )

        # UIPasteboard.general direct usage
        general_paste = re.findall(r'UIPasteboard\.general', bin_strings)
        if general_paste:
            findings.append(
                "[MEDIUM] UIPasteboard.general directly accessed — "
                "content accessible to all apps; verify no sensitive data is written"
            )

        # isSecureTextEntry = false on password-like fields
        if re.search(r'isSecureTextEntry', bin_strings):
            # Count false vs true references
            false_hits = re.findall(r'isSecureTextEntry.*false|false.*isSecureTextEntry', bin_strings, re.I)
            if false_hits:
                findings.append(
                    f"[MEDIUM] isSecureTextEntry=false detected on text field(s) — "
                    f"password fields should have isSecureTextEntry=true ({len(false_hits)} occurrence(s))"
                )

        # autocorrectionType — keyboard cache on sensitive fields
        if re.search(r'autocorrectionType', bin_strings):
            # If not disabled (UITextAutocorrectionTypeNo)
            no_autocorrect = re.findall(r'UITextAutocorrectionTypeNo|autocorrectionType.*No', bin_strings, re.I)
            if not no_autocorrect:
                findings.append(
                    "[LOW] autocorrectionType not explicitly disabled — "
                    "keyboard may cache input from sensitive text fields"
                )

        # autocapitalizationType on password fields
        if re.search(r'autocapitalizationType', bin_strings):
            findings.append(
                "[INFO] autocapitalizationType used — verify password fields set "
                "UITextAutocapitalizationTypeNone"
            )

        # Clipboard content read on foreground (UIPasteboard.changeCount monitoring)
        changecount_hits = re.findall(r'changeCount', bin_strings)
        if changecount_hits:
            findings.append(
                "[LOW] UIPasteboard.changeCount monitoring detected — "
                "app reads clipboard content when foregrounded (privacy concern on iOS 14+)"
            )

        return findings

    # ------------------------------------------------------------------
    # _step10_screenshot_jailbreak
    # ------------------------------------------------------------------

    def _step10_screenshot_jailbreak(self, bin_strings: str, work_dir: str) -> List[str]:
        """
        Check for screenshot protection in app switcher, jailbreak detection
        quality, and debugger detection presence.
        """
        findings: List[str] = []

        if not bin_strings:
            findings.append("[INFO] No binary strings available for screenshot/jailbreak analysis")
            return findings

        # Screenshot protection — blur overlay or isHidden in background
        background_handlers = re.findall(
            r'applicationDidEnterBackground|sceneWillResignActive|willResignActive',
            bin_strings
        )
        if background_handlers:
            # Look for blur/hide overlay in same binary
            screenshot_protection = re.findall(
                r'UIBlurEffect|isHidden.*true|addSubview.*blur|snapshotView|'
                r'contentMode.*UIViewContentMode|privacy.*overlay',
                bin_strings, re.I
            )
            if not screenshot_protection:
                findings.append(
                    "[MEDIUM] App lifecycle handler (applicationDidEnterBackground/sceneWillResignActive) "
                    "found but no screenshot protection (blur/hide) detected — "
                    "sensitive content may appear in the iOS app switcher"
                )
        else:
            findings.append(
                "[MEDIUM] No app background lifecycle handler detected — "
                "verify sensitive views are hidden before app enters background"
            )

        # Jailbreak detection strings
        jb_strings_found: List[str] = []
        for jb_str in JAILBREAK_STRINGS:
            if jb_str in bin_strings:
                jb_strings_found.append(jb_str)

        if jb_strings_found:
            if len(jb_strings_found) <= 2:
                findings.append(
                    f"[LOW] Weak jailbreak detection — only {len(jb_strings_found)} indicator(s) found "
                    f"({', '.join(jb_strings_found[:3])}) — easily bypassed with minimal tooling"
                )
            else:
                findings.append(
                    f"[INFO] Jailbreak detection present — "
                    f"{len(jb_strings_found)} indicator(s): {', '.join(jb_strings_found[:5])}"
                )
        else:
            findings.append(
                "[MEDIUM] No jailbreak detection strings found — "
                "app does not detect jailbroken devices; sensitive operations may run in compromised environment"
            )

        # Debugger detection
        debugger_indicators = ["ptrace", "sysctl", "getppid", "AmIBeingDebugged", "P_TRACED"]
        debugger_found = [d for d in debugger_indicators if d in bin_strings]
        if debugger_found:
            findings.append(
                f"[INFO] Debugger detection present: {', '.join(debugger_found)}"
            )
        else:
            findings.append(
                "[LOW] No debugger detection found (ptrace/sysctl/getppid/AmIBeingDebugged absent) — "
                "app can be debugged on jailbroken device without triggering detection"
            )

        return findings

    # ------------------------------------------------------------------
    # _step11_firebase_api_keys
    # ------------------------------------------------------------------

    def _step11_firebase_api_keys(
        self, bin_strings: str, work_dir: str, plist_files: List[str]
    ) -> List[str]:
        """
        Extract Firebase configuration, probe Realtime Database and Storage
        for unauthenticated access, and verify Google API key restrictions.
        """
        findings: List[str] = []

        firebase_project_url = ""
        firebase_app_id = ""
        google_api_key = ""

        # Look for GoogleService-Info.plist
        for pf in plist_files:
            if "GoogleService-Info" in os.path.basename(pf):
                gs_data = _parse_plist(pf)
                firebase_project_url = str(gs_data.get("DATABASE_URL", ""))
                firebase_app_id      = str(gs_data.get("GOOGLE_APP_ID", gs_data.get("FIREBASE_APP_ID", "")))
                google_api_key       = str(gs_data.get("API_KEY", ""))
                if firebase_project_url:
                    findings.append(f"[INFO] Firebase config found: DATABASE_URL={firebase_project_url}")
                if google_api_key:
                    findings.append(f"[INFO] Firebase Google API key: {google_api_key[:30]}…")
                break

        # Also search bin_strings for Firebase URL patterns
        if not firebase_project_url and bin_strings:
            fb_url_match = re.search(r'https://([a-zA-Z0-9\-]+)\.firebaseio\.com', bin_strings)
            if fb_url_match:
                firebase_project_url = fb_url_match.group(0)
                findings.append(f"[INFO] Firebase Realtime DB URL found in binary: {firebase_project_url}")

        # Extract project name from URL
        firebase_project = ""
        if firebase_project_url:
            m = re.search(r'https://([a-zA-Z0-9\-]+)\.firebaseio\.com', firebase_project_url)
            if m:
                firebase_project = m.group(1)

        if firebase_project:
            # Probe Firebase Realtime Database for unauthenticated access
            db_url = f"https://{firebase_project}.firebaseio.com/.json"
            db_probe = _run(f'curl -s --max-time 10 "{db_url}" 2>/dev/null', timeout=15)
            if db_probe and db_probe.strip() not in ("null", "", "null\n"):
                if '"error"' not in db_probe.lower() and "401" not in db_probe:
                    findings.append(
                        f"[CRITICAL] Firebase Realtime Database is publicly readable — "
                        f"unauthenticated data returned from {db_url}: {db_probe[:150]}"
                    )
                else:
                    findings.append(
                        f"[INFO] Firebase Realtime Database probe returned error/auth required: {db_probe[:80]}"
                    )

            # Probe with auth=null bypass
            db_null_url = f"https://{firebase_project}.firebaseio.com/.json?auth=null"
            db_null_probe = _run(f'curl -s --max-time 10 "{db_null_url}" 2>/dev/null', timeout=15)
            if db_null_probe and '"error"' not in db_null_probe.lower():
                if db_null_probe.strip() not in ("null", ""):
                    findings.append(
                        f"[CRITICAL] Firebase Realtime Database accessible with auth=null — "
                        f"authentication rule bypass: {db_null_url}"
                    )

            # Firebase Storage listing
            storage_url = (
                f"https://firebasestorage.googleapis.com/v0/b/{firebase_project}.appspot.com/o?maxResults=10"
            )
            storage_probe = _run(f'curl -s --max-time 10 "{storage_url}" 2>/dev/null', timeout=15)
            if storage_probe and '"items"' in storage_probe:
                findings.append(
                    f"[HIGH] Firebase Storage bucket lists files without authentication: {storage_url}"
                )
            elif storage_probe and '"error"' not in storage_probe.lower():
                findings.append(
                    f"[INFO] Firebase Storage probe: {storage_probe[:100]}"
                )

        # Check Google Maps / generic API key restriction
        # Search for AIza... key in binary strings or plist
        if not google_api_key and bin_strings:
            aiza_match = re.search(r'AIza[0-9A-Za-z\-_]{35}', bin_strings)
            if aiza_match:
                google_api_key = aiza_match.group(0)

        if google_api_key:
            maps_url = (
                f"https://maps.googleapis.com/maps/api/geocode/json"
                f"?address=test&key={google_api_key}"
            )
            maps_probe = _run(f'curl -s --max-time 10 "{maps_url}" 2>/dev/null', timeout=15)
            if maps_probe and '"status" : "OK"' in maps_probe:
                findings.append(
                    f"[MEDIUM] Google Maps API key is unrestricted — "
                    f"returns results without referrer/IP restriction. Key: {google_api_key[:30]}…"
                )
            elif maps_probe and '"REQUEST_DENIED"' in maps_probe:
                findings.append(
                    f"[INFO] Google API key appears restricted (REQUEST_DENIED on unrestricted probe)"
                )

        if not firebase_project and not google_api_key:
            findings.append("[INFO] No Firebase configuration or Google API key found")

        return findings

    # ------------------------------------------------------------------
    # _step12_icloud_keychain
    # ------------------------------------------------------------------

    def _step12_icloud_keychain(
        self,
        bin_strings: str,
        work_dir: str,
        app_bundle: str,
        plist_files: List[str],
        db_files: List[str],
    ) -> List[str]:
        """
        Check for weak file protection attributes, insecure keychain
        accessibility, sensitive database files, iCloud backup exclusion,
        and Core Data encryption.
        """
        findings: List[str] = []

        if not bin_strings:
            findings.append("[INFO] No binary strings for iCloud/keychain analysis")
            return findings

        # NSFileProtectionNone or weak protection class
        if re.search(r'NSFileProtectionNone', bin_strings):
            findings.append(
                "[MEDIUM] NSFileProtectionNone found — files accessible even when device is locked; "
                "sensitive files should use NSFileProtectionComplete"
            )
        if re.search(r'NSFileProtectionCompleteUntilFirstUserAuthentication', bin_strings):
            findings.append(
                "[MEDIUM] NSFileProtectionCompleteUntilFirstUserAuthentication used — "
                "files accessible after first unlock; consider NSFileProtectionComplete for sensitive data"
            )

        # Keychain accessibility: kSecAttrAccessibleAlways variants
        if re.search(r'kSecAttrAccessibleAlways(?:ThisDeviceOnly)?', bin_strings):
            findings.append(
                "[HIGH] Keychain item uses kSecAttrAccessibleAlways or kSecAttrAccessibleAlwaysThisDeviceOnly — "
                "keychain data accessible even when device is locked; use kSecAttrAccessibleWhenUnlocked"
            )

        # Check kSecAttrAccessibleAfterFirstUnlock (weaker but common)
        if re.search(r'kSecAttrAccessibleAfterFirstUnlock(?:ThisDeviceOnly)?', bin_strings):
            findings.append(
                "[MEDIUM] Keychain uses kSecAttrAccessibleAfterFirstUnlock — "
                "data accessible after first unlock until reboot; verify this is appropriate for sensitivity"
            )

        # Database files with potentially sensitive names
        for db in db_files:
            db_name = os.path.basename(db).lower()
            if any(sk in db_name for sk in ("user", "account", "session", "auth", "token", "secret", "cred")):
                findings.append(
                    f"[MEDIUM] Sensitive-named database file in bundle: {os.path.basename(db)} — "
                    f"verify it is encrypted and excluded from iCloud backup"
                )

        # iCloud backup exclusion: NSURLIsExcludedFromBackupKey
        if re.search(r'NSURLIsExcludedFromBackupKey', bin_strings):
            findings.append(
                "[INFO] NSURLIsExcludedFromBackupKey used — "
                "verify all sensitive files are excluded from iCloud/iTunes backup"
            )
        else:
            findings.append(
                "[MEDIUM] NSURLIsExcludedFromBackupKey not found — "
                "sensitive files in DocumentDirectory may be included in iCloud backup"
            )

        # NSFileManager writes to DocumentDirectory with sensitive filenames
        doc_dir_hits = re.findall(
            r'(?:NSDocumentDirectory|DocumentDirectory)[^\n]*(?:password|token|secret|key|auth|cred)',
            bin_strings, re.I
        )
        if doc_dir_hits:
            findings.append(
                f"[MEDIUM] Sensitive file written to DocumentDirectory (iCloud-backed location): "
                f"{doc_dir_hits[0][:120]}"
            )

        # Core Data without encryption
        if re.search(r'NSPersistentStoreDescription|NSPersistentContainer', bin_strings):
            if not re.search(r'NSFileProtectionComplete|encrypt', bin_strings, re.I):
                findings.append(
                    "[MEDIUM] Core Data persistent store detected without explicit encryption — "
                    "verify NSFileProtectionComplete is set on the store URL and sensitive models are protected"
                )

        return findings

    # ------------------------------------------------------------------
    # _step13_universal_links_oauth
    # ------------------------------------------------------------------

    def _step13_universal_links_oauth(
        self,
        bin_strings: str,
        associated_domains: List[str],
        url_schemes: List[str],
        work_dir: str,
    ) -> List[str]:
        """
        Probe apple-app-site-association files for overly broad path claims,
        check URL scheme + universal link overlap for OAuth flows, and flag
        sensitive tokens in URL parameters.
        """
        findings: List[str] = []

        # Probe apple-app-site-association for each associated domain
        for domain_entry in associated_domains:
            # Strip the "applinks:" prefix if present
            domain = domain_entry.replace("applinks:", "").replace("webcredentials:", "").strip()
            if not domain:
                continue

            aasa_url = f"https://{domain}/.well-known/apple-app-site-association"
            aasa_probe = _run(f'curl -s --max-time 10 "{aasa_url}" 2>/dev/null', timeout=15)
            if aasa_probe:
                try:
                    aasa_data = json.loads(aasa_probe)
                    applinks = aasa_data.get("applinks", {})
                    details = applinks.get("details", [])
                    for detail in details:
                        paths = detail.get("paths", [])
                        if "*" in paths or "/*" in paths:
                            findings.append(
                                f"[MEDIUM] Universal link AASA for {domain} claims all paths (\"*\") — "
                                f"overly broad deep link claim; any URL on this domain opens the app"
                            )
                        else:
                            findings.append(
                                f"[INFO] Universal link AASA for {domain}: paths={paths[:5]}"
                            )
                except (json.JSONDecodeError, Exception):
                    if aasa_probe.strip():
                        findings.append(
                            f"[INFO] AASA file at {aasa_url} returned non-JSON response"
                        )
            else:
                findings.append(
                    f"[INFO] AASA probe for {domain} returned no response (domain unreachable or no file)"
                )

        # Check if custom URL scheme + universal link both registered for same action
        if url_schemes and associated_domains:
            non_generic_schemes = [s for s in url_schemes if s not in ("http", "https", "ftp")]
            if non_generic_schemes:
                findings.append(
                    f"[MEDIUM] Both custom URL scheme(s) ({', '.join(non_generic_schemes[:3])}) and "
                    f"universal links ({len(associated_domains)} domain(s)) registered — "
                    f"URL scheme is hijackable by other apps; prefer universal links for sensitive flows"
                )

        # OAuth patterns in binary strings
        if bin_strings:
            # redirect_uri with URL scheme (phishable)
            redirect_scheme = re.findall(
                r'redirect_uri\s*[=:]\s*[^\s"\']*://[^\s"\']+', bin_strings, re.I
            )
            if redirect_scheme:
                for hit in redirect_scheme[:2]:
                    findings.append(
                        f"[MEDIUM] OAuth redirect_uri uses custom URL scheme — "
                        f"phishable by registering same scheme in malicious app: {hit[:120]}"
                    )

            # access_token / code passed via URL scheme
            token_in_scheme = re.findall(
                r'(?:code|access_token|id_token)\s*=\s*[^\s"\'&]+', bin_strings, re.I
            )
            if token_in_scheme:
                findings.append(
                    f"[MEDIUM] OAuth token/code parameters detected in URL handling — "
                    f"verify these are processed via universal links, not custom URL schemes"
                )

            # Sensitive tokens in https:// URL query params
            token_url_hits = re.findall(
                r'https://[^\s"\']*[?&](?:token|access_token|api_key|apikey|secret)=[^\s"\'&]+',
                bin_strings, re.I
            )
            if token_url_hits:
                for hit in token_url_hits[:3]:
                    findings.append(
                        f"[HIGH] Sensitive token passed as URL query parameter — "
                        f"will appear in server logs and referrer headers: {hit[:120]}"
                    )

        if not findings:
            findings.append("[INFO] No universal link or OAuth issues detected")

        return findings

    # ------------------------------------------------------------------
    # build_briefing
    # ------------------------------------------------------------------

    def build_briefing(self, recon: dict) -> str:
        lines: List[str] = []

        def h(title: str) -> None:
            lines.append(f"\n{'=' * 60}")
            lines.append(f"  {title}")
            lines.append(f"{'=' * 60}")

        def bullet(text: str, indent: int = 2) -> None:
            lines.append(" " * indent + "• " + text)

        if recon.get("error"):
            return f"[ERROR] iOS recon failed: {recon['error']}"

        lines.append("╔══════════════════════════════════════════════════════════╗")
        lines.append("║         HUNTER — iOS IPA Security Briefing              ║")
        lines.append("╚══════════════════════════════════════════════════════════╝")

        # ── Target Info ────────────────────────────────────────────────
        h("TARGET INFORMATION")
        bullet(f"IPA Path:       {recon.get('ipa_path', 'N/A')}")
        bullet(f"Bundle ID:      {recon.get('bundle_id', 'N/A')}")
        bullet(f"Version:        {recon.get('version', 'N/A')}")
        bullet(f"Min iOS:        {recon.get('min_ios_version', 'N/A')}")

        # ── ATS / Plist ────────────────────────────────────────────────
        h("APP TRANSPORT SECURITY & PLIST")
        ats = recon.get("ats_issues", [])
        if ats:
            for a in ats:
                bullet(a[:150])
        else:
            bullet("No ATS issues found")

        perms = recon.get("privacy_permissions", [])
        if perms:
            bullet(f"Privacy permissions: {', '.join(perms)}")

        bg_modes = recon.get("background_modes", [])
        if bg_modes:
            bullet(f"Sensitive background modes: {', '.join(bg_modes)}")

        # ── URL Schemes ────────────────────────────────────────────────
        h("URL SCHEMES & DEEP LINKS")
        schemes = recon.get("url_schemes", [])
        if schemes:
            bullet(f"Registered schemes: {', '.join(schemes)}")
        else:
            bullet("No custom URL schemes registered")

        # ── Binary Protections ─────────────────────────────────────────
        h("BINARY PROTECTIONS")
        bp = recon.get("binary_protections", {})
        if bp:
            tool = bp.get("tool", "unknown")
            bullet(f"Analysis tool: {tool}")
            for key in ("pie", "stack_canary", "arc", "bitcode", "encrypted"):
                val = bp.get(key, "unknown")
                flag = ""
                if key == "pie"          and val == "disabled": flag = " ⚠ HIGH"
                if key == "stack_canary" and val == "absent":   flag = " ⚠ HIGH"
                if key == "arc"          and val == "disabled": flag = " ⚠ MEDIUM"
                bullet(f"{key.replace('_', ' ').title()}: {val}{flag}")
        else:
            bullet("Binary protection check not performed")

        # ── Secrets ────────────────────────────────────────────────────
        h("SECRETS & CREDENTIALS")
        secrets = recon.get("secrets", [])
        if secrets:
            for s in secrets[:25]:
                bullet(s[:150])
            if len(secrets) > 25:
                lines.append(f"  … and {len(secrets) - 25} more")
        else:
            bullet("No obvious hardcoded secrets found")

        # ── Network Issues ─────────────────────────────────────────────
        h("NETWORK SECURITY ISSUES")
        net = recon.get("network_issues", [])
        if net:
            for n in net:
                bullet(n[:150])
        else:
            bullet("No network security issues found")

        # ── Storage Issues ─────────────────────────────────────────────
        h("DATA STORAGE ISSUES")
        storage = recon.get("storage_issues", [])
        if storage:
            for s in storage:
                bullet(s[:150])
        else:
            bullet("No data storage issues found")

        # ── Libraries ──────────────────────────────────────────────────
        h("THIRD-PARTY FRAMEWORKS & LIBRARIES")
        libs = recon.get("libraries", [])
        if libs:
            for lib in libs[:30]:
                bullet(lib)
            if len(libs) > 30:
                lines.append(f"  … and {len(libs) - 30} more")
        else:
            bullet("No embedded frameworks found")

        # ── Extracted URLs ─────────────────────────────────────────────
        extracted_urls = recon.get("extracted_urls", [])
        if extracted_urls:
            h("EXTRACTED ENDPOINTS (from binary strings)")
            for url in extracted_urls[:30]:
                bullet(url[:150])
            if len(extracted_urls) > 30:
                lines.append(f"  … and {len(extracted_urls) - 30} more")

        # ── WebView Security ───────────────────────────────────────────
        wv = recon.get("webview_issues", [])
        if wv:
            h("WEBVIEW SECURITY")
            for item in wv:
                bullet(item[:150])

        # ── Pasteboard & Keyboard ──────────────────────────────────────
        pb = recon.get("pasteboard_keyboard_issues", [])
        if pb:
            h("PASTEBOARD & KEYBOARD CACHE")
            for item in pb:
                bullet(item[:150])

        # ── Screenshot & Jailbreak Detection ──────────────────────────
        sj = recon.get("screenshot_jailbreak_issues", [])
        if sj:
            h("SCREENSHOT PROTECTION & JAILBREAK DETECTION")
            for item in sj:
                bullet(item[:150])

        # ── Firebase & API Keys ────────────────────────────────────────
        fb = recon.get("firebase_api_issues", [])
        if fb:
            h("FIREBASE & API KEY ANALYSIS")
            for item in fb:
                bullet(item[:150])

        # ── iCloud & Keychain ──────────────────────────────────────────
        kc = recon.get("icloud_keychain_issues", [])
        if kc:
            h("iCLOUD & KEYCHAIN SECURITY")
            for item in kc:
                bullet(item[:150])

        # ── Universal Links & OAuth ────────────────────────────────────
        ul = recon.get("universal_links_oauth_issues", [])
        if ul:
            h("UNIVERSAL LINKS & OAUTH")
            for item in ul:
                bullet(item[:150])

        # ── All Findings Summary ───────────────────────────────────────
        h("ALL FINDINGS SUMMARY")
        all_f   = recon.get("all_findings", [])
        criticals = [f for f in all_f if "[CRITICAL]" in f]
        highs     = [f for f in all_f if "[HIGH]"     in f]
        mediums   = [f for f in all_f if "[MEDIUM]"   in f]
        lows      = [f for f in all_f if "[LOW]"      in f]
        infos     = [f for f in all_f if "[INFO]"     in f]

        lines.append(f"  Total: {len(all_f)} findings")
        lines.append(f"  CRITICAL: {len(criticals)}")
        lines.append(f"  HIGH:     {len(highs)}")
        lines.append(f"  MEDIUM:   {len(mediums)}")
        lines.append(f"  LOW:      {len(lows)}")
        lines.append(f"  INFO:     {len(infos)}")

        if criticals:
            lines.append("\n  CRITICAL SEVERITY:")
            for f in criticals:
                bullet(f, indent=4)

        if highs:
            lines.append("\n  HIGH SEVERITY:")
            for f in highs:
                bullet(f, indent=4)

        if mediums:
            lines.append("\n  MEDIUM SEVERITY:")
            for f in mediums[:15]:
                bullet(f, indent=4)
            if len(mediums) > 15:
                lines.append(f"    … and {len(mediums) - 15} more MEDIUM findings")

        if lows:
            lines.append("\n  LOW SEVERITY:")
            for f in lows[:10]:
                bullet(f, indent=4)
            if len(lows) > 10:
                lines.append(f"    … and {len(lows) - 10} more LOW findings")

        lines.append("\n" + "─" * 60)
        lines.append("  End of iOS IPA Briefing")
        lines.append("─" * 60)

        return "\n".join(lines)
