"""
HUNTER — Android APK platform module
Full static analysis of an APK for bug bounty hunting.
Local-first: all analysis runs locally before any API call.
"""

import json
import os
import re
import shutil
import tempfile
import xml.etree.ElementTree as ET
from typing import Any, Dict, List, Tuple

from core.utils import _cmd_exists, _run, _run_json, _tmp_write, slugify, _read_file
from core.logger import log, c, section

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

DANGEROUS_PERMISSIONS = {
    "READ_CONTACTS", "READ_SMS", "ACCESS_FINE_LOCATION",
    "RECORD_AUDIO", "CAMERA", "READ_CALL_LOG",
    "PROCESS_OUTGOING_CALLS", "SEND_SMS", "RECEIVE_SMS",
    "READ_EXTERNAL_STORAGE", "WRITE_EXTERNAL_STORAGE",
}

TRACKING_SDKS = {
    "com.facebook": "Facebook SDK",
    "com.google.firebase.analytics": "Firebase Analytics",
    "com.crashlytics": "Crashlytics",
    "com.appsflyer": "AppsFlyer",
    "com.adjust": "Adjust",
    "com.amplitude": "Amplitude",
    "com.mixpanel": "Mixpanel",
    "io.branch": "Branch.io",
    "com.onesignal": "OneSignal",
    "com.segment": "Segment",
}

WEAK_CRYPTO_PATTERNS = [
    (r'\bDESedeKeySpec\b',           "Triple-DES (3DES) keying"),
    (r'"DES(?!ede)"',                "DES cipher (broken)"),
    (r'"RC4"',                       "RC4 cipher (broken)"),
    (r'"RC2"',                       "RC2 cipher (broken)"),
    (r'MessageDigest\.getInstance\("MD5"\)', "MD5 digest (weak for passwords)"),
    (r'MessageDigest\.getInstance\("SHA-?1"\)', "SHA-1 digest (weak for passwords)"),
    (r'"AES/ECB',                    "AES-ECB mode (no IV, patterns leak)"),
    (r'SecureRandom\(\)\.setSeed\(', "SecureRandom seeded with constant"),
    (r'new\s+SecureRandom\(\s*\d',   "SecureRandom seeded with literal"),
]

SECRET_PATTERNS: List[Tuple[str, str]] = [
    (r'AIza[0-9A-Za-z\-_]{35}',              "Google API key"),
    (r'AKIA[0-9A-Z]{16}',                    "AWS Access Key ID"),
    (r'aws_access_key(?:_id)?\s*[=:]\s*\S+', "AWS access key assignment"),
    (r'aws_secret(?:_access_key)?\s*[=:]\s*\S+', "AWS secret key assignment"),
    (r'sk-[A-Za-z0-9]{20,}',                "OpenAI/Stripe secret key"),
    (r'api_?key\s*[=:]\s*["\'][^"\']{8,}',  "Generic API key"),
    (r'secret_?key\s*[=:]\s*["\'][^"\']{8,}', "Generic secret key"),
    (r'private_?key\s*[=:]\s*["\'][^"\']{8,}', "Generic private key"),
    (r'password\s*=\s*["\'][^"\']{4,}',      "Hardcoded password"),
    (r'passwd\s*=\s*["\'][^"\']{4,}',        "Hardcoded passwd"),
    (r'pwd\s*=\s*["\'][^"\']{4,}',           "Hardcoded pwd"),
    (r'firebaseio\.com',                      "Firebase URL"),
    (r'googleapis\.com',                      "Google API URL"),
    (r'eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}', "JWT token"),
    (r'-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----', "Private key block"),
    (r'(?:10|172\.(?:1[6-9]|2\d|3[01])|192\.168)\.\d{1,3}\.\d{1,3}', "Internal IP address"),
]

NETWORK_PATTERNS = [
    (r'http://[^\s"\'<>]{8,}',                         "Cleartext HTTP URL"),
    (r'TrustManager',                                   "Custom TrustManager (potential cert bypass)"),
    (r'checkServerTrusted\s*\([^)]*\)\s*\{[^}]*\}',    "Overridden checkServerTrusted"),
    (r'ALLOW_ALL_HOSTNAME_VERIFIER',                    "AllowAll HostnameVerifier"),
    (r'HostnameVerifier.*return\s+true',                "HostnameVerifier returns true"),
    (r'setWebContentsDebuggingEnabled\s*\(\s*true\s*\)', "WebContents debugging enabled"),
    (r'setAllowFileAccess\s*\(\s*true\s*\)',            "WebView file access enabled"),
    (r'setJavaScriptEnabled\s*\(\s*true\s*\)',          "WebView JavaScript enabled"),
    (r'addJavascriptInterface\s*\(',                    "WebView JS interface bridge"),
]

STORAGE_PATTERNS = [
    (r'MODE_WORLD_READABLE',                            "World-readable SharedPreferences/file"),
    (r'MODE_WORLD_WRITEABLE',                           "World-writeable SharedPreferences/file"),
    (r'getExternalStorageDirectory',                    "External storage write"),
    (r'WRITE_EXTERNAL_STORAGE',                         "External storage permission used"),
    (r'Log\.[devViwI]\s*\([^,]+,\s*[^)]*(?:password|token|secret|key|auth|cred)[^)]*\)',
     "Sensitive data in log statement"),
]

INTENT_PATTERNS = [
    (r'PendingIntent\.FLAG_MUTABLE',                   "Mutable PendingIntent (Android 12+ risk)"),
    (r'PendingIntent\.getActivity\b(?!.*FLAG_IMMUTABLE)', "PendingIntent.getActivity without FLAG_IMMUTABLE"),
    (r'new\s+Intent\s*\(\s*\)',                        "Implicit Intent (no explicit component)"),
    (r'Fragment.*setArguments',                         "Fragment.setArguments (potential Fragment injection)"),
    (r'PreferenceActivity.*isValidFragment',            "PreferenceActivity isValidFragment override"),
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
    # Use a generous line-length limit and trim binary garbage
    raw = _run(f'grep {flag} --text -m 500 -E "{pattern}"{ext_filter} "{directory}" 2>/dev/null')
    return [l for l in raw.splitlines() if l.strip()]


def _grep_file(path: str, pattern: str, ignore_case: bool = False) -> List[str]:
    """Grep a single file for *pattern*. Returns matching lines."""
    if not os.path.isfile(path):
        return []
    flag = "-i" if ignore_case else ""
    raw = _run(f'grep {flag} --text -E "{pattern}" "{path}" 2>/dev/null')
    return [l for l in raw.splitlines() if l.strip()]


def _find_files(root: str, pattern: str) -> List[str]:
    """Return all file paths under *root* matching shell glob *pattern*."""
    raw = _run(f'find "{root}" -name "{pattern}" -type f 2>/dev/null')
    return [l for l in raw.splitlines() if l.strip()]


def _parse_manifest(manifest_path: str) -> Dict[str, Any]:
    """
    Parse AndroidManifest.xml and return a structured dict with security-
    relevant attributes.  Falls back gracefully if the file cannot be parsed.
    """
    result: Dict[str, Any] = {
        "package":             "",
        "version_name":        "",
        "version_code":        "",
        "debuggable":          False,
        "allow_backup":        False,
        "cleartext_traffic":   False,
        "network_security_cfg": "",
        "target_sdk":          0,
        "min_sdk":             0,
        "exported_activities": [],
        "exported_services":   [],
        "exported_receivers":  [],
        "exported_providers":  [],
        "permissions":         [],
        "url_schemes":         [],
        "findings":            [],
        "provider_authorities": {},
        "grant_uri_permissions": {},
    }

    raw = _read_file(manifest_path)
    if not raw:
        return result

    # Strip namespace declarations to simplify attribute access
    # Keep android: prefix in values but remove the xmlns URI in tag names
    raw_clean = re.sub(r'\s+xmlns(?::\w+)?="[^"]*"', "", raw)
    # Replace android:attr="val" → android_attr="val" so ET parses them
    raw_clean = raw_clean.replace("android:", "android_")
    raw_clean = raw_clean.replace("tools:", "tools_")

    try:
        root = ET.fromstring(raw_clean)
    except ET.ParseError:
        result["findings"].append("AndroidManifest.xml could not be XML-parsed (binary APK?)")
        # Fall back to regex extraction
        result["debuggable"]        = bool(re.search(r'android:debuggable="true"', raw))
        result["allow_backup"]      = bool(re.search(r'android:allowBackup="true"', raw))
        result["cleartext_traffic"] = bool(re.search(r'android:usesCleartextTraffic="true"', raw))
        result["package"]           = (re.search(r'package="([^"]+)"', raw) or [None, ""])[1]
        result["permissions"]       = re.findall(r'android:name="android\.permission\.([^"]+)"', raw)
        # Regex fallback for authorities
        for auth_match in re.finditer(r'android:authorities="([^"]+)"', raw):
            result["provider_authorities"]["unknown"] = auth_match.group(1)
        return result

    # Package-level attributes
    result["package"]      = root.get("package", "")
    result["version_name"] = root.get("android_versionName", "")
    result["version_code"] = root.get("android_versionCode", "")

    # <application> attributes
    app = root.find("application")
    if app is not None:
        result["debuggable"]        = app.get("android_debuggable", "false").lower() == "true"
        result["allow_backup"]      = app.get("android_allowBackup", "false").lower() == "true"
        result["cleartext_traffic"] = app.get("android_usesCleartextTraffic", "false").lower() == "true"
        result["network_security_cfg"] = app.get("android_networkSecurityConfig", "")

        # Walk child elements for components
        for child in app:
            tag   = child.tag.lower()
            name  = child.get("android_name", "")
            exported_attr = child.get("android_exported", "")
            perm  = child.get("android_permission", "")

            # Collect intent-filter URL schemes
            for intent in child.findall("intent-filter"):
                for data in intent.findall("data"):
                    scheme = data.get("android_scheme", "")
                    if scheme:
                        result["url_schemes"].append(scheme)

            is_exported = exported_attr.lower() == "true"

            if tag == "activity":
                if is_exported and not perm:
                    result["exported_activities"].append(name)
            elif tag == "service":
                if is_exported:
                    result["exported_services"].append(name)
            elif tag == "receiver":
                if is_exported:
                    result["exported_receivers"].append(name)
            elif tag == "provider":
                if is_exported:
                    result["exported_providers"].append(name)
                    # Extract authority and grantUriPermissions
                    authority = child.get("android_authorities", "")
                    grant_uri = child.get("android_grantUriPermissions", "false").lower() == "true"
                    if authority:
                        result["provider_authorities"][name] = authority
                        result["grant_uri_permissions"][name] = grant_uri

    # <uses-sdk>
    sdk = root.find("uses-sdk")
    if sdk is not None:
        try:
            result["target_sdk"] = int(sdk.get("android_targetSdkVersion", "0"))
        except ValueError:
            pass
        try:
            result["min_sdk"] = int(sdk.get("android_minSdkVersion", "0"))
        except ValueError:
            pass

    # <uses-permission>
    for perm_el in root.findall(".//uses-permission"):
        perm_name = perm_el.get("android_name", "")
        short = perm_name.replace("android.permission.", "")
        result["permissions"].append(short)

    # Generate manifest-level findings
    if result["debuggable"]:
        result["findings"].append("[HIGH] android:debuggable=true — app can be attached to debugger")
    if result["allow_backup"]:
        result["findings"].append("[MEDIUM] android:allowBackup=true — data extractable via ADB backup")
    if result["cleartext_traffic"]:
        result["findings"].append("[HIGH] android:usesCleartextTraffic=true — HTTP allowed globally")
    for act in result["exported_activities"]:
        result["findings"].append(f"[HIGH] Exported Activity without permission: {act}")
    for svc in result["exported_services"]:
        result["findings"].append(f"[MEDIUM] Exported Service: {svc}")
    for rec in result["exported_receivers"]:
        result["findings"].append(f"[MEDIUM] Exported Receiver: {rec}")
    for prov in result["exported_providers"]:
        result["findings"].append(f"[HIGH] Exported Provider: {prov}")
    if result["target_sdk"] and result["target_sdk"] < 28:
        result["findings"].append(
            f"[MEDIUM] targetSdkVersion={result['target_sdk']} < 28 — missing modern security defaults"
        )
    return result


def _scan_for_patterns(search_root: str, patterns: List[Tuple[str, str]],
                        label: str, extensions: List[str] = None) -> List[str]:
    """
    Search *search_root* for each (regex, description) pair in *patterns*.
    Returns a deduplicated list of finding strings.
    """
    findings: List[str] = []
    for pat, desc in patterns:
        hits = _grep_dir(search_root, pat, extensions=extensions, ignore_case=False)
        if hits:
            # Collect up to 3 unique sample lines
            samples = list(dict.fromkeys(h.strip() for h in hits))[:3]
            for s in samples:
                findings.append(f"[{label}] {desc}: {s[:120]}")
    return findings


# ---------------------------------------------------------------------------
# Main platform class
# ---------------------------------------------------------------------------

class AndroidPlatform:
    PLATFORM = "android"

    # ------------------------------------------------------------------
    # run_recon
    # ------------------------------------------------------------------

    def run_recon(self, target: str, opts: dict) -> dict:
        apk = os.path.abspath(target)
        if not os.path.isfile(apk):
            log(f"APK not found: {apk}", level="error")
            return {"apk_path": apk, "error": "APK file not found", "all_findings": []}

        slug     = slugify(os.path.basename(apk))
        work_dir = tempfile.mkdtemp(prefix=f"hunter_android_{slug}_")
        jadx_dir = os.path.join(work_dir, "jadx")
        log(f"Work directory: {work_dir}", level="info")

        recon: Dict[str, Any] = {
            "apk_path":                    apk,
            "work_dir":                    work_dir,
            "package_name":                "",
            "version":                     "",
            "manifest":                    {},
            "secrets":                     [],
            "network_issues":              [],
            "storage_issues":              [],
            "crypto_issues":               [],
            "intent_issues":               [],
            "exported_components":         {},
            "permissions":                 [],
            "sdk_info":                    {},
            "third_party_sdks":            [],
            "mobsf_findings":              [],
            "apkleaks_findings":           [],
            "content_provider_issues":     [],
            "webview_issues":              [],
            "intent_injection_issues":     [],
            "tapjacking_issues":           [],
            "dynamic_code_issues":         [],
            "network_advanced_issues":     [],
            "all_findings":                [],
        }

        all_findings: List[str] = []

        # ── [0/9] APK extraction ─────────────────────────────────────────
        section("Android [0/14] APK Extraction")
        decompile_dir = os.path.join(work_dir, "apktool")
        if _cmd_exists("apktool"):
            log("Running apktool …", level="info")
            _run(f'apktool d -f "{apk}" -o "{decompile_dir}"', timeout=300)
        else:
            log("apktool not found — falling back to unzip", level="warn")
            os.makedirs(decompile_dir, exist_ok=True)
            _run(f'unzip -o "{apk}" -d "{decompile_dir}"', timeout=120)

        manifest_path = os.path.join(decompile_dir, "AndroidManifest.xml")
        if not os.path.isfile(manifest_path):
            # Try finding it one level down (unzip sometimes nests)
            candidates = _find_files(decompile_dir, "AndroidManifest.xml")
            if candidates:
                manifest_path = candidates[0]

        # ── [1/9] Manifest analysis ──────────────────────────────────────
        section("Android [1/14] Manifest Analysis")
        if os.path.isfile(manifest_path):
            log(f"Parsing manifest: {manifest_path}", level="info")
            manifest = _parse_manifest(manifest_path)
        else:
            log("AndroidManifest.xml not found in decompiled output", level="warn")
            manifest = {"findings": ["AndroidManifest.xml not found"], "permissions": [],
                        "url_schemes": [], "exported_activities": [], "exported_services": [],
                        "exported_receivers": [], "exported_providers": [],
                        "package": "", "version_name": "", "target_sdk": 0, "min_sdk": 0,
                        "debuggable": False, "allow_backup": False, "cleartext_traffic": False,
                        "network_security_cfg": "", "provider_authorities": {},
                        "grant_uri_permissions": {}}

        recon["manifest"]      = manifest
        recon["package_name"]  = manifest.get("package", "")
        recon["version"]       = manifest.get("version_name", "")
        recon["permissions"]   = manifest.get("permissions", [])
        recon["exported_components"] = {
            "activities": manifest.get("exported_activities", []),
            "services":   manifest.get("exported_services", []),
            "receivers":  manifest.get("exported_receivers", []),
            "providers":  manifest.get("exported_providers", []),
        }
        recon["sdk_info"] = {
            "target_sdk": manifest.get("target_sdk", 0),
            "min_sdk":    manifest.get("min_sdk", 0),
        }

        dangerous = [p for p in manifest.get("permissions", []) if p in DANGEROUS_PERMISSIONS]
        if dangerous:
            for p in dangerous:
                all_findings.append(f"[MEDIUM] Dangerous permission requested: android.permission.{p}")

        all_findings.extend(manifest.get("findings", []))
        log(f"Manifest findings: {len(manifest.get('findings', []))}", level="ok")

        # ── [2/9] Java decompilation ─────────────────────────────────────
        section("Android [2/14] Java Decompilation")
        source_dir = decompile_dir  # default: smali from apktool
        if _cmd_exists("jadx"):
            log("Running jadx …", level="info")
            os.makedirs(jadx_dir, exist_ok=True)
            _run(f'jadx --output-dir "{jadx_dir}" "{apk}"', timeout=600)
            if os.path.isdir(jadx_dir) and any(os.scandir(jadx_dir)):
                source_dir = jadx_dir
                log("jadx decompilation complete", level="ok")
            else:
                log("jadx produced no output — using smali", level="warn")
        else:
            log("jadx not found — analysis limited to smali/resources", level="warn")
            all_findings.append("[INFO] jadx not available — Java decompilation skipped (smali used)")

        # ── [3/9] Secrets & credential scan ─────────────────────────────
        section("Android [3/14] Secrets & Credential Scan")
        secrets: List[str] = []

        # Pattern-based grep across source
        for pat, desc in SECRET_PATTERNS:
            hits = _grep_dir(source_dir, pat, ignore_case=True)
            if hits:
                for h in hits[:3]:
                    secrets.append(f"{desc}: {h.strip()[:120]}")

        # apkleaks
        if _cmd_exists("apkleaks"):
            log("Running apkleaks …", level="info")
            apkleaks_out = os.path.join(work_dir, "apkleaks.json")
            _run(f'apkleaks -f "{apk}" -o "{apkleaks_out}" --json', timeout=300)
            if os.path.isfile(apkleaks_out):
                try:
                    with open(apkleaks_out, "r", errors="replace") as fh:
                        al_data = json.load(fh)
                    for category, items in al_data.items() if isinstance(al_data, dict) else []:
                        if isinstance(items, list):
                            for item in items[:5]:
                                recon["apkleaks_findings"].append(f"{category}: {item}")
                                secrets.append(f"[apkleaks] {category}: {item[:100]}")
                except Exception:
                    pass
        else:
            log("apkleaks not available — skipped", level="warn")

        # trufflehog
        if _cmd_exists("trufflehog"):
            log("Running trufflehog …", level="info")
            th_results = _run_json(f'trufflehog filesystem "{source_dir}" --json 2>/dev/null', timeout=300)
            for r in th_results[:20]:
                desc_val = r.get("DetectorName", r.get("detector_name", "secret"))
                raw_val  = r.get("Raw", r.get("raw", ""))[:80]
                secrets.append(f"[trufflehog] {desc_val}: {raw_val}")
        else:
            log("trufflehog not available — skipped", level="warn")

        recon["secrets"] = secrets
        for s in secrets:
            sev = "[HIGH]" if any(k in s for k in ("AWS", "Private key", "BEGIN", "trufflehog")) else "[MEDIUM]"
            all_findings.append(f"{sev} Secret/credential: {s[:150]}")
        log(f"Secrets found: {len(secrets)}", level="ok" if secrets else "info")

        # ── [4/9] Network security analysis ─────────────────────────────
        section("Android [4/14] Network Security Analysis")
        net_issues: List[str] = []

        # network_security_config.xml
        nsc_path = ""
        if manifest.get("network_security_cfg"):
            cfg_rel = manifest["network_security_cfg"].replace("@xml/", "").replace("res/xml/", "")
            nsc_path = os.path.join(decompile_dir, "res", "xml", f"{cfg_rel}.xml")
        if not os.path.isfile(nsc_path):
            candidates = _find_files(decompile_dir, "network_security_config.xml")
            if candidates:
                nsc_path = candidates[0]

        if os.path.isfile(nsc_path):
            nsc_raw = _read_file(nsc_path)
            if 'cleartextTrafficPermitted="true"' in nsc_raw:
                net_issues.append("[HIGH] network_security_config: cleartextTrafficPermitted=true")
            if "<trust-anchors>" in nsc_raw and "user" in nsc_raw:
                net_issues.append("[MEDIUM] network_security_config: User certificates trusted as CA")
            if "<certificates src=" in nsc_raw:
                net_issues.append("[INFO] Custom trust anchors defined in network_security_config")
        else:
            net_issues.append("[INFO] network_security_config.xml not found")

        # Pattern-based grep across source
        net_issues.extend(_scan_for_patterns(source_dir, NETWORK_PATTERNS, "MEDIUM"))
        recon["network_issues"] = net_issues
        all_findings.extend(net_issues)
        log(f"Network issues: {len(net_issues)}", level="ok" if net_issues else "info")

        # ── [5/9] Data storage analysis ──────────────────────────────────
        section("Android [5/14] Data Storage Analysis")
        storage: List[str] = []

        # SQLite DB in assets
        db_files = _find_files(decompile_dir, "*.db") + _find_files(decompile_dir, "*.sqlite")
        for db in db_files:
            storage.append(f"[MEDIUM] SQLite database found in APK: {db}")

        # Pattern-based grep
        storage.extend(_scan_for_patterns(source_dir, STORAGE_PATTERNS, "MEDIUM"))

        # ContentProvider exported without permission
        for prov in manifest.get("exported_providers", []):
            storage.append(f"[HIGH] ContentProvider exported without permission check: {prov}")

        recon["storage_issues"] = storage
        all_findings.extend(storage)
        log(f"Storage issues: {len(storage)}", level="ok" if storage else "info")

        # ── [6/9] Cryptography analysis ───────────────────────────────────
        section("Android [6/14] Cryptography Analysis")
        crypto: List[str] = []
        crypto.extend(_scan_for_patterns(source_dir, WEAK_CRYPTO_PATTERNS, "HIGH"))

        # Hardcoded IV detection
        iv_hits = _grep_dir(source_dir, r'new\s+(?:byte|IvParameterSpec)\s*\[\s*\{')
        for h in iv_hits[:3]:
            crypto.append(f"[HIGH] Potential hardcoded IV in AES: {h.strip()[:120]}")

        recon["crypto_issues"] = crypto
        all_findings.extend(crypto)
        log(f"Crypto issues: {len(crypto)}", level="ok" if crypto else "info")

        # ── [7/9] Intent & IPC analysis ──────────────────────────────────
        section("Android [7/14] Intent & IPC Analysis")
        intent_issues: List[str] = []
        intent_issues.extend(_scan_for_patterns(source_dir, INTENT_PATTERNS, "MEDIUM"))

        # DeepLink handlers
        if manifest.get("url_schemes"):
            for scheme in manifest["url_schemes"]:
                intent_issues.append(f"[INFO] Custom URL scheme registered: {scheme}://")
            # Check for URL validation in source
            if not _grep_dir(source_dir, r'Uri\.parse|getScheme|getHost', ignore_case=True):
                intent_issues.append(
                    "[MEDIUM] URL schemes registered but no Uri validation found — open redirect risk"
                )

        recon["intent_issues"] = intent_issues
        all_findings.extend(intent_issues)
        log(f"Intent/IPC issues: {len(intent_issues)}", level="ok" if intent_issues else "info")

        # ── [8/9] Third-party SDK scan ────────────────────────────────────
        section("Android [8/14] Third-Party SDK Scan")
        sdk_hits: List[str] = []

        # Extract import namespaces from source
        import_lines = _grep_dir(source_dir, r'^import\s+(com|org|io|net|de|fr)\.[a-z]', ignore_case=False)
        packages_seen = set()
        for line in import_lines:
            m = re.search(r'import\s+([\w.]+)', line)
            if m:
                pkg = ".".join(m.group(1).split(".")[:3])
                packages_seen.add(pkg)

        for prefix, sdk_name in TRACKING_SDKS.items():
            if any(p.startswith(prefix) for p in packages_seen):
                sdk_hits.append(f"[INFO] Tracking SDK detected: {sdk_name}")

        # Check build.gradle for versions
        gradle_files = _find_files(work_dir, "build.gradle") + _find_files(work_dir, "build.gradle.kts")
        for gf in gradle_files[:3]:
            raw_gf = _read_file(gf)
            outdated = re.findall(r'(com\.google\.firebase:[^:]+:[0-9.]+)', raw_gf)
            for dep in outdated:
                sdk_hits.append(f"[INFO] Gradle dependency: {dep}")

        recon["third_party_sdks"] = sdk_hits
        all_findings.extend(sdk_hits)

        # mobsfscan
        if _cmd_exists("mobsfscan"):
            log("Running mobsfscan …", level="info")
            msf_out = os.path.join(work_dir, "mobsfscan.json")
            _run(f'mobsfscan --json -o "{msf_out}" "{source_dir}"', timeout=300)
            if os.path.isfile(msf_out):
                try:
                    with open(msf_out, "r", errors="replace") as fh:
                        msf_data = json.load(fh)
                    results_block = msf_data.get("results", {})
                    for rule_id, details in list(results_block.items())[:30]:
                        severity = details.get("metadata", {}).get("severity", "INFO").upper()
                        title    = details.get("metadata", {}).get("description", rule_id)
                        recon["mobsf_findings"].append(f"[{severity}] {title}")
                        all_findings.append(f"[{severity}] mobsfscan: {title}")
                except Exception:
                    pass
        else:
            log("mobsfscan not available — skipped", level="warn")

        # ── [9/14] ContentProvider injection ─────────────────────────────
        section("Android [9/14] ContentProvider Injection Analysis")
        cp_issues = self._step9_content_provider_injection(
            manifest, source_dir, decompile_dir, recon.get("package_name", "")
        )
        recon["content_provider_issues"] = cp_issues
        all_findings.extend(cp_issues)
        log(f"ContentProvider issues: {len(cp_issues)}", level="ok" if cp_issues else "info")

        # ── [10/14] WebView exploitation ─────────────────────────────────
        section("Android [10/14] WebView Exploitation Analysis")
        wv_issues = self._step10_webview_exploitation(source_dir)
        recon["webview_issues"] = wv_issues
        all_findings.extend(wv_issues)
        log(f"WebView issues: {len(wv_issues)}", level="ok" if wv_issues else "info")

        # ── [11/14] Intent injection ──────────────────────────────────────
        section("Android [11/14] Intent Injection Analysis")
        ii_issues = self._step11_intent_injection(source_dir)
        recon["intent_injection_issues"] = ii_issues
        all_findings.extend(ii_issues)
        log(f"Intent injection issues: {len(ii_issues)}", level="ok" if ii_issues else "info")

        # ── [12/14] Tapjacking & overlay ─────────────────────────────────
        section("Android [12/14] Tapjacking & Overlay Analysis")
        tj_issues = self._step12_tapjacking_overlay(source_dir, manifest)
        recon["tapjacking_issues"] = tj_issues
        all_findings.extend(tj_issues)
        log(f"Tapjacking issues: {len(tj_issues)}", level="ok" if tj_issues else "info")

        # ── [13/14] Dynamic code & runtime ───────────────────────────────
        section("Android [13/14] Dynamic Code & Runtime Analysis")
        dc_issues = self._step13_dynamic_code_runtime(source_dir)
        recon["dynamic_code_issues"] = dc_issues
        all_findings.extend(dc_issues)
        log(f"Dynamic code issues: {len(dc_issues)}", level="ok" if dc_issues else "info")

        # ── [14/14] Advanced network analysis ────────────────────────────
        section("Android [14/14] Advanced Network Analysis")
        na_issues = self._step14_network_advanced(source_dir, recon.get("secrets", []))
        recon["network_advanced_issues"] = na_issues
        all_findings.extend(na_issues)
        log(f"Advanced network issues: {len(na_issues)}", level="ok" if na_issues else "info")

        # ── Finalise ─────────────────────────────────────────────────────
        # Deduplicate while preserving order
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
    # _step9_content_provider_injection
    # ------------------------------------------------------------------

    def _step9_content_provider_injection(
        self,
        manifest: Dict[str, Any],
        source_dir: str,
        decompile_dir: str,
        package_name: str,
    ) -> List[str]:
        """
        Test exported ContentProviders for SQL injection and path traversal
        vectors, and flag FileProvider misconfigurations.
        """
        findings: List[str] = []
        exported_providers = manifest.get("exported_providers", [])
        provider_authorities = manifest.get("provider_authorities", {})
        grant_uri_permissions = manifest.get("grant_uri_permissions", {})

        if not exported_providers:
            findings.append("[INFO] No exported ContentProviders found in manifest")
            return findings

        for provider in exported_providers:
            authority = provider_authorities.get(provider, "")
            if not authority:
                # Try to extract authority from raw manifest via grep
                auth_hits = _grep_dir(
                    decompile_dir,
                    r'android:authorities="[^"]+"',
                    ignore_case=False,
                )
                for hit in auth_hits[:1]:
                    m = re.search(r'android:authorities="([^"]+)"', hit)
                    if m:
                        authority = m.group(1)
                        break

            if authority:
                uri = f"content://{authority}/"
                # SQL injection test command (for documentation/manual testing)
                sqli_cmd = (
                    f'adb shell content query --uri "{uri}" '
                    f'--where "1=1 UNION SELECT 1,2,3--"'
                )
                findings.append(
                    f"[HIGH] ContentProvider SQL injection test — run: {sqli_cmd}"
                )

                # Path traversal test URI
                if package_name:
                    traversal_uri = (
                        f"content://{authority}/../../../data/data/{package_name}/databases/"
                    )
                    findings.append(
                        f"[HIGH] ContentProvider path traversal URI to probe: {traversal_uri}"
                    )

                # FileProvider misconfiguration check
                if grant_uri_permissions.get(provider, False):
                    findings.append(
                        f"[HIGH] Provider '{provider}' has grantUriPermissions=true — "
                        f"check if FileProvider exposes full app directory via <files-path path=\".\"/>"
                    )

            # Check for unsanitized selection parameter in query() method
            query_hits = _grep_dir(
                source_dir,
                r'\.query\s*\([^)]*selection[^)]*\)',
                ignore_case=False,
            )
            rawquery_hits = _grep_dir(source_dir, r'rawQuery\s*\(\s*selection', ignore_case=False)
            if rawquery_hits:
                for h in rawquery_hits[:2]:
                    findings.append(
                        f"[CRITICAL] ContentProvider passes 'selection' directly to rawQuery "
                        f"(no sanitization): {h.strip()[:120]}"
                    )
            elif query_hits:
                findings.append(
                    f"[MEDIUM] ContentProvider query() with selection parameter — "
                    f"verify sanitization in provider: {provider}"
                )

        # Check for FileProvider full-dir exposure in XML configs
        file_provider_xml = _find_files(decompile_dir, "*.xml")
        for xml_path in file_provider_xml:
            xml_raw = _read_file(xml_path)
            if "files-path" in xml_raw and 'path="."' in xml_raw:
                findings.append(
                    f"[HIGH] FileProvider XML config exposes full app directory "
                    f"(<files-path path=\".\"/>): {xml_path}"
                )

        return findings

    # ------------------------------------------------------------------
    # _step10_webview_exploitation
    # ------------------------------------------------------------------

    def _step10_webview_exploitation(self, source_dir: str) -> List[str]:
        """
        Deep analysis of WebView configurations for JS bridge abuse,
        file access misconfigurations, SSL bypass, and debugging exposure.
        """
        findings: List[str] = []

        # addJavascriptInterface — JS bridge
        js_iface_hits = _grep_dir(source_dir, r'addJavascriptInterface\s*\(', ignore_case=False)
        if js_iface_hits:
            for h in js_iface_hits[:3]:
                findings.append(
                    f"[CRITICAL] addJavascriptInterface detected — if WebView loads http:// "
                    f"URLs without pinning, MiTM leads to RCE: {h.strip()[:120]}"
                )
            # Check if WebView also loads http:// URLs (not pinned)
            http_loadurl = _grep_dir(source_dir, r'loadUrl\s*\(\s*"http://', ignore_case=False)
            if http_loadurl:
                findings.append(
                    "[CRITICAL] WebView loads cleartext HTTP URL with JS bridge present — "
                    "MiTM + JS bridge = Remote Code Execution"
                )

        # setAllowFileAccess(true) + setJavaScriptEnabled(true) combo
        file_access_hits = _grep_dir(source_dir, r'setAllowFileAccess\s*\(\s*true\s*\)', ignore_case=False)
        js_enabled_hits  = _grep_dir(source_dir, r'setJavaScriptEnabled\s*\(\s*true\s*\)', ignore_case=False)
        if file_access_hits and js_enabled_hits:
            findings.append(
                "[HIGH] WebView has both setAllowFileAccess(true) and setJavaScriptEnabled(true) — "
                "file:// cross-origin read possible"
            )

        # setAllowFileAccessFromFileURLs or setAllowUniversalAccessFromFileURLs
        allow_file_from_file = _grep_dir(
            source_dir, r'setAllowFileAccessFromFileURLs\s*\(\s*true\s*\)', ignore_case=False
        )
        allow_universal = _grep_dir(
            source_dir, r'setAllowUniversalAccessFromFileURLs\s*\(\s*true\s*\)', ignore_case=False
        )
        if allow_file_from_file:
            for h in allow_file_from_file[:2]:
                findings.append(
                    f"[CRITICAL] setAllowFileAccessFromFileURLs(true) — cross-origin file read from file:// URLs: "
                    f"{h.strip()[:120]}"
                )
        if allow_universal:
            for h in allow_universal[:2]:
                findings.append(
                    f"[CRITICAL] setAllowUniversalAccessFromFileURLs(true) — universal cross-origin access enabled: "
                    f"{h.strip()[:120]}"
                )

        # setWebContentsDebuggingEnabled(true)
        debug_hits = _grep_dir(
            source_dir, r'setWebContentsDebuggingEnabled\s*\(\s*true\s*\)', ignore_case=False
        )
        if debug_hits:
            for h in debug_hits[:2]:
                findings.append(
                    f"[HIGH] setWebContentsDebuggingEnabled(true) — Chrome DevTools can attach to WebView: "
                    f"{h.strip()[:120]}"
                )

        # loadUrl with user-controlled variable (not hardcoded string)
        load_url_hits = _grep_dir(source_dir, r'loadUrl\s*\(', ignore_case=False)
        dynamic_load_urls = []
        for h in load_url_hits:
            # If loadUrl is called with a variable (not a literal string starting with ")
            if re.search(r'loadUrl\s*\(\s*(?!")', h):
                dynamic_load_urls.append(h.strip()[:120])
        if dynamic_load_urls:
            for entry in dynamic_load_urls[:3]:
                findings.append(
                    f"[HIGH] WebView.loadUrl() called with non-literal argument (user-controlled URL?) — "
                    f"potential Open Redirect or XSS: {entry}"
                )

        # onReceivedSslError with handler.proceed()
        ssl_error_hits = _grep_dir(source_dir, r'onReceivedSslError', ignore_case=False)
        proceed_hits   = _grep_dir(source_dir, r'handler\.proceed\s*\(\s*\)', ignore_case=False)
        if ssl_error_hits and proceed_hits:
            findings.append(
                "[CRITICAL] WebView overrides onReceivedSslError and calls handler.proceed() — "
                "all SSL certificate errors silently accepted"
            )

        # shouldOverrideUrlLoading — check for validation
        override_hits = _grep_dir(source_dir, r'shouldOverrideUrlLoading', ignore_case=False)
        if override_hits:
            # Check if there's no scheme/host validation nearby
            if not _grep_dir(source_dir, r'getScheme\(\)|getHost\(\)|startsWith\s*\(', ignore_case=False):
                findings.append(
                    "[MEDIUM] shouldOverrideUrlLoading found but no URL scheme/host validation detected — "
                    "verify deep link URL validation"
                )

        if not any("WebView" in f or "webview" in f.lower() or "loadUrl" in f for f in findings):
            findings.append("[INFO] No critical WebView vulnerabilities detected")

        return findings

    # ------------------------------------------------------------------
    # _step11_intent_injection
    # ------------------------------------------------------------------

    def _step11_intent_injection(self, source_dir: str) -> List[str]:
        """
        Deep intent security analysis: intent relay, mutable PendingIntent,
        implicit broadcasts, onActivityResult validation, clipboard, FLAG_SECURE.
        """
        findings: List[str] = []

        # getIntent().getData()/getStringExtra()/getExtras() passed to WebView.loadUrl()
        get_data_hits   = _grep_dir(source_dir, r'getIntent\(\)\.\s*getData\s*\(\s*\)', ignore_case=False)
        get_extra_hits  = _grep_dir(source_dir, r'getIntent\(\)\.\s*getStringExtra\s*\(', ignore_case=False)
        get_extras_hits = _grep_dir(source_dir, r'getIntent\(\)\.\s*getExtras\s*\(\s*\)', ignore_case=False)

        intent_data_sources = get_data_hits + get_extra_hits + get_extras_hits
        if intent_data_sources:
            # Check if any of these end up in loadUrl
            load_url_nearby = _grep_dir(source_dir, r'loadUrl\s*\(', ignore_case=False)
            if load_url_nearby:
                findings.append(
                    "[CRITICAL] Activity reads intent data (getData/getStringExtra/getExtras) and "
                    "WebView.loadUrl() is present — intent data may be loaded directly into WebView"
                )
            else:
                for h in intent_data_sources[:2]:
                    findings.append(
                        f"[MEDIUM] Activity reads raw intent data — verify it is not passed to sensitive sinks: "
                        f"{h.strip()[:120]}"
                    )

        # startActivity(getIntent()) — intent relay/redirect
        relay_hits = _grep_dir(source_dir, r'startActivity\s*\(\s*getIntent\s*\(\s*\)\s*\)', ignore_case=False)
        if relay_hits:
            for h in relay_hits[:2]:
                findings.append(
                    f"[HIGH] Intent relay detected: startActivity(getIntent()) — "
                    f"can be abused to redirect intents to unexported components: {h.strip()[:120]}"
                )

        # PendingIntent with FLAG_MUTABLE without proper validation
        mutable_pi_hits = _grep_dir(source_dir, r'FLAG_MUTABLE', ignore_case=False)
        if mutable_pi_hits:
            for h in mutable_pi_hits[:2]:
                findings.append(
                    f"[HIGH] PendingIntent with FLAG_MUTABLE (Android 12+) — "
                    f"verify intent is validated before use: {h.strip()[:120]}"
                )

        # Implicit broadcast sends with sensitive data
        implicit_broadcast_hits = _grep_dir(
            source_dir,
            r'sendBroadcast\s*\(\s*new\s+Intent\s*\(\s*["\']',
            ignore_case=False,
        )
        if implicit_broadcast_hits:
            for h in implicit_broadcast_hits[:2]:
                findings.append(
                    f"[MEDIUM] Implicit broadcast send detected — sensitive data may be intercepted: "
                    f"{h.strip()[:120]}"
                )

        # onActivityResult without data validation
        on_result_hits = _grep_dir(source_dir, r'onActivityResult\s*\(', ignore_case=False)
        if on_result_hits:
            # Check if resultCode is validated
            result_code_check = _grep_dir(source_dir, r'RESULT_OK|resultCode\s*==', ignore_case=False)
            if not result_code_check:
                findings.append(
                    "[MEDIUM] onActivityResult found but RESULT_OK validation may be missing — "
                    "verify result data is validated before use"
                )

        # ClipboardManager with sensitive data
        clipboard_hits = _grep_dir(source_dir, r'ClipboardManager|setPrimaryClip|newPlainText', ignore_case=False)
        if clipboard_hits:
            # Check for sensitive content near clipboard usage
            sensitive_clip = _grep_dir(
                source_dir,
                r'(?:password|token|secret|auth|key|credential).*(?:clipboard|setPrimaryClip|ClipData)',
                ignore_case=True,
            )
            if sensitive_clip:
                for h in sensitive_clip[:2]:
                    findings.append(
                        f"[MEDIUM] Sensitive data (password/token/key) written to clipboard: "
                        f"{h.strip()[:120]}"
                    )
            else:
                findings.append(
                    "[INFO] ClipboardManager usage detected — verify no sensitive data placed in clipboard"
                )

        # FLAG_SECURE missing on Activities displaying sensitive data
        flag_secure_hits = _grep_dir(
            source_dir,
            r'FLAG_SECURE|setFlags.*FLAG_SECURE|getWindow\(\)\.setFlags',
            ignore_case=False,
        )
        if not flag_secure_hits:
            findings.append(
                "[MEDIUM] FLAG_SECURE not detected in source — sensitive Activities (login/payment/OTP) "
                "may be vulnerable to tapjacking and screenshot capture"
            )

        return findings

    # ------------------------------------------------------------------
    # _step12_tapjacking_overlay
    # ------------------------------------------------------------------

    def _step12_tapjacking_overlay(self, source_dir: str, manifest: Dict[str, Any]) -> List[str]:
        """
        Check for tapjacking, overlay attacks, task affinity hijacking,
        and SYSTEM_ALERT_WINDOW permission risks.
        """
        findings: List[str] = []

        # FLAG_SECURE on Activities
        flag_secure_hits = _grep_dir(
            source_dir,
            r'FLAG_SECURE|getWindow\(\)\.(?:addFlags|setFlags).*FLAG_SECURE',
            ignore_case=False,
        )
        if not flag_secure_hits:
            findings.append(
                "[MEDIUM] FLAG_SECURE not set on any Activity — sensitive screens (login, payment, OTP) "
                "are vulnerable to screen capture and tapjacking"
            )
        else:
            findings.append(
                f"[INFO] FLAG_SECURE found in source — {len(flag_secure_hits)} occurrence(s) detected"
            )

        # filterTouchesWhenObscured on critical UI elements
        filter_touch_hits = _grep_dir(
            source_dir,
            r'filterTouchesWhenObscured|setFilterTouchesWhenObscured',
            ignore_case=False,
        )
        if not filter_touch_hits:
            findings.append(
                "[MEDIUM] filterTouchesWhenObscured not found — UI elements may accept taps "
                "while obscured by an overlay (tapjacking risk)"
            )

        # Task affinity hijacking
        raw_manifest = ""
        manifest_findings = manifest.get("findings", [])
        # Check exported activities with singleTask launch mode and custom taskAffinity
        exported_activities = manifest.get("exported_activities", [])
        if exported_activities:
            single_task_hits = _grep_dir(
                source_dir,
                r'launchMode.*singleTask|singleTask.*launchMode',
                ignore_case=True,
            )
            task_affinity_hits = _grep_dir(
                source_dir,
                r'taskAffinity\s*=\s*["\'][^"\']+["\']',
                ignore_case=False,
            )
            if single_task_hits and task_affinity_hits:
                findings.append(
                    "[HIGH] Exported Activity with singleTask launchMode and custom taskAffinity detected — "
                    "potential task affinity hijacking allowing another app to intercept the task stack"
                )

        # SYSTEM_ALERT_WINDOW permission
        permissions = manifest.get("permissions", [])
        if "SYSTEM_ALERT_WINDOW" in permissions:
            if exported_activities:
                findings.append(
                    "[HIGH] SYSTEM_ALERT_WINDOW permission declared with exported Activities — "
                    "overlay can be drawn over app UI enabling tapjacking on exported components"
                )
            else:
                findings.append(
                    "[MEDIUM] SYSTEM_ALERT_WINDOW permission declared — "
                    "verify the app does not expose sensitive UI while overlays could be shown"
                )

        return findings

    # ------------------------------------------------------------------
    # _step13_dynamic_code_runtime
    # ------------------------------------------------------------------

    def _step13_dynamic_code_runtime(self, source_dir: str) -> List[str]:
        """
        Detect dynamic class loading, reflection with unsanitized input,
        Runtime.exec() command injection, unsafe native library loading,
        and deserialization gadgets.
        """
        findings: List[str] = []

        # DexClassLoader / PathClassLoader with user-controllable path
        dex_loader_hits = _grep_dir(
            source_dir,
            r'DexClassLoader|PathClassLoader',
            ignore_case=False,
        )
        if dex_loader_hits:
            # Check if loading path comes from a variable (not hardcoded)
            for h in dex_loader_hits[:3]:
                if re.search(r'(?:DexClassLoader|PathClassLoader)\s*\(\s*(?!")', h):
                    findings.append(
                        f"[CRITICAL] Dynamic class loading from variable path — "
                        f"if path is user-controlled this allows arbitrary code execution: {h.strip()[:120]}"
                    )
                else:
                    findings.append(
                        f"[MEDIUM] DexClassLoader/PathClassLoader usage — "
                        f"verify loaded DEX path is not user-controlled: {h.strip()[:120]}"
                    )

        # Class.forName / loadClass with variable input
        class_for_name_hits = _grep_dir(
            source_dir,
            r'Class\.forName\s*\(|\.loadClass\s*\(',
            ignore_case=False,
        )
        if class_for_name_hits:
            for h in class_for_name_hits[:3]:
                findings.append(
                    f"[MEDIUM] Class.forName/loadClass detected — verify class name is not user-controlled: "
                    f"{h.strip()[:120]}"
                )

        # Reflection: Method.invoke / Field.get with unsanitized input
        reflection_hits = _grep_dir(
            source_dir,
            r'Method\.invoke\s*\(|Field\.get\s*\(',
            ignore_case=False,
        )
        if reflection_hits:
            findings.append(
                f"[MEDIUM] Reflection usage (Method.invoke/Field.get) found — "
                f"verify reflected targets are not user-controlled ({len(reflection_hits)} occurrences)"
            )

        # Runtime.getRuntime().exec() — command injection
        runtime_exec_hits = _grep_dir(
            source_dir,
            r'Runtime\.getRuntime\(\)\.exec\s*\(',
            ignore_case=False,
        )
        if runtime_exec_hits:
            for h in runtime_exec_hits[:3]:
                findings.append(
                    f"[CRITICAL] Runtime.getRuntime().exec() detected — "
                    f"if any argument is user-controlled this is OS command injection: {h.strip()[:120]}"
                )

        # ProcessBuilder with potentially user-controlled arguments
        process_builder_hits = _grep_dir(
            source_dir,
            r'new\s+ProcessBuilder\s*\(',
            ignore_case=False,
        )
        if process_builder_hits:
            for h in process_builder_hits[:2]:
                findings.append(
                    f"[HIGH] ProcessBuilder usage — verify command arguments are not user-controlled: "
                    f"{h.strip()[:120]}"
                )

        # System.loadLibrary — native library loading
        load_lib_hits = _grep_dir(
            source_dir,
            r'System\.loadLibrary\s*\(|System\.load\s*\(',
            ignore_case=False,
        )
        if load_lib_hits:
            for h in load_lib_hits[:3]:
                # Flag if loading from external storage path
                if re.search(r'(?:sdcard|external|Environment\.getExternal)', h, re.I):
                    findings.append(
                        f"[HIGH] Native library loaded from external storage — "
                        f"library can be replaced by attacker: {h.strip()[:120]}"
                    )
                else:
                    findings.append(
                        f"[INFO] Native library loading: {h.strip()[:100]}"
                    )

        # Deserialization: ObjectInputStream, custom Serializable
        deserial_hits = _grep_dir(
            source_dir,
            r'ObjectInputStream|readObject\s*\(\s*\)',
            ignore_case=False,
        )
        if deserial_hits:
            for h in deserial_hits[:2]:
                findings.append(
                    f"[HIGH] Java deserialization (ObjectInputStream/readObject) detected — "
                    f"verify serialized data source is trusted: {h.strip()[:120]}"
                )

        # Custom Serializable without validation
        serial_hits = _grep_dir(
            source_dir,
            r'implements\s+Serializable',
            ignore_case=False,
        )
        if serial_hits:
            findings.append(
                f"[MEDIUM] {len(serial_hits)} Serializable implementation(s) found — "
                f"verify readObject() performs input validation"
            )

        return findings

    # ------------------------------------------------------------------
    # _step14_network_advanced
    # ------------------------------------------------------------------

    def _step14_network_advanced(self, source_dir: str, secrets: List[str]) -> List[str]:
        """
        Advanced network analysis: endpoint probing, custom SSL socket factories,
        OkHttp hostname verifier bypass, IDOR-prone endpoints, and hardcoded
        Basic auth credentials.
        """
        findings: List[str] = []

        # Custom SSL socket factories bypassing hostname verification
        ssl_factory_hits = _grep_dir(
            source_dir,
            r'SSLSocketFactory|createSocket|getInsecure',
            ignore_case=False,
        )
        if ssl_factory_hits:
            for h in ssl_factory_hits[:2]:
                findings.append(
                    f"[HIGH] Custom SSLSocketFactory usage — verify hostname verification is not bypassed: "
                    f"{h.strip()[:120]}"
                )

        # OkHttp hostnameVerifier returning true
        okhttp_verifier_hits = _grep_dir(
            source_dir,
            r'hostnameVerifier|HostnameVerifier',
            ignore_case=False,
        )
        for h in okhttp_verifier_hits[:3]:
            if re.search(r'return\s+true', h, re.I):
                findings.append(
                    f"[CRITICAL] OkHttp HostnameVerifier returns true — all hostnames accepted, "
                    f"SSL pinning bypassed: {h.strip()[:120]}"
                )
            else:
                findings.append(
                    f"[MEDIUM] Custom HostnameVerifier implementation — verify it does not accept all hosts: "
                    f"{h.strip()[:120]}"
                )

        # HttpUrlConnection with ALLOW_ALL_HOSTNAME_VERIFIER
        allow_all_hits = _grep_dir(
            source_dir,
            r'ALLOW_ALL_HOSTNAME_VERIFIER|setHostnameVerifier\s*\(\s*(?:HttpsURLConnection\.)?ALLOW_ALL',
            ignore_case=False,
        )
        if allow_all_hits:
            for h in allow_all_hits[:2]:
                findings.append(
                    f"[CRITICAL] HttpURLConnection uses ALLOW_ALL_HOSTNAME_VERIFIER — "
                    f"all SSL certificates accepted regardless of hostname: {h.strip()[:120]}"
                )

        # Hardcoded Basic auth credentials: Authorization: Basic {base64}
        basic_auth_hits = _grep_dir(
            source_dir,
            r'Authorization.*Basic\s+[A-Za-z0-9+/=]{10,}',
            ignore_case=True,
        )
        if basic_auth_hits:
            for h in basic_auth_hits[:3]:
                # Attempt to extract and decode the base64 value
                b64_match = re.search(r'Basic\s+([A-Za-z0-9+/=]{10,})', h, re.I)
                if b64_match:
                    import base64
                    try:
                        decoded = base64.b64decode(b64_match.group(1)).decode("utf-8", errors="replace")
                        findings.append(
                            f"[CRITICAL] Hardcoded Basic auth credentials found — "
                            f"decoded: '{decoded[:80]}': {h.strip()[:100]}"
                        )
                    except Exception:
                        findings.append(
                            f"[HIGH] Hardcoded Authorization: Basic header found: {h.strip()[:120]}"
                        )

        # Extract all API endpoints from source and flag IDOR-prone patterns
        url_hits = _grep_dir(
            source_dir,
            r'https?://[^\s"\'<>]{8,}',
            ignore_case=False,
        )
        api_endpoints: List[str] = []
        idor_endpoints: List[str] = []
        for hit in url_hits:
            url_match = re.search(r'(https?://[^\s"\'<>]+)', hit)
            if url_match:
                url = url_match.group(1).rstrip(".,;)")
                api_endpoints.append(url)
                # Flag IDOR-prone patterns: /api/{id}, /user/{id}, /v1/users/{param}
                if re.search(r'/(?:api|v\d+|users?|accounts?|orders?|items?)/\{', url, re.I):
                    idor_endpoints.append(url)
                elif re.search(r'/(?:api|v\d+)/[^/]+/\d+', url, re.I):
                    idor_endpoints.append(url)

        if api_endpoints:
            findings.append(
                f"[INFO] {len(api_endpoints)} API endpoint(s) found in source — "
                f"probe with httpx for live endpoints"
            )

        if idor_endpoints:
            for ep in idor_endpoints[:5]:
                findings.append(
                    f"[HIGH] IDOR-prone API endpoint pattern detected — "
                    f"test with sequential IDs: {ep[:120]}"
                )

        # Check for endpoints with sensitive token params in URL
        token_in_url_hits = _grep_dir(
            source_dir,
            r'https?://[^\s"\']*[?&](?:token|access_token|api_key|apikey|auth|secret)=[^\s"\'&]+',
            ignore_case=True,
        )
        if token_in_url_hits:
            for h in token_in_url_hits[:3]:
                findings.append(
                    f"[HIGH] Sensitive token/credential passed as URL query parameter — "
                    f"will appear in server logs: {h.strip()[:120]}"
                )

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
            return f"[ERROR] Android recon failed: {recon['error']}"

        lines.append("╔══════════════════════════════════════════════════════════╗")
        lines.append("║        HUNTER — Android APK Security Briefing           ║")
        lines.append("╚══════════════════════════════════════════════════════════╝")

        # ── Target Info ────────────────────────────────────────────────
        h("TARGET INFORMATION")
        bullet(f"APK Path:    {recon.get('apk_path', 'N/A')}")
        bullet(f"Package:     {recon.get('package_name', 'N/A')}")
        bullet(f"Version:     {recon.get('version', 'N/A')}")
        sdk = recon.get("sdk_info", {})
        bullet(f"Target SDK:  {sdk.get('target_sdk', 'N/A')}"
               + (" ⚠ <28" if sdk.get("target_sdk") and sdk["target_sdk"] < 28 else ""))
        bullet(f"Min SDK:     {sdk.get('min_sdk', 'N/A')}")

        manifest = recon.get("manifest", {})
        bullet(f"Debuggable:          {manifest.get('debuggable', False)}")
        bullet(f"Allow Backup:        {manifest.get('allow_backup', False)}")
        bullet(f"Cleartext Traffic:   {manifest.get('cleartext_traffic', False)}")
        nsc = manifest.get("network_security_cfg", "")
        if nsc:
            bullet(f"Network Sec Config:  {nsc}")

        # ── Permissions ────────────────────────────────────────────────
        h("PERMISSIONS")
        perms = recon.get("permissions", [])
        dangerous = [p for p in perms if p in DANGEROUS_PERMISSIONS]
        if dangerous:
            lines.append("  DANGEROUS:")
            for p in dangerous:
                bullet(f"android.permission.{p}", indent=4)
        if perms:
            lines.append(f"  Total permissions requested: {len(perms)}")
            non_dangerous = [p for p in perms if p not in DANGEROUS_PERMISSIONS]
            if non_dangerous:
                bullet(f"Other: {', '.join(non_dangerous[:10])}" +
                       (" …" if len(non_dangerous) > 10 else ""))

        # ── Exported Components ────────────────────────────────────────
        h("EXPORTED COMPONENTS")
        comps = recon.get("exported_components", {})
        for kind, items in comps.items():
            if items:
                lines.append(f"  {kind.upper()} ({len(items)}):")
                for item in items:
                    bullet(item, indent=4)

        # ── Secrets ────────────────────────────────────────────────────
        h("SECRETS & CREDENTIALS")
        secrets = recon.get("secrets", [])
        if secrets:
            for s in secrets[:25]:
                bullet(s[:150])
            if len(secrets) > 25:
                lines.append(f"  … and {len(secrets) - 25} more secrets found")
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

        # ── Crypto Issues ──────────────────────────────────────────────
        h("CRYPTOGRAPHY ISSUES")
        crypto = recon.get("crypto_issues", [])
        if crypto:
            for c_item in crypto:
                bullet(c_item[:150])
        else:
            bullet("No cryptographic weaknesses found")

        # ── Intent / IPC ───────────────────────────────────────────────
        h("INTENT & IPC ISSUES")
        intent = recon.get("intent_issues", [])
        url_schemes = manifest.get("url_schemes", [])
        if url_schemes:
            bullet(f"URL schemes: {', '.join(url_schemes)}")
        if intent:
            for i in intent:
                bullet(i[:150])
        else:
            bullet("No intent/IPC issues found")

        # ── Third-party SDKs ───────────────────────────────────────────
        h("THIRD-PARTY SDKs")
        sdks = recon.get("third_party_sdks", [])
        if sdks:
            for s in sdks:
                bullet(s)
        else:
            bullet("No known tracking SDKs detected")

        # ── MobSF & apkleaks ──────────────────────────────────────────
        msf = recon.get("mobsf_findings", [])
        if msf:
            h("MOBSFSCAN FINDINGS")
            for m in msf[:20]:
                bullet(m[:150])

        akl = recon.get("apkleaks_findings", [])
        if akl:
            h("APKLEAKS FINDINGS")
            for a in akl[:20]:
                bullet(a[:150])

        # ── ContentProvider Injection ──────────────────────────────────
        cp = recon.get("content_provider_issues", [])
        if cp:
            h("CONTENT PROVIDER INJECTION")
            for item in cp:
                bullet(item[:150])

        # ── WebView Exploitation ───────────────────────────────────────
        wv = recon.get("webview_issues", [])
        if wv:
            h("WEBVIEW EXPLOITATION")
            for item in wv:
                bullet(item[:150])

        # ── Intent Injection ───────────────────────────────────────────
        ii = recon.get("intent_injection_issues", [])
        if ii:
            h("INTENT INJECTION")
            for item in ii:
                bullet(item[:150])

        # ── Tapjacking & Overlay ───────────────────────────────────────
        tj = recon.get("tapjacking_issues", [])
        if tj:
            h("TAPJACKING & OVERLAY ATTACKS")
            for item in tj:
                bullet(item[:150])

        # ── Dynamic Code & Runtime ─────────────────────────────────────
        dc = recon.get("dynamic_code_issues", [])
        if dc:
            h("DYNAMIC CODE LOADING & RUNTIME")
            for item in dc:
                bullet(item[:150])

        # ── Advanced Network ───────────────────────────────────────────
        na = recon.get("network_advanced_issues", [])
        if na:
            h("ADVANCED NETWORK ANALYSIS")
            for item in na:
                bullet(item[:150])

        # ── All Findings Summary ───────────────────────────────────────
        h("ALL FINDINGS SUMMARY")
        all_f = recon.get("all_findings", [])
        criticals = [f for f in all_f if "[CRITICAL]" in f]
        highs     = [f for f in all_f if "[HIGH]" in f]
        mediums   = [f for f in all_f if "[MEDIUM]" in f]
        infos     = [f for f in all_f if "[INFO]" in f]

        lines.append(f"  Total: {len(all_f)} findings")
        lines.append(f"  CRITICAL: {len(criticals)}")
        lines.append(f"  HIGH:     {len(highs)}")
        lines.append(f"  MEDIUM:   {len(mediums)}")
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

        lines.append("\n" + "─" * 60)
        lines.append("  End of Android APK Briefing")
        lines.append("─" * 60)

        return "\n".join(lines)
