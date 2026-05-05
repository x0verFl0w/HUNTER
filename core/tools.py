"""
HUNTER — Tool installer and availability checker.

Usage:
    from hunter.core.tools import ensure_tools, platform_tools

    status = ensure_tools("web")   # checks / installs tools for the web platform
    print(status)                  # {"subfinder": "ok", "httpx": "installed", ...}
"""

import platform as _platform
import shutil
import subprocess
import sys
from typing import Dict, List, Optional

# ---------------------------------------------------------------------------
# Master tool registry
# ---------------------------------------------------------------------------
# Format: name -> list of install methods tried in order
# method types: "go", "pip", "apt", "brew", "gem", "cargo", "manual"

TOOL_REGISTRY: Dict[str, List[Dict]] = {
    # ── Web / Recon ───────────────────────────────────────────────────────
    "subfinder":      [{"method": "go",  "pkg": "github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"}],
    "amass":          [{"method": "go",  "pkg": "github.com/owasp-amass/amass/v4/...@latest"}],
    "dnsx":           [{"method": "go",  "pkg": "github.com/projectdiscovery/dnsx/cmd/dnsx@latest"}],
    "httpx":          [{"method": "go",  "pkg": "github.com/projectdiscovery/httpx/cmd/httpx@latest"}],
    "nuclei":         [{"method": "go",  "pkg": "github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"}],
    "ffuf":           [{"method": "go",  "pkg": "github.com/ffuf/ffuf/v2@latest"}],
    "katana":         [{"method": "go",  "pkg": "github.com/projectdiscovery/katana/cmd/katana@latest"}],
    "gau":            [{"method": "go",  "pkg": "github.com/lc/gau/v2/cmd/gau@latest"}],
    "waybackurls":    [{"method": "go",  "pkg": "github.com/tomnomnom/waybackurls@latest"}],
    "gowitness":      [{"method": "go",  "pkg": "github.com/sensepost/gowitness@latest"}],
    "dalfox":         [{"method": "go",  "pkg": "github.com/hahwul/dalfox/v2@latest"}],
    # kiterunner: the cmd/kr sub-package path is broken upstream — install manually
    "kiterunner":     [{"method": "manual", "msg": "Install kiterunner: go install github.com/assetnote/kiterunner@v1.0.2 then add $GOPATH/bin to PATH"}],
    "gitleaks":       [{"method": "go",  "pkg": "github.com/gitleaks/gitleaks/v8@latest"}],
    "gosec":          [{"method": "go",  "pkg": "github.com/securego/gosec/v2/cmd/gosec@latest"}],
    "arjun":          [{"method": "pip", "pkg": "arjun"}],
    "wafw00f":        [{"method": "pip", "pkg": "wafw00f"},       {"method": "apt", "pkg": "wafw00f"}],
    "sqlmap":         [{"method": "apt", "pkg": "sqlmap"},        {"method": "pip", "pkg": "sqlmap"}],
    "corsy":          [{"method": "pip", "pkg": "corsy"}],
    "whatweb":        [{"method": "apt", "pkg": "whatweb"},       {"method": "gem", "pkg": "whatweb"}],
    "wpscan":         [{"method": "apt", "pkg": "wpscan"},        {"method": "gem", "pkg": "wpscan"}],
    "nikto":          [{"method": "apt", "pkg": "nikto"}],
    # ── Android ───────────────────────────────────────────────────────────
    "apktool":        [{"method": "apt", "pkg": "apktool"}],
    "jadx":           [{"method": "manual", "msg": "Download jadx from https://github.com/skylot/jadx/releases and add to PATH"}],
    "apkleaks":       [{"method": "pip", "pkg": "apkleaks"}],
    "mobsfscan":      [{"method": "pip", "pkg": "mobsfscan"}],
    "trufflehog":     [{"method": "pip", "pkg": "truffleHog3"},   {"method": "go", "pkg": "github.com/trufflesecurity/trufflehog/v3@latest"}],
    # ── iOS ───────────────────────────────────────────────────────────────
    # (most iOS tools are macOS-only; we use grep/binary analysis fallbacks)
    # ── Network ───────────────────────────────────────────────────────────
    "nmap":           [{"method": "apt", "pkg": "nmap"},          {"method": "brew", "pkg": "nmap"}],
    "masscan":        [{"method": "apt", "pkg": "masscan"}],
    "rustscan":       [{"method": "cargo", "pkg": "rustscan"}],
    "sslscan":        [{"method": "apt", "pkg": "sslscan"},       {"method": "brew", "pkg": "sslscan"}],
    "enum4linux":     [{"method": "apt", "pkg": "enum4linux"}],
    "smbclient":      [{"method": "apt", "pkg": "smbclient"}],
    "onesixtyone":    [{"method": "apt", "pkg": "onesixtyone"}],
    # ── Code Review ───────────────────────────────────────────────────────
    "semgrep":        [{"method": "pip", "pkg": "semgrep"}],
    "bandit":         [{"method": "pip", "pkg": "bandit"}],
    "safety":         [{"method": "pip", "pkg": "safety"}],
    "detect-secrets": [{"method": "pip", "pkg": "detect-secrets"}],
    # ── Cloud ─────────────────────────────────────────────────────────────
    "prowler":        [{"method": "pip", "pkg": "prowler"}],
    "scoutsuite":     [{"method": "pip", "pkg": "scoutsuite"}],
    "cloudsplaining": [{"method": "pip", "pkg": "cloudsplaining"}],
    # ── Blockchain ────────────────────────────────────────────────────────
    "slither":        [{"method": "pip", "pkg": "slither-analyzer"}],
    "mythril":        [{"method": "pip", "pkg": "mythril"}],
    "manticore":      [{"method": "pip", "pkg": "manticore"}],
    # ── SNMP / misc ───────────────────────────────────────────────────────
    "shodan":         [{"method": "pip", "pkg": "shodan"}],
}

# ---------------------------------------------------------------------------
# Tools that are checked but NOT auto-installed during a hunt.
# These are Go/Rust binaries that take 2-10 minutes to compile — they block
# the hunt when missing. HUNTER works fine without them (Python-based
# scanning covers the same ground). Install them manually once if you want
# the extra coverage they provide.
# ---------------------------------------------------------------------------
SKIP_AUTO_INSTALL: set = {
    # Go binaries — compile from source, slow
    "subfinder", "amass", "dnsx", "httpx", "nuclei", "ffuf",
    "katana", "gau", "waybackurls", "gowitness", "dalfox",
    "kiterunner", "gitleaks", "gosec", "trufflehog",
    # Rust binaries — cargo compile, very slow
    "rustscan",
    # Heavy pip packages — large install, not needed for every platform
    "prowler", "scoutsuite", "cloudsplaining",
    "slither", "mythril", "manticore",
    "semgrep",
}

# ---------------------------------------------------------------------------
# Platform → tool mapping
# ---------------------------------------------------------------------------

PLATFORM_TOOLS: Dict[str, List[str]] = {
    "web": [
        "subfinder", "amass", "dnsx", "httpx", "nuclei", "ffuf",
        "katana", "gau", "waybackurls", "gowitness", "dalfox",
        "wafw00f", "sqlmap", "corsy", "whatweb", "wpscan", "nikto", "arjun",
    ],
    "android": [
        "apktool", "jadx", "apkleaks", "mobsfscan", "trufflehog",
    ],
    "ios": [
        "trufflehog",
    ],
    "api": [
        "httpx", "ffuf", "kiterunner", "arjun", "nuclei", "dalfox",
    ],
    "network": [
        "nmap", "masscan", "sslscan", "enum4linux", "smbclient",
        "onesixtyone", "nuclei", "shodan",
    ],
    "code": [
        "semgrep", "bandit", "gosec", "gitleaks", "trufflehog",
        "safety", "detect-secrets",
    ],
    "cloud": [
        "prowler", "scoutsuite", "cloudsplaining", "nuclei",
    ],
    "blockchain": [
        "slither", "mythril",
    ],
    "desktop": [
        "trufflehog", "semgrep", "bandit",
    ],
    "hardware": [
        "nmap", "sslscan", "onesixtyone",
    ],
}


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

def _cmd_exists(name: str) -> bool:
    """Return True if *name* is on PATH."""
    return shutil.which(name) is not None


def _pip_cmd(pkg: str) -> str:
    """Return the correct pip install command for the current OS."""
    flags = "--quiet"
    if _platform.system() == "Linux":
        # Debian/Ubuntu systems mark pip as externally-managed since Python 3.11.
        # --break-system-packages allows installing without a venv.
        flags = "--quiet --break-system-packages"
    return f"{sys.executable} -m pip install {flags} {pkg}"


def _run_install(method: str, pkg: str, msg: Optional[str] = None) -> bool:
    """
    Attempt to install *pkg* using the specified *method*.
    Returns True if the install command exits successfully.

    Supported methods: go, pip, apt, brew, gem, cargo, manual
    For "manual", always returns False and prints the message.
    """
    if method == "manual":
        if msg:
            print(f"[HUNTER][manual] {msg}")
        return False

    cmd_map = {
        "go":    f"go install {pkg}",
        "pip":   _pip_cmd(pkg),
        "apt":   f"apt-get install -y -q {pkg}",
        "brew":  f"brew install {pkg}",
        "gem":   f"gem install {pkg}",
        "cargo": f"cargo install {pkg}",
    }

    cmd = cmd_map.get(method)
    if cmd is None:
        print(f"[HUNTER][tools] Unknown install method: {method!r}")
        return False

    print(f"[HUNTER][install] {cmd}")
    try:
        result = subprocess.run(
            cmd,
            shell=True,
            capture_output=True,
            timeout=60,          # fail fast — was 300s which blocked for 5 minutes
            errors="replace",
        )
        if result.returncode == 0:
            return True
        print(f"[HUNTER][install] Failed (rc={result.returncode}): {result.stderr[:300]}")
        return False
    except subprocess.TimeoutExpired:
        print(f"[HUNTER][install] Skipped (took >60s) — install {pkg!r} manually if needed")
        return False
    except Exception as exc:
        print(f"[HUNTER][install] Error: {exc}")
        return False


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def platform_tools(platform: str) -> List[str]:
    """
    Return the list of tool names associated with *platform*.
    Raises KeyError if *platform* is not recognised.
    """
    key = platform.lower().strip()
    if key not in PLATFORM_TOOLS:
        raise KeyError(
            f"Unknown platform {platform!r}. "
            f"Valid options: {sorted(PLATFORM_TOOLS)}"
        )
    return list(PLATFORM_TOOLS[key])


def ensure_tools(platform: Optional[str] = None) -> Dict[str, str]:
    """
    Check which tools are available on PATH.  For any that are missing
    and NOT in SKIP_AUTO_INSTALL, attempt installation.

    Parameters
    ----------
    platform : str | None
        If given, only the tools listed in PLATFORM_TOOLS[platform] are
        checked.  If None, every tool in TOOL_REGISTRY is checked.

    Returns
    -------
    dict
        Mapping of tool name -> status string:
          "ok"        — already on PATH before this call
          "installed" — was missing but successfully installed
          "missing"   — not available (skipped auto-install or all attempts failed)
    """
    if platform is not None:
        key = platform.lower().strip()
        tools_to_check = PLATFORM_TOOLS.get(key, [])
        if not tools_to_check:
            print(f"[HUNTER][tools] No tools mapped for platform {platform!r}")
    else:
        tools_to_check = list(TOOL_REGISTRY.keys())

    status: Dict[str, str] = {}

    for tool in tools_to_check:
        if _cmd_exists(tool):
            status[tool] = "ok"
            continue

        # Skip slow/optional tools — just note they're missing and move on
        if tool in SKIP_AUTO_INSTALL:
            status[tool] = "missing"
            continue

        methods = TOOL_REGISTRY.get(tool, [{"method": "pip", "pkg": tool}])

        installed = False
        for entry in methods:
            method = entry.get("method", "")
            pkg    = entry.get("pkg", tool)
            msg    = entry.get("msg")

            success = _run_install(method, pkg, msg=msg)
            if success and _cmd_exists(tool):
                installed = True
                break
            if success:
                installed = True
                break

        status[tool] = "installed" if installed else "missing"

    return status
