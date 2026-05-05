"""
HUNTER — Blockchain / Smart Contract Platform
Performs static analysis, manual pattern matching, ABI inspection, and
version-specific vulnerability checks against Solidity source code or
on-chain contracts.
"""

import json
import os
import re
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

def _is_address(s: str) -> bool:
    """Return True if s looks like an Ethereum address (0x followed by 40 hex chars)."""
    return bool(re.match(r"^0x[0-9a-fA-F]{40}$", s.strip()))


def _collect_sol_files(path: str) -> list[str]:
    """Recursively collect all .sol files under path (file or directory)."""
    if os.path.isfile(path):
        return [path] if path.endswith(".sol") else []
    sol_files: list[str] = []
    for root, _dirs, files in os.walk(path):
        for fname in files:
            if fname.endswith(".sol"):
                sol_files.append(os.path.join(root, fname))
    return sol_files


def _finding(severity: str, category: str, detail: str, location: str = "") -> dict:
    return {
        "severity": severity,
        "category": category,
        "detail":   detail,
        "location": location,
    }


# ---------------------------------------------------------------------------
# Pattern-grep definitions
# ---------------------------------------------------------------------------

# Each entry: (pattern, severity, category, description)
GREP_PATTERNS: list[tuple[str, str, str, str]] = [
    # tx.origin auth
    (r"tx\.origin\s*==",             HIGH,     "tx.origin Auth",
     "tx.origin used for authentication — vulnerable to phishing attacks."),
    # block.timestamp / now for randomness
    (r"\b(block\.timestamp|now)\b",  MEDIUM,   "Timestamp Dependence",
     "block.timestamp or 'now' used — miners can manipulate within ~15 s."),
    # delegatecall to user-controlled address
    (r"\.delegatecall\s*\(",         CRITICAL, "Delegatecall Injection",
     "delegatecall to potentially user-controlled address — arbitrary code execution risk."),
    # selfdestruct / suicide with input
    (r"\b(selfdestruct|suicide)\s*\(", CRITICAL, "Suicidal Contract",
     "selfdestruct/suicide present — if caller-controlled, contract can be destroyed."),
    # unchecked low-level call return
    (r'\.call\{value\s*:',           HIGH,     "Unchecked Low-Level Call",
     ".call{value:...}() — ensure the bool return value is checked."),
    # ecrecover without zero-address check
    (r"\becrecover\b",               HIGH,     "ecrecover Zero-Address",
     "ecrecover used — missing zero-address check allows signature replay with 0x0."),
    # assert(0) / reachable assert draining gas
    (r"\bassert\s*\(\s*0\s*\|\s*false\s*\)", MEDIUM, "Reachable Assert",
     "assert(false/0) reachable — drains all gas when triggered."),
    # floating pragma
    (r"pragma\s+solidity\s+\^",      LOW,      "Floating Pragma",
     "Floating pragma (^x.y.z) — pin the version for reproducible builds."),
    # missing events on state-changing functions (heuristic)
    (r"function\s+\w+\s*\([^)]*\)\s*(public|external)\s*(?!.*\bevent\b)",
                                     LOW,      "Missing Event",
     "State-changing function may lack an event emission — reduces traceability."),
    # transfer/send to user-controlled address without guard
    (r"\.(transfer|send)\s*\(",      HIGH,     "Unguarded ETH Transfer",
     ".transfer()/.send() to caller-controlled address without reentrancy guard."),
    # uninitialized storage pointer (mapping/array local var)
    (r"\bstorage\b[^;]*=\s*(?!.*memory)", HIGH, "Uninitialized Storage Pointer",
     "Potential uninitialized storage pointer — may corrupt arbitrary storage slots."),
    # public functions that shadow parent (heuristic keyword)
    (r"function\s+\w+\s*\([^)]*\)\s+public\s+(?!override)", MEDIUM, "Unguarded Public Function",
     "Public function without access modifier — verify it should be externally callable."),
    # reentrancy: .call before state update (heuristic — external call then assignment)
    (r"\.call\b.*\{[\s\S]{0,200}=\s*(?:true|false|\d+)", CRITICAL, "Potential Reentrancy",
     "External call appears before state update — classic reentrancy vector."),
    # integer arithmetic without SafeMath (heuristic for Solidity < 0.8)
    (r"(?<!\w)[\w]+\s*[\+\-\*]\s*[\w]+\s*;", HIGH, "Arithmetic Without SafeMath",
     "Arithmetic without SafeMath — verify Solidity version; < 0.8.0 has no built-in overflow protection."),
    # ERC20 approve race condition
    (r"\bapprove\s*\(",              MEDIUM,   "ERC20 Approve Race Condition",
     "approve() without increaseAllowance — vulnerable to front-running double-spend."),
]


# ---------------------------------------------------------------------------
# Main platform class
# ---------------------------------------------------------------------------

class BlockchainPlatform:
    """Smart contract vulnerability scanner for bug bounty programmes."""

    PLATFORM = "blockchain"

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def run_recon(self, target: str, opts: dict) -> dict:
        """
        Perform full smart-contract recon on *target*.

        *target* is one of:
          - An Ethereum contract address (0x...)
          - A path to a single .sol file
          - A path to a directory containing .sol files

        Returns a recon dict consumed by build_briefing().
        """
        section(f"[0/10] Blockchain recon — target setup ({target})")

        recon: dict[str, Any] = {
            "target":              target,
            "source_files":        [],
            "slither_findings":    [],
            "mythril_findings":    [],
            "pattern_findings":    [],
            "abi_issues":          [],
            "version_issues":      [],
            "proxy_findings":      [],
            "signature_findings":  [],
            "defi_findings":       [],
            "access_dos_findings": [],
            "erc_findings":        [],
            "all_findings":        [],
        }

        # ── [0/10] Target setup ─────────────────────────────────────────
        work_dir = self._resolve_target(target, opts, recon)
        if not work_dir:
            log("No source available — analysis limited to address-level info.", level="warn")
            return recon

        sol_files = _collect_sol_files(work_dir)
        recon["source_files"] = sol_files
        log(f"Found {len(sol_files)} Solidity file(s) to analyse.", level="ok")

        # ── [1/10] Slither ──────────────────────────────────────────────
        section("[1/10] Static analysis — Slither")
        recon["slither_findings"] = self._run_slither(work_dir)

        # ── [2/10] Mythril ──────────────────────────────────────────────
        section("[2/10] Static analysis — Mythril")
        recon["mythril_findings"] = self._run_mythril(sol_files)

        # ── [3/10] Manual pattern grep ──────────────────────────────────
        section("[3/10] Manual pattern grep")
        recon["pattern_findings"] = self._grep_patterns(sol_files)

        # ── [4/10] ABI & function analysis ─────────────────────────────
        section("[4/10] ABI & function analysis")
        recon["abi_issues"] = self._analyse_abi(sol_files)

        # ── [5/10] Known vulnerability patterns ────────────────────────
        section("[5/10] Version & known vulnerability checks")
        recon["version_issues"] = self._check_version_issues(sol_files)

        # ── [6/10] Proxy upgrade mechanisms ────────────────────────────
        section("[6/10] Proxy pattern & upgrade mechanism vulnerabilities")
        recon["proxy_findings"] = self._step6_proxy_upgrade(sol_files)

        # ── [7/10] Signature & replay vulnerabilities ───────────────────
        section("[7/10] Signature & replay vulnerabilities")
        recon["signature_findings"] = self._step7_signature_replay(sol_files)

        # ── [8/10] DeFi economic attack vectors ────────────────────────
        section("[8/10] DeFi-specific economic attack vectors")
        recon["defi_findings"] = self._step8_defi_economics(sol_files)

        # ── [9/10] Access control & DoS patterns ───────────────────────
        section("[9/10] Access control & DoS patterns")
        recon["access_dos_findings"] = self._step9_access_control_dos(sol_files)

        # ── [10/10] ERC standard compliance ────────────────────────────
        section("[10/10] ERC standard compliance & edge cases")
        recon["erc_findings"] = self._step10_erc_standards(sol_files)

        # ── Aggregate all findings ──────────────────────────────────────
        all_findings: list[dict] = []
        for key in (
            "slither_findings", "mythril_findings", "pattern_findings",
            "abi_issues", "version_issues", "proxy_findings",
            "signature_findings", "defi_findings", "access_dos_findings",
            "erc_findings",
        ):
            all_findings.extend(recon[key])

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

    def _resolve_target(self, target: str, opts: dict, recon: dict) -> str:
        """
        Return a local directory containing .sol files.
        Downloads source from Etherscan if *target* is an address.
        Returns empty string if source cannot be obtained.
        """
        if _is_address(target):
            return self._fetch_etherscan(target, opts, recon)

        # Local file or directory
        if not os.path.exists(target):
            log(f"Target path does not exist: {target}", level="error")
            return ""

        if os.path.isfile(target):
            # Return the parent directory so slither can run on it
            return os.path.dirname(os.path.abspath(target)) or "."

        return os.path.abspath(target)

    def _fetch_etherscan(self, addr: str, opts: dict, recon: dict) -> str:
        """
        Attempt to download verified source from Etherscan.
        Saves .sol files into a temp directory and returns that path.
        """
        api_key = (
            opts.get("etherscan_key")
            or os.environ.get("ETHERSCAN_API_KEY", "")
        )
        if not api_key:
            log("No ETHERSCAN_API_KEY — cannot fetch on-chain source.", level="warn")
            return ""

        import urllib.request  # stdlib — no external deps needed
        url = (
            f"https://api.etherscan.io/api"
            f"?module=contract&action=getsourcecode"
            f"&address={addr}&apikey={api_key}"
        )
        log(f"Fetching source from Etherscan for {addr} …")
        try:
            with urllib.request.urlopen(url, timeout=20) as resp:  # noqa: S310
                data = json.loads(resp.read().decode())
        except Exception as exc:
            log(f"Etherscan request failed: {exc}", level="error")
            return ""

        results = data.get("result", [])
        if not results or results[0].get("SourceCode", "") in ("", "0"):
            log("Contract source not verified on Etherscan.", level="warn")
            return ""

        tmp_dir = tempfile.mkdtemp(prefix="hunter_sol_")
        raw_source = results[0]["SourceCode"]

        # Etherscan may return a JSON object wrapped in {{ }}
        if raw_source.startswith("{{"):
            raw_source = raw_source[1:-1]  # unwrap one layer

        try:
            multi = json.loads(raw_source)
            sources = multi.get("sources", {})
            for fname, content_dict in sources.items():
                # Sanitise the path so it stays inside tmp_dir
                safe_name = os.path.basename(fname.replace("\\", "/"))
                fpath = os.path.join(tmp_dir, safe_name)
                with open(fpath, "w", encoding="utf-8") as fh:
                    fh.write(content_dict.get("content", ""))
        except json.JSONDecodeError:
            # Single-file source
            contract_name = results[0].get("ContractName", "contract") or "contract"
            fpath = os.path.join(tmp_dir, f"{contract_name}.sol")
            with open(fpath, "w", encoding="utf-8") as fh:
                fh.write(raw_source)

        log(f"Source saved to {tmp_dir}", level="ok")
        return tmp_dir

    # -- [1/10] Slither -------------------------------------------------------

    def _run_slither(self, work_dir: str) -> list[dict]:
        if not _cmd_exists("slither"):
            log("slither not found — skipping.", level="warn")
            return []

        out_file = os.path.join(tempfile.gettempdir(), "hunter_slither.json")
        cmd = f'slither "{work_dir}" --json "{out_file}" 2>/dev/null'
        log(f"Running: {cmd}")
        _run(cmd, timeout=300)

        if not os.path.isfile(out_file):
            log("Slither produced no output.", level="warn")
            return []

        raw = _read_file(out_file)
        if not raw:
            return []

        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
            log("Slither JSON output malformed.", level="warn")
            return []

        findings: list[dict] = []
        # Slither JSON schema: {"results": {"detectors": [...]}}
        detectors = (
            data.get("results", {}).get("detectors", [])
            if isinstance(data, dict) else []
        )

        # Categories that map to HIGH or CRITICAL
        critical_checks = {
            "reentrancy-eth", "reentrancy-no-eth",
            "controlled-delegatecall", "delegatecall-loop",
            "suicidal", "arbitrary-send",
        }
        high_checks = {
            "tx-origin", "unchecked-lowlevel", "unchecked-send",
            "integer-overflow", "uninitialized-storage", "shadowing-abstract",
            "access-control", "incorrect-equality",
        }
        medium_checks = {
            "timestamp", "block-other-parameters",
            "shadowing-state", "shadowing-local",
            "events-maths", "events-access-control",
        }
        low_checks = {
            "pragma", "solc-version", "locked-ether",
            "boolean-equality",
        }

        for det in detectors:
            check = det.get("check", "")
            impact = det.get("impact", "Low").upper()
            confidence = det.get("confidence", "Low").upper()
            description = det.get("description", "").strip()

            # Map slither impact to our severity
            if check in critical_checks or impact == "HIGH" and confidence in ("HIGH", "MEDIUM"):
                sev = CRITICAL if check in critical_checks else HIGH
            elif impact == "HIGH":
                sev = HIGH
            elif impact == "MEDIUM":
                sev = MEDIUM
            elif check in low_checks or impact == "LOW":
                sev = LOW
            elif check in high_checks:
                sev = HIGH
            elif check in medium_checks:
                sev = MEDIUM
            else:
                sev = INFO

            # Collect affected source locations
            elements = det.get("elements", [])
            locs = []
            for el in elements[:3]:
                src_map = el.get("source_mapping", {})
                fname = src_map.get("filename_relative", "")
                lines = src_map.get("lines", [])
                if fname:
                    locs.append(f"{fname}:{lines[0]}" if lines else fname)

            location = ", ".join(locs) if locs else work_dir
            findings.append(_finding(sev, f"Slither:{check}", description[:400], location))

        log(f"Slither: {len(findings)} finding(s).", level="ok")
        return findings

    # -- [2/10] Mythril -------------------------------------------------------

    def _run_mythril(self, sol_files: list[str]) -> list[dict]:
        if not _cmd_exists("myth"):
            log("mythril (myth) not found — skipping.", level="warn")
            return []

        findings: list[dict] = []
        for sol_file in sol_files[:5]:  # cap at 5 files to avoid timeout
            out_file = os.path.join(
                tempfile.gettempdir(),
                f"hunter_myth_{slugify(sol_file)}.json",
            )
            cmd = f'myth analyze "{sol_file}" -o json 2>/dev/null'
            log(f"Running mythril on {sol_file} …")
            raw = _run(cmd, timeout=600)

            # Mythril writes JSON to stdout
            if not raw:
                continue

            try:
                data = json.loads(raw)
            except json.JSONDecodeError:
                # Try file output fallback
                data = {}

            issues = data.get("issues", []) if isinstance(data, dict) else []
            for issue in issues:
                sev_str = issue.get("severity", "Low").capitalize()
                sev_map = {"High": HIGH, "Medium": MEDIUM, "Low": LOW}
                sev = sev_map.get(sev_str, MEDIUM)

                title   = issue.get("title", "Unknown")
                desc    = issue.get("description", "")
                lineno  = issue.get("lineno", "?")
                location = f"{os.path.basename(sol_file)}:{lineno}"

                # Upgrade severity for known critical issue types
                if any(kw in title.lower() for kw in
                       ("integer overflow", "reentrancy", "delegatecall",
                        "arbitrary write", "unprotected ether")):
                    sev = HIGH

                findings.append(_finding(sev, f"Mythril:{title}", desc[:400], location))

        log(f"Mythril: {len(findings)} finding(s).", level="ok")
        return findings

    # -- [3/10] Pattern grep --------------------------------------------------

    def _grep_patterns(self, sol_files: list[str]) -> list[dict]:
        findings: list[dict] = []
        for sol_file in sol_files:
            source = _read_file(sol_file)
            if not source:
                continue

            # Detect Solidity version for context
            version = self._parse_pragma_version(source)

            for (pattern, sev, category, detail) in GREP_PATTERNS:
                # Skip SafeMath check for Solidity >= 0.8.0
                if category == "Arithmetic Without SafeMath" and version and version >= (0, 8, 0):
                    continue

                matches = list(re.finditer(pattern, source, re.MULTILINE | re.DOTALL))
                for m in matches[:3]:  # cap at 3 matches per pattern per file
                    lineno = source[:m.start()].count("\n") + 1
                    snippet = m.group(0)[:80].replace("\n", " ")
                    findings.append(
                        _finding(
                            sev,
                            category,
                            f"{detail}  Snippet: `{snippet}`",
                            f"{os.path.basename(sol_file)}:{lineno}",
                        )
                    )

        log(f"Pattern grep: {len(findings)} match(es).", level="ok")
        return findings

    # -- [4/10] ABI / function analysis ---------------------------------------

    def _analyse_abi(self, sol_files: list[str]) -> list[dict]:
        issues: list[dict] = []
        for sol_file in sol_files:
            source = _read_file(sol_file)
            if not source:
                continue

            fname_base = os.path.basename(sol_file)

            # Find all function declarations
            fn_pattern = re.compile(
                r"function\s+(\w+)\s*\(([^)]*)\)\s*"
                r"(public|external|internal|private)?"
                r"([^{;]*)",
                re.MULTILINE,
            )
            for m in fn_pattern.finditer(source):
                fn_name   = m.group(1)
                visibility = m.group(3) or ""
                modifiers  = m.group(4) or ""
                lineno    = source[:m.start()].count("\n") + 1
                location  = f"{fname_base}:{lineno}"

                if visibility not in ("public", "external"):
                    continue

                has_access_ctrl = any(kw in modifiers for kw in (
                    "onlyOwner", "onlyAdmin", "onlyRole", "requiresAuth",
                    "require(msg.sender", "require(_msgSender",
                ))
                has_payable = "payable" in modifiers

                if has_payable and not has_access_ctrl:
                    issues.append(_finding(
                        HIGH,
                        "Unprotected Payable Function",
                        f"Function `{fn_name}` is payable with no access control — "
                        f"anyone can send ETH and trigger logic.",
                        location,
                    ))
                elif not has_access_ctrl:
                    issues.append(_finding(
                        LOW,
                        "Public Function Without Access Control",
                        f"Function `{fn_name}` is public/external with no apparent "
                        f"access control — verify this is intentional.",
                        location,
                    ))

            # Fallback function with logic
            fallback_pattern = re.compile(
                r"(fallback|receive)\s*\(\s*\)\s*"
                r"(external|public)?\s*payable\s*\{([^}]+)\}",
                re.MULTILINE | re.DOTALL,
            )
            for m in fallback_pattern.finditer(source):
                body = m.group(3).strip()
                if len(body) > 5:  # non-empty body
                    lineno = source[:m.start()].count("\n") + 1
                    issues.append(_finding(
                        MEDIUM,
                        "Payable Fallback With Logic",
                        "Fallback/receive function has logic — review for reentrancy "
                        "and unexpected ETH handling.",
                        f"{fname_base}:{lineno}",
                    ))

        log(f"ABI analysis: {len(issues)} issue(s).", level="ok")
        return issues

    # -- [5/10] Version / known vuln checks -----------------------------------

    def _check_version_issues(self, sol_files: list[str]) -> list[dict]:
        issues: list[dict] = []
        for sol_file in sol_files:
            source = _read_file(sol_file)
            if not source:
                continue

            fname_base = os.path.basename(sol_file)
            version    = self._parse_pragma_version(source)

            if version is None:
                issues.append(_finding(
                    LOW,
                    "Missing Pragma",
                    "No Solidity version pragma found in file.",
                    fname_base,
                ))
                continue

            # Constructor name bug: Solidity < 0.4.22
            if version < (0, 4, 22):
                issues.append(_finding(
                    HIGH,
                    "Constructor Name Bug",
                    f"Solidity {'.'.join(map(str, version))} < 0.4.22 — "
                    "constructor matched by function name, not 'constructor' keyword. "
                    "Typos in function name create a public callable 'constructor'.",
                    fname_base,
                ))

            # Inheritance shadowing: Solidity < 0.6.0
            if version < (0, 6, 0):
                issues.append(_finding(
                    MEDIUM,
                    "Shadowing in Inheritance",
                    f"Solidity {'.'.join(map(str, version))} < 0.6.0 — "
                    "state variable shadowing in inheritance hierarchies allowed.",
                    fname_base,
                ))

            # Integer overflow: Solidity < 0.8.0
            if version < (0, 8, 0):
                issues.append(_finding(
                    HIGH,
                    "Integer Overflow (No Built-in Protection)",
                    f"Solidity {'.'.join(map(str, version))} < 0.8.0 — "
                    "arithmetic does not revert on overflow. "
                    "Verify SafeMath is used for all arithmetic.",
                    fname_base,
                ))

            # Flash loan attack vector heuristic
            if re.search(r"\bloan\b|\bflash\b|\bbalanceBefore\b", source, re.IGNORECASE):
                issues.append(_finding(
                    MEDIUM,
                    "Flash Loan Attack Vector",
                    "Code mentions loan/flash/balanceBefore — verify single-tx price "
                    "manipulation is mitigated (e.g., TWAP oracles, ReentrancyGuard).",
                    fname_base,
                ))

            # On-chain oracle manipulation
            if re.search(
                r"\bgetReserves\b|\bgetPrice\b|\bspot\s*price\b|\btoken0\(\)",
                source, re.IGNORECASE,
            ):
                issues.append(_finding(
                    MEDIUM,
                    "Oracle Manipulation Risk",
                    "On-chain spot prices used as price oracle — vulnerable to "
                    "flash loan manipulation. Use time-weighted average pricing (TWAP).",
                    fname_base,
                ))

        log(f"Version/vuln checks: {len(issues)} issue(s).", level="ok")
        return issues

    # -- [6/10] Proxy upgrade mechanism vulnerabilities -----------------------

    def _step6_proxy_upgrade(self, sol_files: list[str]) -> list[dict]:
        """Proxy pattern and upgrade mechanism vulnerabilities."""
        issues: list[dict] = []

        # Collect all source content for cross-file analysis
        all_sources: list[tuple[str, str]] = []
        for sol_file in sol_files:
            source = _read_file(sol_file)
            if source:
                all_sources.append((os.path.basename(sol_file), source))

        for fname_base, source in all_sources:
            # Only analyse files that reference proxy/upgrade patterns
            proxy_keywords = (
                "delegatecall", "upgradeable", "Proxy", "TransparentUpgradeableProxy",
                "UUPSUpgradeable", "ERC1967Proxy",
            )
            if not any(kw in source for kw in proxy_keywords):
                continue

            # Storage collision: same slot used for different variables
            # Heuristic: look for assembly slot assignments near proxy keywords
            slot_matches = re.findall(
                r"sstore\s*\(\s*(0x[0-9a-fA-F]+)",
                source,
            )
            if len(set(slot_matches)) < len(slot_matches):
                issues.append(_finding(
                    CRITICAL,
                    "Proxy: Storage Slot Collision",
                    "Duplicate storage slot assignments detected in proxy/implementation — "
                    "proxy and implementation may share slots causing storage corruption.",
                    fname_base,
                ))

            # Uninitialized proxy: initialize() callable again
            if re.search(r"function\s+initialize\s*\(", source):
                has_initializer_guard = bool(re.search(
                    r"(initializer|onlyInitializing|_initialized|Initializable)",
                    source,
                ))
                if not has_initializer_guard:
                    issues.append(_finding(
                        CRITICAL,
                        "Proxy: Uninitialized Implementation",
                        "initialize() function found without `initializer` modifier or "
                        "`_initialized` guard — implementation can be re-initialized by anyone.",
                        fname_base,
                    ))

            # UUPS upgradeTo authorization check
            if "UUPSUpgradeable" in source or re.search(r"function\s+upgradeTo\s*\(", source):
                upgrade_fn = re.search(
                    r"function\s+upgradeTo\s*\([^)]*\)[^{]*\{([^}]{0,300})\}",
                    source,
                    re.DOTALL,
                )
                if upgrade_fn:
                    fn_body = upgrade_fn.group(1)
                    has_auth = bool(re.search(
                        r"(onlyOwner|onlyAdmin|onlyRole|_checkOwner|requiresAuth|msg\.sender\s*==)",
                        fn_body,
                    ))
                    if not has_auth:
                        issues.append(_finding(
                            CRITICAL,
                            "UUPS: Unprotected upgradeTo()",
                            "upgradeTo() has no access control — any caller can upgrade the "
                            "implementation contract to arbitrary malicious code.",
                            fname_base,
                        ))

            # Transparent proxy admin collision check
            if "TransparentUpgradeableProxy" in source:
                # The admin slot 0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103
                if re.search(r"0xb53127", source):
                    issues.append(_finding(
                        HIGH,
                        "Proxy: Admin Slot Collision Risk",
                        "TransparentUpgradeableProxy admin slot (0xb53127...) detected — "
                        "verify implementation storage layout does not use this slot.",
                        fname_base,
                    ))

            # Beacon proxy ownership
            if "UpgradeableBeacon" in source:
                beacon_owner_check = bool(re.search(
                    r"(onlyOwner|transferOwnership|owner\s*\(\s*\))",
                    source,
                ))
                if not beacon_owner_check:
                    issues.append(_finding(
                        HIGH,
                        "Proxy: Beacon Ownership Unverified",
                        "UpgradeableBeacon used but no ownership transfer or access control "
                        "found — verify beacon ownership is properly restricted.",
                        fname_base,
                    ))

            # Self-destruct in implementation
            if re.search(r"\b(selfdestruct|suicide)\s*\(", source) and (
                "delegatecall" in source or "upgradeable" in source.lower()
            ):
                issues.append(_finding(
                    CRITICAL,
                    "Proxy: selfdestruct in Implementation",
                    "selfdestruct found in upgradeable/proxy implementation — calling it "
                    "destroys the logic contract while the proxy shell remains, permanently "
                    "bricking the protocol.",
                    fname_base,
                ))

        log(f"Proxy/upgrade checks: {len(issues)} issue(s).", level="ok")
        return issues

    # -- [7/10] Signature and replay vulnerabilities --------------------------

    def _step7_signature_replay(self, sol_files: list[str]) -> list[dict]:
        """Signature and replay vulnerabilities."""
        issues: list[dict] = []

        for sol_file in sol_files:
            source = _read_file(sol_file)
            if not source:
                continue
            fname_base = os.path.basename(sol_file)

            # ecrecover without nonce
            ecrecover_matches = list(re.finditer(r"\becrecover\s*\(", source))
            for m in ecrecover_matches:
                # Scan surrounding context (~500 chars) for nonce usage
                ctx_start = max(0, m.start() - 200)
                ctx_end   = min(len(source), m.end() + 300)
                ctx = source[ctx_start:ctx_end]
                has_nonce = bool(re.search(r"\bnonce\b", ctx, re.IGNORECASE))
                if not has_nonce:
                    lineno = source[:m.start()].count("\n") + 1
                    issues.append(_finding(
                        CRITICAL,
                        "Signature Replay: Missing Nonce",
                        "ecrecover() called without apparent nonce in signed data — "
                        "attacker can replay the same signature across multiple transactions.",
                        f"{fname_base}:{lineno}",
                    ))

            # Missing chainId in EIP-712 domain separator
            if re.search(r"\becrecover\b|DOMAIN_SEPARATOR|domainSeparator", source):
                has_chain_id = bool(re.search(r"\bchainId\b|\bblock\.chainid\b", source, re.IGNORECASE))
                if not has_chain_id:
                    issues.append(_finding(
                        HIGH,
                        "Signature Replay: Missing chainId",
                        "Signature scheme found but chainId not included in signed message — "
                        "signatures can be replayed across different chains.",
                        fname_base,
                    ))

            # Weak nonce: block.number or block.timestamp used as nonce
            if re.search(r"\becrecover\b", source):
                weak_nonce = re.search(
                    r"(block\.number|block\.timestamp)\s*(?:[,\)])",
                    source,
                )
                if weak_nonce:
                    lineno = source[:weak_nonce.start()].count("\n") + 1
                    issues.append(_finding(
                        HIGH,
                        "Signature Replay: Weak Nonce (block number/timestamp)",
                        "block.number or block.timestamp used as nonce — predictable and "
                        "manipulable by miners, does not prevent replay.",
                        f"{fname_base}:{lineno}",
                    ))

            # EIP-712 DOMAIN_SEPARATOR completeness
            domain_sep_match = re.search(
                r"DOMAIN_SEPARATOR|keccak256\s*\(\s*abi\.encode\s*\(\s*[^)]*EIP712",
                source,
            )
            if domain_sep_match:
                domain_ctx_start = domain_sep_match.start()
                domain_ctx = source[domain_ctx_start:domain_ctx_start + 600]
                missing_fields = []
                for field in ("chainId", "verifyingContract", "name", "version"):
                    if field not in domain_ctx:
                        missing_fields.append(field)
                if missing_fields:
                    issues.append(_finding(
                        MEDIUM,
                        "EIP-712: Incomplete DOMAIN_SEPARATOR",
                        f"DOMAIN_SEPARATOR missing field(s): {', '.join(missing_fields)} — "
                        "incomplete domain separator reduces replay protection.",
                        fname_base,
                    ))

            # ERC-2612 permit() deadline and nonce
            permit_match = re.search(r"function\s+permit\s*\(", source)
            if permit_match:
                permit_start = permit_match.start()
                permit_body_match = re.search(r"\{", source[permit_start:])
                if permit_body_match:
                    body_start = permit_start + permit_body_match.start()
                    permit_body = source[body_start:body_start + 500]
                    if "deadline" not in permit_body:
                        issues.append(_finding(
                            MEDIUM,
                            "ERC-2612 permit(): Missing Deadline Validation",
                            "permit() function found without deadline check — "
                            "signatures never expire, enabling delayed replay.",
                            fname_base,
                        ))
                    if not re.search(r"nonce\s*\+\+|nonces\[", permit_body):
                        issues.append(_finding(
                            MEDIUM,
                            "ERC-2612 permit(): Nonce Not Incremented",
                            "permit() function found without nonce increment — "
                            "same permit signature can be reused multiple times.",
                            fname_base,
                        ))

            # Meta-transaction relay: check for nonce in forwarder/relayer patterns
            if re.search(r"(executeMetaTransaction|executeForward|relay\s*\()", source):
                if not re.search(r"\bnonce\b", source, re.IGNORECASE):
                    issues.append(_finding(
                        MEDIUM,
                        "Meta-Transaction: Missing Nonce",
                        "Meta-transaction relay pattern found without nonce — "
                        "relayed transactions can be replayed by any observer.",
                        fname_base,
                    ))

        log(f"Signature/replay checks: {len(issues)} issue(s).", level="ok")
        return issues

    # -- [8/10] DeFi economic attack vectors ----------------------------------

    def _step8_defi_economics(self, sol_files: list[str]) -> list[dict]:
        """DeFi-specific economic attack vectors."""
        issues: list[dict] = []

        for sol_file in sol_files:
            source = _read_file(sol_file)
            if not source:
                continue
            fname_base = os.path.basename(sol_file)

            # Flash loan: balanceOf(address(this)) used as oracle in same function
            balance_oracle = re.finditer(
                r"balanceOf\s*\(\s*address\s*\(\s*this\s*\)\s*\)",
                source,
            )
            for m in balance_oracle:
                # Check if this appears near price/oracle-related logic
                ctx = source[max(0, m.start()-100):m.end()+200]
                if re.search(r"(price|oracle|rate|reserve|swap|amount)", ctx, re.IGNORECASE):
                    lineno = source[:m.start()].count("\n") + 1
                    issues.append(_finding(
                        CRITICAL,
                        "Flash Loan: balanceOf Used as Price Oracle",
                        "balanceOf(address(this)) used as price signal near price/swap logic — "
                        "flash loan can inflate balance in the same block to manipulate price.",
                        f"{fname_base}:{lineno}",
                    ))

            # AMM spot price oracle (no TWAP)
            spot_price_patterns = [
                r"getReserves\s*\(\s*\)",
                r"getAmountsOut\s*\(",
                r"token0\s*\(\s*\).*token1\s*\(\s*\)",
                r"reserve0\s*[/*].*reserve1",
            ]
            for pattern in spot_price_patterns:
                m = re.search(pattern, source)
                if m:
                    # Check if TWAP is absent
                    has_twap = bool(re.search(r"(twap|TWAP|observe\s*\(|consult\s*\()", source))
                    if not has_twap:
                        lineno = source[:m.start()].count("\n") + 1
                        issues.append(_finding(
                            CRITICAL,
                            "AMM: Spot Price Oracle (No TWAP)",
                            "Uniswap/SushiSwap spot price used directly as oracle without TWAP — "
                            "flash loan can manipulate spot price in a single block.",
                            f"{fname_base}:{lineno}",
                        ))
                        break

            # Sandwich attack surface: slippage tolerance
            if re.search(r"(minAmountOut|amountOutMin|minOut|_minOut)", source):
                # Check if user-supplied minAmountOut is validated > 0
                if not re.search(r"(minAmountOut|amountOutMin|minOut)\s*>\s*0", source):
                    issues.append(_finding(
                        HIGH,
                        "Sandwich Attack: Zero minAmountOut Allowed",
                        "Slippage parameter (minAmountOut/amountOutMin) found but no check "
                        "that it is > 0 — users can set 0, enabling maximal sandwich attacks.",
                        fname_base,
                    ))

            # Governance attack: flash loan borrow for vote
            if re.search(r"(governance|Governance|propose\s*\(|castVote\s*\()", source):
                has_timelock = bool(re.search(r"(TimeLock|timelock|delay\s*[=>])", source))
                if not has_timelock:
                    issues.append(_finding(
                        CRITICAL,
                        "Governance: No Time-Lock (Flash Loan Vote)",
                        "Governance functions found without time-lock — governance token can be "
                        "flash-loaned to propose and vote in the same block.",
                        fname_base,
                    ))

            # Time-lock bypass via emergency functions
            emergency_bypass = re.search(
                r"function\s+(emergency|pause|guardian)\w*\s*\([^)]*\)[^{]*\{",
                source,
                re.IGNORECASE,
            )
            if emergency_bypass and re.search(r"(TimeLock|timelock|delay)", source):
                fn_body_start = source.find("{", emergency_bypass.start())
                fn_body = source[fn_body_start:fn_body_start + 300]
                if not re.search(r"(delay|TimeLock|timelock)", fn_body):
                    lineno = source[:emergency_bypass.start()].count("\n") + 1
                    issues.append(_finding(
                        HIGH,
                        "Time-Lock Bypass via Emergency Function",
                        "Emergency/guardian function can execute without the protocol's "
                        "time-lock delay — admin can bypass governance controls instantly.",
                        f"{fname_base}:{lineno}",
                    ))

            # MEV front-running: blockhash-only randomness
            if re.search(r"\bblockhash\s*\(", source) and not re.search(
                r"(commit.*reveal|VRF|chainlink)", source, re.IGNORECASE
            ):
                issues.append(_finding(
                    HIGH,
                    "MEV: blockhash-Only Randomness",
                    "blockhash used for randomness without commit-reveal scheme or VRF — "
                    "miners/validators can selectively withhold blocks to manipulate outcome.",
                    fname_base,
                ))

            # Liquidity pool griefing: donation attack on invariant
            if re.search(r"(balanceOf\s*\(\s*address\s*\(\s*this|reserve[01]\b)", source):
                if not re.search(r"(sync\s*\(\s*\)|skim\s*\(\s*\))", source):
                    issues.append(_finding(
                        MEDIUM,
                        "AMM: Donation Attack on Invariant",
                        "Pool uses balance/reserves without sync()/skim() — direct token "
                        "donation can manipulate pool invariant and cause accounting errors.",
                        fname_base,
                    ))

            # Interest rate oracle manipulation in lending protocols
            if re.search(r"(interestRate|borrowRate|supplyRate|utilizationRate)", source):
                if re.search(r"(getReserves|balanceOf.*address.*this)", source):
                    issues.append(_finding(
                        HIGH,
                        "Lending: Interest Rate Oracle Manipulable",
                        "Interest rate depends on on-chain balance/reserves — can be "
                        "manipulated in a single block via flash loan to distort rate.",
                        fname_base,
                    ))

        log(f"DeFi economics checks: {len(issues)} issue(s).", level="ok")
        return issues

    # -- [9/10] Access control + DoS patterns ---------------------------------

    def _step9_access_control_dos(self, sol_files: list[str]) -> list[dict]:
        """Access control and DoS vulnerability patterns."""
        issues: list[dict] = []

        for sol_file in sol_files:
            source = _read_file(sol_file)
            if not source:
                continue
            fname_base = os.path.basename(sol_file)

            # Centralization: single EOA onlyOwner on critical functions
            critical_fn_patterns = [
                r"function\s+withdraw\s*\(",
                r"function\s+pause\s*\(",
                r"function\s+upgrade\s*\(",
                r"function\s+setOwner\s*\(",
                r"function\s+drain\s*\(",
            ]
            owner_controlled = []
            for pattern in critical_fn_patterns:
                m = re.search(pattern, source)
                if m:
                    ctx = source[m.start():m.start() + 200]
                    if re.search(r"onlyOwner", ctx):
                        fn_name = re.search(r"function\s+(\w+)", ctx)
                        if fn_name:
                            owner_controlled.append(fn_name.group(1))

            # Check if Ownable (single EOA) rather than multisig/role-based
            if owner_controlled and not re.search(
                r"(AccessControl|hasRole|grantRole|Timelock|multisig)", source, re.IGNORECASE
            ):
                issues.append(_finding(
                    HIGH,
                    "Centralization Risk: Single Owner Controls Critical Functions",
                    f"Functions {owner_controlled} are gated by onlyOwner with no "
                    "multi-sig or role-based access — private key compromise = total loss.",
                    fname_base,
                ))

            # Missing access control on state-changing public/external functions
            dangerous_state_fns = re.finditer(
                r"function\s+(\w+)\s*\([^)]*\)\s*(public|external)\s*(?:override\s*)?(\{)",
                source,
            )
            for m in dangerous_state_fns:
                fn_name = m.group(1)
                # Skip view/pure functions — they don't change state
                pre_brace = source[m.start():m.start(3)]
                if re.search(r"\b(view|pure|constant)\b", pre_brace):
                    continue
                # Check for access control modifier
                if not re.search(
                    r"(onlyOwner|onlyAdmin|onlyRole|requiresAuth|whenNotPaused|require\s*\(\s*msg\.sender)",
                    pre_brace,
                ):
                    # Only flag functions with suspicious names (high-value targets)
                    if re.search(
                        r"(mint|burn|withdraw|transfer|upgrade|set|update|admin|owner|pause|sweep)",
                        fn_name, re.IGNORECASE,
                    ):
                        lineno = source[:m.start()].count("\n") + 1
                        issues.append(_finding(
                            CRITICAL,
                            "Missing Access Control on Critical Function",
                            f"Function `{fn_name}` is public/external with no access control "
                            "modifier — anyone can call this state-changing function.",
                            f"{fname_base}:{lineno}",
                        ))

            # Renounced ownership with onlyOwner functions still present
            if re.search(r"renounceOwnership\s*\(\s*\)", source) and re.search(
                r"onlyOwner", source
            ):
                issues.append(_finding(
                    HIGH,
                    "Renounced Ownership: Protocol Lockout Risk",
                    "renounceOwnership() present alongside onlyOwner functions — if ownership "
                    "is renounced, all onlyOwner functions become permanently uncallable, "
                    "potentially locking the protocol forever.",
                    fname_base,
                ))

            # Gas griefing: ignored external call failure in loops
            gas_griefing = re.finditer(
                r"address\s*\([^)]+\)\.call\s*\{[^}]*gas\s*:",
                source,
            )
            for m in gas_griefing:
                ctx = source[m.start():m.start() + 200]
                # Check if inside a loop
                pre_ctx = source[max(0, m.start()-300):m.start()]
                if re.search(r"\bfor\s*\(|\bwhile\s*\(", pre_ctx):
                    lineno = source[:m.start()].count("\n") + 1
                    issues.append(_finding(
                        MEDIUM,
                        "Gas Griefing: External Call in Loop",
                        "address.call{gas:...}() inside loop — failed external calls can "
                        "consume attacker-chosen gas, griefing legitimate callers.",
                        f"{fname_base}:{lineno}",
                    ))

            # Unbounded loops: array.length in for loop where array grows
            unbounded = re.finditer(
                r"for\s*\(\s*uint\s+\w+\s*=\s*0\s*;\s*\w+\s*<\s*(\w+)\.length\s*;",
                source,
            )
            for m in unbounded:
                array_name = m.group(1)
                # Check if this array can grow (push without bound)
                if re.search(rf"{re.escape(array_name)}\.push\s*\(", source):
                    lineno = source[:m.start()].count("\n") + 1
                    issues.append(_finding(
                        MEDIUM,
                        "DoS: Unbounded Loop Over User-Growable Array",
                        f"Loop iterates over `{array_name}.length` but `{array_name}.push()` "
                        "exists — attacker can grow array until iteration hits gas limit.",
                        f"{fname_base}:{lineno}",
                    ))
                elif re.search(r"msg\.sender|_user|_addr", source[m.start()-100:m.start()]):
                    lineno = source[:m.start()].count("\n") + 1
                    issues.append(_finding(
                        HIGH,
                        "DoS: Unbounded Loop with User-Controlled Array Length",
                        f"Loop over `{array_name}.length` where length may be user-controlled — "
                        "block gas limit DoS possible.",
                        f"{fname_base}:{lineno}",
                    ))

            # Return bomb: delegatecall to untrusted contract
            delegatecall_m = re.search(r"\.delegatecall\s*\(", source)
            if delegatecall_m:
                ctx = source[max(0, delegatecall_m.start()-200):delegatecall_m.start()]
                if not re.search(r"(implementation|_impl|logic)", ctx, re.IGNORECASE):
                    lineno = source[:delegatecall_m.start()].count("\n") + 1
                    issues.append(_finding(
                        MEDIUM,
                        "Return Bomb: delegatecall to Potentially Untrusted Contract",
                        "delegatecall to address that may not be a trusted implementation — "
                        "untrusted callee can return massive data causing out-of-gas in caller.",
                        f"{fname_base}:{lineno}",
                    ))

            # Pausable without unpause capability
            if re.search(r"function\s+pause\s*\(", source):
                has_unpause = bool(re.search(r"function\s+unpause\s*\(", source))
                if not has_unpause:
                    issues.append(_finding(
                        HIGH,
                        "Pausable: No Unpause Function",
                        "Contract has pause() but no unpause() — protocol can be paused "
                        "permanently with no recovery mechanism.",
                        fname_base,
                    ))
                else:
                    # Check if unpause is gated by the contract itself (self-referential lock)
                    unpause_m = re.search(
                        r"function\s+unpause\s*\([^)]*\)[^{]*\{([^}]{0,200})\}",
                        source,
                        re.DOTALL,
                    )
                    if unpause_m and "address(this)" in unpause_m.group(1):
                        issues.append(_finding(
                            HIGH,
                            "Pausable: Unpause Requires Contract Self-Call",
                            "unpause() requires address(this) to call it — if paused, the "
                            "contract cannot unpause itself, creating a permanent lock.",
                            fname_base,
                        ))

        log(f"Access control/DoS checks: {len(issues)} issue(s).", level="ok")
        return issues

    # -- [10/10] ERC standard compliance and edge cases -----------------------

    def _step10_erc_standards(self, sol_files: list[str]) -> list[dict]:
        """ERC standard compliance and edge cases."""
        issues: list[dict] = []

        for sol_file in sol_files:
            source = _read_file(sol_file)
            if not source:
                continue
            fname_base = os.path.basename(sol_file)

            # ── ERC-20 checks ──────────────────────────────────────────
            is_erc20 = bool(re.search(
                r"(ERC20|IERC20|totalSupply|balanceOf|transfer|transferFrom|approve)",
                source,
            ))
            if is_erc20:
                # transfer() return value
                transfer_call = re.search(
                    r"(?<!safe)(?<!_)\.transfer\s*\(\s*[^;]+\)\s*;",
                    source,
                )
                if transfer_call:
                    # Check if return value is checked
                    ctx = source[transfer_call.start()-50:transfer_call.end()+50]
                    if not re.search(r"(require|assert|bool\s+\w+\s*=)", ctx):
                        lineno = source[:transfer_call.start()].count("\n") + 1
                        issues.append(_finding(
                            HIGH,
                            "ERC-20: Unchecked transfer() Return Value",
                            "ERC-20 transfer() called without checking bool return value — "
                            "tokens that return false on failure (e.g. USDT) silently fail. "
                            "Use SafeERC20.safeTransfer() instead.",
                            f"{fname_base}:{lineno}",
                        ))

                # approve() race condition
                if re.search(r"function\s+approve\s*\(", source) and not re.search(
                    r"(increaseAllowance|decreaseAllowance|safeIncreaseAllowance)", source
                ):
                    issues.append(_finding(
                        MEDIUM,
                        "ERC-20: approve() Race Condition",
                        "approve() present without increaseAllowance/decreaseAllowance — "
                        "vulnerable to front-running double-spend: set to 0 first, then set new value.",
                        fname_base,
                    ))

                # safeTransfer usage
                if re.search(r"\.transfer\s*\(|\.transferFrom\s*\(", source) and not re.search(
                    r"SafeERC20|safeTransfer|safeTransferFrom", source
                ):
                    issues.append(_finding(
                        MEDIUM,
                        "ERC-20: safeTransfer Not Used",
                        "ERC-20 transfer/transferFrom called without SafeERC20 wrapper — "
                        "non-standard tokens that return false instead of reverting will silently fail.",
                        fname_base,
                    ))

            # ── ERC-721 checks ─────────────────────────────────────────
            is_erc721 = bool(re.search(r"(ERC721|IERC721|onERC721Received|safeTransferFrom)", source))
            if is_erc721:
                # safeTransferFrom calls onERC721Received
                if re.search(r"_safeMint\s*\(|safeTransferFrom\s*\(", source):
                    # Check for reentrancy guard around safeMint
                    has_guard = bool(re.search(
                        r"(nonReentrant|ReentrancyGuard|_nonReentrantBefore)", source
                    ))
                    if not has_guard:
                        issues.append(_finding(
                            HIGH,
                            "ERC-721: _safeMint Reentrancy via onERC721Received Hook",
                            "_safeMint/safeTransferFrom calls onERC721Received on recipient — "
                            "malicious recipient contract can re-enter mint logic. "
                            "Add ReentrancyGuard or update state before external call.",
                            fname_base,
                        ))

            # ── ERC-1155 checks ────────────────────────────────────────
            is_erc1155 = bool(re.search(r"(ERC1155|IERC1155|safeBatchTransferFrom)", source))
            if is_erc1155:
                # Batch operations reentrancy
                if re.search(r"safeBatchTransferFrom\s*\(|_safeBatchMint\s*\(", source):
                    if not re.search(r"nonReentrant|ReentrancyGuard", source):
                        issues.append(_finding(
                            HIGH,
                            "ERC-1155: Batch Transfer Reentrancy via Hook",
                            "ERC-1155 batch transfer/mint calls onERC1155Received hook — "
                            "malicious recipient can re-enter during batch processing. "
                            "Add nonReentrant guard.",
                            fname_base,
                        ))

            # ── ERC-4626 Vault checks ──────────────────────────────────
            is_erc4626 = bool(re.search(r"(ERC4626|IERC4626|deposit\s*\(|mint\s*\(.*shares)", source))
            if is_erc4626 and re.search(r"(totalAssets|totalSupply|convertToShares)", source):
                # Inflation attack: first depositor
                if not re.search(
                    r"(virtualShares|_decimalsOffset|decimalsOffset|dead.*shares|minimum.*deposit)",
                    source, re.IGNORECASE,
                ):
                    issues.append(_finding(
                        CRITICAL,
                        "ERC-4626: Inflation Attack (First Depositor)",
                        "ERC-4626 vault without virtual shares or decimals offset — first depositor "
                        "can donate assets before any shares are minted to manipulate share price, "
                        "stealing subsequent depositors' funds.",
                        fname_base,
                    ))

            # ── ERC-2535 Diamond proxy checks ──────────────────────────
            is_diamond = bool(re.search(r"(Diamond|IDiamondCut|facetAddress|facetFunctionSelectors)", source))
            if is_diamond:
                # Selector collision check (heuristic: duplicate bytes4 values)
                selectors = re.findall(r"bytes4\s*\(\s*keccak256\s*\([^)]+\)\s*\)", source)
                if len(selectors) != len(set(selectors)):
                    issues.append(_finding(
                        HIGH,
                        "ERC-2535: Facet Selector Collision",
                        "Duplicate function selector computation detected in Diamond proxy — "
                        "selector collision can cause wrong facet to be called.",
                        fname_base,
                    ))

                # Storage layout across facets (heuristic: AppStorage pattern)
                if not re.search(r"(AppStorage|DiamondStorage|DIAMOND_STORAGE_POSITION)", source):
                    issues.append(_finding(
                        MEDIUM,
                        "ERC-2535: No Shared Storage Pattern",
                        "Diamond proxy without AppStorage/DiamondStorage pattern — "
                        "each facet may define its own storage layout causing collisions.",
                        fname_base,
                    ))

        log(f"ERC standard checks: {len(issues)} issue(s).", level="ok")
        return issues

    # -- Helpers -------------------------------------------------------------

    @staticmethod
    def _parse_pragma_version(source: str) -> tuple[int, ...] | None:
        """Extract the first Solidity version tuple from pragma statements."""
        m = re.search(r"pragma\s+solidity\s+[\^>=<~]*(\d+)\.(\d+)\.(\d+)", source)
        if m:
            return (int(m.group(1)), int(m.group(2)), int(m.group(3)))
        m = re.search(r"pragma\s+solidity\s+[\^>=<~]*(\d+)\.(\d+)", source)
        if m:
            return (int(m.group(1)), int(m.group(2)), 0)
        return None

    # ------------------------------------------------------------------
    # Briefing
    # ------------------------------------------------------------------

    def build_briefing(self, recon: dict) -> str:
        target   = recon.get("target", "unknown")
        files    = recon.get("source_files", [])
        findings = recon.get("all_findings", [])

        sev_counts: dict[str, int] = {CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0}
        for f in findings:
            sev_counts[f.get("severity", INFO)] = sev_counts.get(f.get("severity", INFO), 0) + 1

        lines: list[str] = [
            "# HUNTER — Blockchain Smart Contract Recon Briefing",
            "",
            f"**Target:** {target}",
            f"**Source files analysed:** {len(files)}",
            "",
            "## Severity Summary",
            f"- CRITICAL : {sev_counts[CRITICAL]}",
            f"- HIGH     : {sev_counts[HIGH]}",
            f"- MEDIUM   : {sev_counts[MEDIUM]}",
            f"- LOW      : {sev_counts[LOW]}",
            "",
            "## Findings",
        ]

        # Group by severity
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

        # Tool coverage
        lines += [
            "",
            "## Tool Coverage",
            f"- Slither findings        : {len(recon.get('slither_findings', []))}",
            f"- Mythril findings        : {len(recon.get('mythril_findings', []))}",
            f"- Pattern grep hits       : {len(recon.get('pattern_findings', []))}",
            f"- ABI issues              : {len(recon.get('abi_issues', []))}",
            f"- Version issues          : {len(recon.get('version_issues', []))}",
            f"- Proxy/upgrade findings  : {len(recon.get('proxy_findings', []))}",
            f"- Signature/replay issues : {len(recon.get('signature_findings', []))}",
            f"- DeFi economics issues   : {len(recon.get('defi_findings', []))}",
            f"- Access control/DoS      : {len(recon.get('access_dos_findings', []))}",
            f"- ERC standard issues     : {len(recon.get('erc_findings', []))}",
            "",
            "## Suggested Next Steps",
            "1. Confirm CRITICAL reentrancy / delegatecall findings with manual PoC.",
            "2. Check ERC20 approval race conditions with increaseAllowance pattern.",
            "3. Verify SafeMath usage for every arithmetic operation in Solidity < 0.8.0.",
            "4. Test payable fallback functions for unexpected ETH acceptance.",
            "5. Review on-chain oracle reads — replace spot prices with TWAP.",
            "6. Verify proxy initialize() cannot be re-called after deployment.",
            "7. Confirm UUPS upgradeTo() is gated by onlyOwner or role-based access control.",
            "8. Test ecrecover signature replay with same sig across different nonce-less calls.",
            "9. Assess flash loan manipulation of any balanceOf-based price oracle.",
            "10. Verify ERC-4626 vaults use virtual shares or decimal offsets against inflation attack.",
        ]

        return "\n".join(lines)
