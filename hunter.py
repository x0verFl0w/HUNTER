#!/usr/bin/env python3
"""
HUNTER — Autonomous Bug Bounty Hunting Toolkit
Supports: web, android, ios, api, network, code, cloud, blockchain, desktop, hardware
"""

import argparse
import os
import sys
import time

# Ensure the HUNTER package root is on sys.path so all core.* and platforms.* imports work
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from core.logger import c, log, section
from core.tools import ensure_tools
from core.utils import now_str, slugify
from core.report import generate_html_report, add_finding
from platforms import get_platform
import core.ai as ai
from core.autopilot import run_autopilot
from core.submission import generate_submission_pack
from core.memory import get_memory
from core.validator import filter_findings as validator_filter
from core import intel as intel_engine
from core import cicd as cicd_scanner
from core import js_analyzer
from core import chains as chain_engine
from core import differential as diff_engine
from core import weaponizer
from core import fingerprint as fp_engine
from core import oob as oob_engine
from core import pattern_miner


# ---------------------------------------------------------------------------
# Platform registry
# ---------------------------------------------------------------------------

PLATFORMS: dict[str, str] = {
    "web":        "Web application / website bug bounty hunting",
    "android":    "Android APK static and dynamic analysis",
    "ios":        "iOS IPA / binary analysis",
    "api":        "REST / GraphQL / gRPC API security testing",
    "network":    "Network infrastructure and perimeter assessment",
    "code":       "Source code review and SAST",
    "cloud":      "Cloud infrastructure (AWS / GCP / Azure) misconfiguration",
    "blockchain": "Smart contract and DeFi protocol analysis",
    "desktop":    "Desktop application binary analysis",
    "hardware":   "IoT / embedded device and firmware analysis",
}

PLATFORM_DESCRIPTIONS: dict[str, str] = {
    "web":        "HackerOne: URL, Wildcard (*.example.com), CIDR",
    "android":    "HackerOne: Android application (Google Play listing or APK)",
    "ios":        "HackerOne: iOS application (App Store listing or IPA)",
    "api":        "HackerOne: URL (API base), Wildcard (api.*), CIDR",
    "network":    "HackerOne: CIDR, IP address, Domain",
    "code":       "HackerOne: Source code repository (GitHub / GitLab URL or local path)",
    "cloud":      "HackerOne: AWS account, GCP project, Azure subscription",
    "blockchain": "HackerOne: Smart contract address or Solidity source repository",
    "desktop":    "HackerOne: Downloadable software / executable asset",
    "hardware":   "HackerOne: IoT device (IP address) or firmware image",
}


# ---------------------------------------------------------------------------
# ASCII banner
# ---------------------------------------------------------------------------

BANNER = (
    "  _  _ _   _ _  _ _____ ___ ___\n"
    " | || | | | | \\| |_   _| __| _ \\\n"
    " | __ | |_| | .` | | | | _||   /\n"
    " |_||_|\\___/|_|\\_| |_| |___|_|_\\"
)


def print_banner() -> None:
    print(c(BANNER, "red"), flush=True)
    print(c("Bug Bounty Hunting Toolkit v2.0", "cyan"), flush=True)
    print(c("by Suleman Rehman | github.com/x0verFl0w", "dim"), flush=True)
    print(flush=True)


# ---------------------------------------------------------------------------
# Core orchestrator
# ---------------------------------------------------------------------------

def run_hunt(target: str, platform: str, opts: dict) -> dict:
    """
    Main entry point for a single HUNTER engagement.

    Parameters
    ----------
    target   : URL / file path / IP / contract address / CIDR
    platform : one of PLATFORMS keys
    opts     : all CLI options as a dict

    Returns
    -------
    dict with keys: target, platform, recon, briefing, report_path, findings
    """
    print_banner()

    section(f"HUNTER starting  |  platform={platform}  |  target={target}")
    program_name = opts.get("program") or "unnamed programme"
    log(f"Programme : {program_name}")
    log(f"Platform  : {c(platform, 'cyan')}")
    log(f"Target    : {c(target, 'yellow')}")
    log(f"Started   : {now_str()}")

    start_time = time.monotonic()
    output_dir = opts.get("output", "./hunter_output")
    os.makedirs(output_dir, exist_ok=True)

    # ── Phase 0: hunt memory bookkeeping ───────────────────────────────────
    mem = None
    if not opts.get("no_memory"):
        try:
            mem = get_memory()
            mem.open_run(target)
            prior = mem.target_summary(target)
            if prior:
                log(c(f"Memory: {prior['total_runs']} prior run(s) on this target | "
                      f"{prior['findings_count']} finding(s) on file | "
                      f"{prior['endpoints_tested']} endpoint(s) already tested",
                      "magenta"))
        except Exception as e:
            log(f"memory init failed: {e}", level="warn")

    # ── Phase 1a: tool checks ───────────────────────────────────────────────
    section(f"Phase 1 — Ensuring tools for platform: {platform}")
    tool_status = ensure_tools(platform)
    for tool_name, status in tool_status.items():
        level = "ok" if status == "ok" else ("warn" if status == "installed" else "error")
        log(f"  {tool_name}: {status}", level=level)

    # ── Phase 1b: platform recon ────────────────────────────────────────────
    section("Phase 1 — Local recon (no API calls yet)")

    platform_cls  = get_platform(platform)
    platform_inst = platform_cls()

    try:
        recon = platform_inst.run_recon(target, opts)
    except Exception as exc:
        log(f"run_recon() raised an exception: {exc}", level="error")
        import traceback
        traceback.print_exc()
        recon = {"target": target, "all_findings": []}

    # ── Phase 1c: build local briefing ─────────────────────────────────────
    try:
        briefing = platform_inst.build_briefing(recon)
    except Exception as exc:
        log(f"build_briefing() raised an exception: {exc}", level="error")
        briefing = f"# HUNTER Briefing\n\nTarget: {target}\nPlatform: {platform}\n\n(Briefing generation failed: {exc})"

    log("Local recon complete.", level="ok")

    # ── Phase 1.5: Intel briefing (HackerOne disclosed reports + CVEs) ─────
    intel_briefing = ""
    if opts.get("intel"):
        section("Phase 1.5 — Intel briefing (disclosed reports + CVEs)")
        try:
            domain = ""
            if "://" in target:
                from urllib.parse import urlparse as _up
                domain = _up(target).hostname or ""
            tech_keywords = []
            for k in ("technologies", "tech", "frameworks", "fingerprint"):
                v = recon.get(k)
                if isinstance(v, (list, set, tuple)):
                    tech_keywords.extend([str(x) for x in v if x])
                elif isinstance(v, str):
                    tech_keywords.append(v)
            intel_briefing = intel_engine.build_intel_briefing(
                target=target,
                program=program_name,
                tech_keywords=tech_keywords[:4],
                domain=domain,
                h1_handle=opts.get("h1_handle", ""),
            )
            if intel_briefing:
                log(c(f"Intel briefing assembled ({len(intel_briefing)} chars).", "green"),
                    level="ok")
                if opts.get("verbose"):
                    print(c("\n── Intel ──────────────────────────────────────────", "dim"))
                    print(intel_briefing)
            else:
                log("No intel found (or all sources offline).", level="warn")
        except Exception as exc:
            log(f"intel briefing failed: {exc}", level="warn")

    # ── Phase 1.4: Tech fingerprint + CVE matching ─────────────────────────
    fp_findings: list[dict] = []
    fp_briefing_block = ""
    if opts.get("fingerprint") and platform in ("web", "api"):
        section("Phase 1.4 — Tech fingerprint + CVE matcher")
        try:
            fp_result = fp_engine.fingerprint_target(target)
            fp_briefing_block = fp_engine.build_briefing_section(fp_result)
            for cve in fp_result.get("cves", []):
                fp_findings.append({
                    "severity":     cve["severity"],
                    "vuln_type":    f"{cve['cve']} — {cve['name']}",
                    "location":     target,
                    "description":  f"Detected {cve['tech']} version {cve.get('detected_version','unknown')} matches known CVE.",
                    "evidence":     f"Public exploit: {cve['exploit'][:300]}",
                    "recommendation": f"Upgrade {cve['tech']} above the affected version range.",
                })
            log(c(f"Fingerprint: {len(fp_result.get('tech',[]))} tech detected, "
                  f"{len(fp_result.get('cves',[]))} CVE(s) applicable",
                  "green" if fp_result.get("cves") else "cyan"), level="ok")
        except Exception as exc:
            log(f"fingerprint failed: {exc}", level="warn")

    # ── Phase 1.5: OOB listener startup ────────────────────────────────────
    oob_listener = None
    oob_url = ""
    if opts.get("oob_port"):
        try:
            oob_listener = oob_engine.get_listener(port=opts["oob_port"])
            oob_url = f"{oob_listener.public_host}:{opts['oob_port']}"
            log(c(f"OOB listener: http://{oob_url} (templates can use OOB_DOMAIN={oob_url})", "magenta"))
        except Exception as exc:
            log(f"OOB listener failed: {exc}", level="warn")

    # ── Phase 1.6: JS bundle analyzer (hidden endpoints, secrets) ──────────
    js_findings: list[dict] = []
    js_endpoints: list[str] = []
    js_briefing_block = ""
    if opts.get("js_analyze") and platform in ("web", "api"):
        section("Phase 1.6 — JS bundle analyzer (hidden endpoints + secrets)")
        try:
            from core.ai import _check_scope as _scope_fn
            scope_check = lambda u: _scope_fn(u, opts.get("scope") or [],
                                              opts.get("out_of_scope") or [], target)
            js_result = js_analyzer.analyze_target(target, in_scope=scope_check)
            js_findings = js_result.get("findings", [])
            js_endpoints = js_result.get("endpoints", [])
            js_briefing_block = js_analyzer.build_briefing_section(js_result)
            log(c(f"JS analyzer: {js_result.get('js_files_analyzed',0)} files, "
                  f"{len(js_endpoints)} endpoints, "
                  f"{len(js_result.get('secrets',[]))} secrets, "
                  f"{len(js_findings)} findings", "green"), level="ok")
        except Exception as exc:
            log(f"JS analyzer failed: {exc}", level="warn")

    # ── Phase 1.7: CI/CD attack surface scan ───────────────────────────────
    cicd_findings: list[dict] = []
    if opts.get("cicd"):
        section("Phase 1.7 — CI/CD attack surface (GitHub Actions)")
        gh_target = opts.get("github") or cicd_scanner.discover_org_from_target(target)
        if gh_target:
            try:
                if "/" in gh_target:
                    cicd_findings = cicd_scanner.scan_repo(gh_target)
                else:
                    cicd_findings = cicd_scanner.scan_org(gh_target,
                                                         max_repos=opts.get("cicd_max_repos", 20))
                log(c(f"CI/CD scan: {len(cicd_findings)} finding(s)", "green"), level="ok")
            except Exception as exc:
                log(f"CI/CD scan failed: {exc}", level="warn")
        else:
            log("CI/CD scan: no GitHub org/repo specified (use --github owner[/repo]).",
                level="warn")

    # ── Phase 1.8: Differential auth tester ────────────────────────────────
    differential_findings: list[dict] = []
    if opts.get("differential") and platform in ("web", "api"):
        section("Phase 1.8 — Differential auth tester")
        try:
            urls_to_test = list(set(
                (recon.get("live_urls") or [])[:20] +
                js_endpoints[:20]
            ))
            from urllib.parse import urljoin
            urls_to_test = [u if "://" in u else urljoin(target, u) for u in urls_to_test]
            auth_header = ""
            for h in (opts.get("custom_headers") or {}).items() or []:
                if h[0].lower() == "authorization":
                    auth_header = h[1]
            differential_findings = diff_engine.differential_pass(
                urls_to_test,
                auth_header=auth_header,
                cookies=opts.get("custom_headers", {}).get("Cookie", ""),
                max_urls=30,
            )
            log(c(f"Differential: {len(differential_findings)} finding(s)", "green"),
                level="ok")
        except Exception as exc:
            log(f"Differential failed: {exc}", level="warn")

    # Build a focus directive if --focus was supplied
    if opts.get("focus") or opts.get("feature"):
        focus_block = "## SESSION FOCUS\n\n"
        if opts.get("feature"):
            focus_block += f"FEATURE: {opts['feature']}\n"
        if opts.get("focus"):
            focus_block += f"VULN CLASS: {opts['focus']}\n"
        focus_block += ("\nDo NOT wander to other vuln classes or features. "
                        "Hunt this single objective until you confirm a finding "
                        "or hit the 20-minute rotation rule.")
        opts["intel_briefing"] = (opts.get("intel_briefing", "") + "\n\n" + focus_block).strip()

    # Append JS analyzer briefing section to intel
    if js_briefing_block:
        opts["intel_briefing"] = (opts.get("intel_briefing", "") + "\n\n" + js_briefing_block).strip()

    # Append fingerprint briefing
    if fp_briefing_block:
        opts["intel_briefing"] = (opts.get("intel_briefing", "") + "\n\n" + fp_briefing_block).strip()

    if opts.get("verbose"):
        print(c("\n── Briefing ────────────────────────────────────────────", "dim"))
        print(briefing)
        print(c("────────────────────────────────────────────────────────\n", "dim"))

    # ── Phase 2: exploit engine ─────────────────────────────────────────────
    ai_findings: list[dict] = []
    ai_result: dict = {}
    phase2_output_dir = os.path.join(output_dir, slugify(target))

    if opts.get("no_ai"):
        log("--no-ai flag set — skipping Phase 2 entirely.", level="warn")

    elif opts.get("autopilot"):
        # Zero-cost rule-based exploit runner
        try:
            ai_findings = run_autopilot(recon, platform, opts, phase2_output_dir)
            ai_result   = {"findings": ai_findings}
        except Exception as exc:
            log(f"Autopilot error: {exc}", level="error")
            if opts.get("verbose"):
                import traceback; traceback.print_exc()

    elif opts.get("local_ai"):
        # Free local LLM via Ollama
        section(f"Phase 2 — Local AI via Ollama ({opts['local_ai']})")
        ai_opts = dict(opts)
        ai_opts["output_dir"] = phase2_output_dir
        ai_opts["target"] = target
        ai_opts["intel_briefing"] = intel_briefing
        try:
            raw_ai = ai.run_ollama_agent(briefing, platform, ai_opts)
            if isinstance(raw_ai, list):
                ai_findings = raw_ai
                ai_result   = {"findings": raw_ai}
            log(f"Local AI returned {len(ai_findings)} finding(s).", level="ok")
        except Exception as exc:
            log(f"Local AI error: {exc}", level="error")
            if opts.get("verbose"):
                import traceback; traceback.print_exc()

    else:
        # Claude API (Anthropic)
        section("Phase 2 — AI Agent (Claude API)")
        ai_opts = dict(opts)
        ai_opts["output_dir"] = phase2_output_dir
        ai_opts["target"] = target
        ai_opts["intel_briefing"] = intel_briefing
        try:
            raw_ai = ai.run_agent(briefing, platform, ai_opts)
            if isinstance(raw_ai, list):
                ai_findings = raw_ai
                ai_result   = {"findings": raw_ai}
            elif isinstance(raw_ai, dict):
                ai_findings = raw_ai.get("findings", [])
                ai_result   = raw_ai
            log(f"AI agent returned {len(ai_findings)} additional finding(s).", level="ok")
        except Exception as exc:
            log(f"AI agent error: {exc}", level="error")
            if opts.get("verbose"):
                import traceback; traceback.print_exc()

    # ── Build combined findings list for HTML report ────────────────────────
    all_findings_raw = recon.get("all_findings", [])
    report_findings: list[dict] = []

    def _sev_norm(s: str) -> str:
        return s.upper().strip() if s else "INFO"

    for f in all_findings_raw:
        add_finding(
            report_findings,
            severity        = _sev_norm(f.get("severity", "INFO")),
            vuln_type       = f.get("category", "Finding"),
            location        = f.get("location", target),
            description     = f.get("detail", ""),
            evidence        = f.get("evidence", ""),
            recommendation  = f.get("recommendation", ""),
        )

    for f in ai_findings:
        add_finding(
            report_findings,
            severity        = _sev_norm(f.get("severity", "INFO")),
            vuln_type       = f.get("vuln_type", f.get("category", "AI Finding")),
            location        = f.get("location", target),
            description     = f.get("description", f.get("detail", "")),
            evidence        = f.get("evidence", ""),
            recommendation  = f.get("recommendation", ""),
        )

    for f in cicd_findings:
        add_finding(
            report_findings,
            severity        = _sev_norm(f.get("severity", "INFO")),
            vuln_type       = f.get("vuln_type", "CI/CD Finding"),
            location        = f.get("location", target),
            description     = f.get("description", ""),
            evidence        = f.get("evidence", ""),
            recommendation  = f.get("recommendation", ""),
        )

    for f in js_findings:
        add_finding(
            report_findings,
            severity        = _sev_norm(f.get("severity", "INFO")),
            vuln_type       = f.get("vuln_type", "JS-derived Finding"),
            location        = f.get("location", target),
            description     = f.get("description", ""),
            evidence        = f.get("evidence", ""),
            recommendation  = f.get("recommendation", ""),
        )

    for f in differential_findings:
        add_finding(
            report_findings,
            severity        = _sev_norm(f.get("severity", "INFO")),
            vuln_type       = f.get("vuln_type", "Differential Finding"),
            location        = f.get("location", target),
            description     = f.get("description", ""),
            evidence        = f.get("evidence", ""),
            recommendation  = f.get("recommendation", ""),
        )

    for f in fp_findings:
        add_finding(
            report_findings,
            severity        = _sev_norm(f.get("severity", "INFO")),
            vuln_type       = f.get("vuln_type", "CVE-matched"),
            location        = f.get("location", target),
            description     = f.get("description", ""),
            evidence        = f.get("evidence", ""),
            recommendation  = f.get("recommendation", ""),
        )

    # ── Auto-chain suggestions on confirmed findings ───────────────────────
    if opts.get("auto_chain"):
        section("Chain analyzer — escalation paths")
        for f in report_findings:
            chains_for = chain_engine.suggest_chains(f)
            if chains_for:
                top = chains_for[0]
                log(c(f"  {f['vuln_type']} → {top['name']} → {top['final_severity']}",
                      "magenta"))
                f.setdefault("chain_suggestions", [
                    {"name": ch["name"], "final_severity": ch["final_severity"],
                     "final_impact": ch["final_impact"]} for ch in chains_for
                ])

    # ── Final validation pass — 7-Question Gate against the merged set ─────
    if not opts.get("no_validate"):
        before = len(report_findings)
        kept, dropped = validator_filter(
            report_findings,
            scope=opts.get("scope") or [],
            oos=opts.get("out_of_scope") or [],
            program_oos_classes=opts.get("program_oos_classes") or [],
            drop_killed=True,
        )
        report_findings = kept
        if dropped:
            log(c(f"Validator: dropped {len(dropped)}/{before} weak findings (KILL verdict)",
                  "yellow"))
            for d in dropped[:5]:
                reasons = "; ".join(d.get("validation_reasons", [])[:2])
                log(c(f"  - {d.get('vuln_type')} @ {d.get('location')[:60]}: {reasons}", "dim"))

    # ── Build recon summary for HTML report ─────────────────────────────────
    recon_summary: dict[str, str] = {}
    for key in ("source_files", "services", "slither_findings", "mythril_findings",
                "binary_type", "protections", "firmware_findings", "web_findings"):
        val = recon.get(key)
        if val is None:
            continue
        if isinstance(val, list):
            recon_summary[key] = f"{len(val)} item(s)"
        elif isinstance(val, dict):
            recon_summary[key] = f"{len(val)} entry/entries"
        else:
            recon_summary[key] = str(val)[:80]

    # ── Generate HTML report ─────────────────────────────────────────────────
    section("Generating HTML report")
    duration_s   = time.monotonic() - start_time
    report_subdir = os.path.join(output_dir, slugify(target))

    try:
        report_path = generate_html_report(
            target       = target,
            platform     = platform,
            program      = program_name,
            duration_s   = duration_s,
            findings     = report_findings,
            recon_summary = recon_summary,
            output_dir   = report_subdir,
        )
        log(f"Report saved to: {c(report_path, 'green')}", level="ok")
    except Exception as exc:
        log(f"Report generation failed: {exc}", level="error")
        report_path = ""

    # ── Weaponize: build full exploit kit per finding ──────────────────────
    if opts.get("weaponize") and report_findings:
        section("Building weaponized exploit kits")
        try:
            kits = weaponizer.weaponize_all(report_findings, report_subdir, program=program_name)
            log(c(f"Weaponized {len(kits)} finding(s) -> {report_subdir}/weaponized/",
                  "green"), level="ok")
        except Exception as exc:
            log(f"weaponize failed: {exc}", level="warn")

    # ── Submission pack ──────────────────────────────────────────────────────
    submission_dir = ""
    if opts.get("submit_format") and report_findings:
        try:
            submission_dir = generate_submission_pack(
                findings   = report_findings,
                target     = target,
                platform   = platform,
                program    = program_name,
                output_dir = report_subdir,
            )
            if submission_dir:
                log(f"Submission pack: {c(submission_dir, 'green')}", level="ok")
        except Exception as exc:
            log(f"Submission pack error: {exc}", level="error")

    # ── Summary ───────────────────────────────────────────────────────────────
    section("HUNTER complete")
    crit  = sum(1 for f in report_findings if f.get("severity") == "CRITICAL")
    high  = sum(1 for f in report_findings if f.get("severity") == "HIGH")
    med   = sum(1 for f in report_findings if f.get("severity") == "MEDIUM")
    low_c = sum(1 for f in report_findings if f.get("severity") == "LOW")

    log(f"CRITICAL: {c(str(crit), 'red')}  HIGH: {c(str(high), 'yellow')}  "
        f"MEDIUM: {c(str(med), 'cyan')}  LOW: {c(str(low_c), 'dim')}")
    log(f"Duration : {duration_s:.1f}s")

    return {
        "target":      target,
        "platform":    platform,
        "recon":       recon,
        "briefing":    briefing,
        "report_path": report_path,
        "findings":    report_findings,
        "ai_result":   ai_result,
    }


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="hunter",
        description=(
            "HUNTER — Autonomous Bug Bounty Hunting Toolkit\n"
            "Supports: " + ", ".join(PLATFORMS.keys())
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  python hunter.py https://target.com -p web --program 'HackerOne - Acme'\n"
            "  python hunter.py 192.168.1.1 -p hardware --no-ai\n"
            "  python hunter.py ./Contract.sol -p blockchain --etherscan-key KEY\n"
            "  python hunter.py /path/to/app.exe -p desktop -v\n"
        ),
    )

    # Positional — optional so --list-platforms works standalone
    parser.add_argument(
        "target",
        nargs="?",
        default="",
        help="URL / file path / IP address / CIDR / contract address",
    )

    # Platform
    parser.add_argument(
        "-p", "--platform",
        required=False,
        default=None,
        choices=list(PLATFORMS.keys()),
        metavar="PLATFORM",
        help=(
            "Target platform. Choices: " + ", ".join(PLATFORMS.keys()) +
            "\n(see --list-platforms for descriptions)"
        ),
    )

    # Programme context
    parser.add_argument(
        "--program",
        default="",
        metavar="NAME",
        help="HackerOne/Bugcrowd programme name (adds context to the briefing).",
    )

    # Scope files
    parser.add_argument(
        "--scope",
        metavar="FILE",
        help="Path to a file listing in-scope targets, one per line.",
    )
    parser.add_argument(
        "--out-of-scope",
        metavar="FILE",
        dest="out_of_scope",
        help="Path to a file listing out-of-scope targets, one per line.",
    )

    # Severity filter
    parser.add_argument(
        "--severity",
        choices=["critical", "high", "medium", "low", "all"],
        default="all",
        help="Only report findings at this severity or above (default: all).",
    )

    # Output
    parser.add_argument(
        "--output",
        default="./hunter_output",
        metavar="DIR",
        help="Directory for HTML reports and artefacts (default: ./hunter_output).",
    )

    # Authentication headers (can repeat: --header "X-RFToken: abc" --header "Authorization: Bearer xyz")
    parser.add_argument(
        "--header",
        action="append",
        dest="headers",
        metavar="'Name: Value'",
        default=[],
        help="Add a custom HTTP header to every request (e.g. auth token). Repeatable.",
    )

    # Out-of-scope notes (plain text, passed to AI for context)
    parser.add_argument(
        "--oos",
        metavar="TEXT_OR_FILE",
        dest="oos_notes",
        default="",
        help="Out-of-scope rules as text or path to a file — AI/autopilot skip these issue types.",
    )

    # API keys
    parser.add_argument(
        "--captcha-key",
        metavar="KEY",
        dest="captcha_key",
        help="2captcha API key for CAPTCHA bypass during web testing.",
    )
    parser.add_argument(
        "--shodan-key",
        metavar="KEY",
        dest="shodan_key",
        default=os.environ.get("SHODAN_API_KEY", ""),
        help="Shodan API key (also reads SHODAN_API_KEY env var).",
    )
    parser.add_argument(
        "--etherscan-key",
        metavar="KEY",
        dest="etherscan_key",
        default=os.environ.get("ETHERSCAN_API_KEY", ""),
        help="Etherscan API key for fetching verified smart contract source.",
    )
    parser.add_argument(
        "--aws-profile",
        metavar="PROFILE",
        dest="aws_profile",
        help="AWS CLI profile to use for cloud platform analysis.",
    )

    # Behaviour flags
    parser.add_argument(
        "--no-ai",
        action="store_true",
        dest="no_ai",
        help="Run recon only — skip Phase 2 entirely (zero API cost).",
    )
    parser.add_argument(
        "--autopilot",
        action="store_true",
        dest="autopilot",
        help="Phase 2: rule-based exploit runner — zero API cost, no AI required.",
    )
    parser.add_argument(
        "--local-ai",
        metavar="MODEL",
        dest="local_ai",
        default="",
        help=(
            "Phase 2: use a local Ollama model instead of Claude API (free, unlimited). "
            "Requires: ollama serve + ollama pull MODEL. "
            "Recommended models: llama3.2, qwen2.5-coder:7b, deepseek-r1:8b"
        ),
    )
    parser.add_argument(
        "--submit",
        action="store_true",
        dest="submit_format",
        help="Generate HackerOne + Bugcrowd submission-ready markdown reports alongside HTML.",
    )
    parser.add_argument(
        "-b", "--background",
        action="store_true",
        dest="background",
        help="Fork to background and return immediately (PID printed to stdout).",
    )
    parser.add_argument(
        "--max-turns",
        type=int,
        default=80,
        dest="max_turns",
        metavar="N",
        help="Maximum Claude agent iterations (default: 80).",
    )
    parser.add_argument(
        "-v", "--verbose",
        action="store_true",
        dest="verbose",
        help="Verbose output: print full briefing, raw tool output, etc.",
    )

    # ── New v2.0 features ──────────────────────────────────────────────────
    parser.add_argument(
        "--intel",
        action="store_true",
        dest="intel",
        help="Pre-hunt intel: HackerOne disclosed reports + CVEs for detected stack.",
    )
    parser.add_argument(
        "--h1-handle",
        metavar="HANDLE",
        dest="h1_handle",
        default="",
        help="HackerOne program handle (e.g. 'shopify') for intel lookup. Auto-guessed from --program if omitted.",
    )
    parser.add_argument(
        "--cicd",
        action="store_true",
        dest="cicd",
        help="Run CI/CD attack-surface scan against the target's public GitHub repos.",
    )
    parser.add_argument(
        "--github",
        metavar="OWNER[/REPO]",
        dest="github",
        default="",
        help="GitHub org or org/repo for --cicd. Defaults to a host-based guess.",
    )
    parser.add_argument(
        "--cicd-max-repos",
        type=int,
        default=20,
        dest="cicd_max_repos",
        metavar="N",
        help="When --github is an org, scan at most N public repos (default 20).",
    )
    parser.add_argument(
        "--no-memory",
        action="store_true",
        dest="no_memory",
        help="Disable persistent hunt memory (no SQLite DB read/write).",
    )
    parser.add_argument(
        "--no-validate",
        action="store_true",
        dest="no_validate",
        help="Skip the 7-Question Gate filter on findings (NOT recommended).",
    )
    parser.add_argument(
        "--memory-stats",
        action="store_true",
        dest="memory_stats",
        help="Print hunt-memory database stats and exit.",
    )
    parser.add_argument(
        "--max-cost",
        type=float,
        default=5.0,
        dest="max_cost",
        metavar="USD",
        help="Hard cost cap in USD for the Claude API phase (default 5.0). "
             "Hunt aborts if this is exceeded.",
    )
    parser.add_argument(
        "--js-analyze",
        action="store_true",
        dest="js_analyze",
        help="Phase 1.6: download every JS bundle, extract hidden endpoints, "
             "secrets, GraphQL queries, postMessage handlers, source maps. "
             "Recommended for web/api targets.",
    )
    parser.add_argument(
        "--differential",
        action="store_true",
        dest="differential",
        help="Phase 1.8: run differential auth tester across discovered URLs "
             "(auth/no-auth diff, header bypass, method swap, path mutation).",
    )
    parser.add_argument(
        "--focus",
        metavar="VULN_CLASS",
        dest="focus",
        default="",
        help="Limit the AI hunt to a single vuln class (idor, ssrf, xss, sqli, "
             "auth, rce, business-logic, race, jwt, oauth, graphql, llm, ssti, "
             "ssrf-cloud, mass-assignment, cache, smuggling, takeover). "
             "Implements Phase 0 daily discipline.",
    )
    parser.add_argument(
        "--feature",
        metavar="DESCRIPTION",
        dest="feature",
        default="",
        help="Focus on ONE feature/flow (e.g. 'payment checkout', 'password reset'). "
             "Used together with --focus to narrow the hunt.",
    )
    parser.add_argument(
        "--ollama-recommend",
        action="store_true",
        dest="ollama_recommend",
        help="Detect GPU VRAM and print the best Ollama model to pull, then exit.",
    )
    parser.add_argument(
        "--auto-chain",
        action="store_true",
        dest="auto_chain",
        help="After hunt: auto-suggest chain escalations on every confirmed finding.",
    )
    parser.add_argument(
        "--weaponize",
        action="store_true",
        dest="weaponize",
        help="After hunt: build full exploit kit for every finding (curl + Python + browser HTML + Burp + report.md).",
    )
    parser.add_argument(
        "--fingerprint",
        action="store_true",
        dest="fingerprint",
        help="Phase 1.4: detect tech stack + match to known CVEs with public exploits.",
    )
    parser.add_argument(
        "--oob-port",
        type=int,
        default=0,
        dest="oob_port",
        metavar="PORT",
        help="Start a local OOB callback listener on PORT (e.g. 4444). Templates can use it.",
    )
    parser.add_argument(
        "--mine",
        action="store_true",
        dest="mine_memory",
        help="Print pattern-miner dashboard: your best classes, top targets, open intuitions.",
    )

    # Informational
    parser.add_argument(
        "--list-platforms",
        action="store_true",
        dest="list_platforms",
        help="Print all supported platforms and exit.",
    )

    return parser


def _read_scope_file(path: str) -> list[str]:
    """Read a scope file and return stripped, non-empty lines."""
    if not path or not os.path.isfile(path):
        return []
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        return [line.strip() for line in fh if line.strip()]


def main() -> None:
    parser = _build_parser()
    args   = parser.parse_args()

    # --list-platforms shortcut
    if args.list_platforms:
        print_banner()
        print(c("Supported platforms:", "cyan"))
        max_len = max(len(k) for k in PLATFORMS)
        for name, desc in PLATFORMS.items():
            asset_info = PLATFORM_DESCRIPTIONS.get(name, "")
            print(f"  {c(name.ljust(max_len + 2), 'yellow')} {desc}")
            if asset_info:
                print(f"  {' ' * (max_len + 2)} {c('Assets: ' + asset_info, 'dim')}")
        sys.exit(0)

    # --memory-stats shortcut
    if args.memory_stats:
        print_banner()
        try:
            stats = get_memory().stats()
            print(c("Hunt memory:", "cyan"))
            for k, v in stats.items():
                print(f"  {k.ljust(14)} {v}")
        except Exception as exc:
            print(c(f"memory stats failed: {exc}", "red"))
        sys.exit(0)

    # --mine shortcut
    if args.mine_memory:
        print_banner()
        try:
            pattern_miner.print_dashboard()
        except Exception as exc:
            print(c(f"miner failed: {exc}", "red"))
        sys.exit(0)

    # --ollama-recommend shortcut
    if args.ollama_recommend:
        print_banner()
        from core.ai import recommend_ollama_model
        rec = recommend_ollama_model()
        print(c("Ollama model recommendation:", "cyan"))
        if rec["free_vram_mb"] == 0:
            print(c("  No CUDA GPU detected (or nvidia-smi missing).", "yellow"))
            print(c("  CPU-only Ollama is feasible but slow — pick the smallest model.", "dim"))
        else:
            print(f"  Free VRAM: {c(str(rec['free_vram_mb']) + ' MB', 'green')}")
        print(f"  Best fit: {c(rec['primary'], 'green')} (~{rec['primary_size_gb']} GB) — {rec['primary_note']}")
        print()
        print(c("Pull it:", "cyan"))
        print(f"  {rec['pull_command']}")
        print()
        print(c("Other models that fit:", "cyan"))
        for m in rec["fits"]:
            print(f"  {m['model'].ljust(28)} {str(m['size_gb']).ljust(5)} GB   {m['note']}")
        print()
        print(c("Then run:", "cyan"))
        print(f"  python hunter.py <target> -p web --local-ai {rec['primary']} --intel")
        sys.exit(0)

    # Validate required args when not using --list-platforms
    if not args.target:
        parser.error("target is required")
    if not args.platform:
        parser.error("-p/--platform is required")

    # Read scope files
    scope     = _read_scope_file(args.scope)
    oos       = _read_scope_file(args.out_of_scope)

    # Parse --header "Name: Value" flags into a dict
    custom_headers: dict[str, str] = {}
    for h in (args.headers or []):
        if ":" in h:
            k, v = h.split(":", 1)
            custom_headers[k.strip()] = v.strip()

    # --oos accepts either raw text or a path to a file
    oos_notes = ""
    if args.oos_notes:
        if os.path.isfile(args.oos_notes):
            with open(args.oos_notes, "r", encoding="utf-8", errors="replace") as _f:
                oos_notes = _f.read().strip()
        else:
            oos_notes = args.oos_notes.strip()

    # Build opts dict passed through to platform modules
    opts: dict = {
        "program":        args.program,
        "scope":          scope,
        "out_of_scope":   oos,
        "severity":       args.severity,
        "output":         args.output,
        "captcha_key":    args.captcha_key or "",
        "shodan_key":     args.shodan_key  or "",
        "etherscan_key":  args.etherscan_key or "",
        "aws_profile":    args.aws_profile or "",
        "no_ai":          args.no_ai,
        "autopilot":      args.autopilot,
        "local_ai":       args.local_ai or "",
        "submit_format":  args.submit_format,
        "max_turns":      args.max_turns,
        "verbose":        args.verbose,
        "custom_headers": custom_headers,
        "oos_notes":      oos_notes,
        # v2.0
        "intel":            args.intel,
        "h1_handle":        args.h1_handle or "",
        "cicd":             args.cicd,
        "github":           args.github or "",
        "cicd_max_repos":   args.cicd_max_repos,
        "no_memory":        args.no_memory,
        "no_validate":      args.no_validate,
        "max_cost":         args.max_cost,
        # v2.1 — hunter-mode
        "js_analyze":       args.js_analyze,
        "differential":     args.differential,
        "focus":            args.focus or "",
        "feature":          args.feature or "",
        "auto_chain":       args.auto_chain,
        # v2.2 — God Mode
        "weaponize":        args.weaponize,
        "fingerprint":      args.fingerprint,
        "oob_port":         args.oob_port,
    }

    # Background mode — fork and exit parent
    if args.background:
        try:
            pid = os.fork()  # type: ignore[attr-defined]
            if pid > 0:
                print(f"[HUNTER] Running in background — PID {pid}")
                sys.exit(0)
            # Child: close stdin, detach
            os.setsid()  # type: ignore[attr-defined]
        except AttributeError:
            # os.fork() not available on Windows — ignore flag
            log("--background not supported on Windows, running in foreground.", level="warn")

    # Run the hunt
    result = run_hunt(
        target   = args.target,
        platform = args.platform,
        opts     = opts,
    )

    # Exit code: non-zero if any CRITICAL/HIGH found
    critical_high = sum(
        1 for f in result.get("findings", [])
        if f.get("severity") in ("CRITICAL", "HIGH")
    )
    sys.exit(1 if critical_high > 0 else 0)


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    main()
