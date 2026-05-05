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
    print(c("Bug Bounty Hunting Toolkit v1.0", "cyan"), flush=True)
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
