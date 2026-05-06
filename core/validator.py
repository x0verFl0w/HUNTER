"""
HUNTER — 7-Question Gate validator.

Runs in real time on every save_finding() call so weak findings never make it
into the HTML report or submission pack.

Returns: (verdict, gate_failed, reasons)
  verdict      : "PASS" | "KILL" | "DOWNGRADE" | "CHAIN_REQUIRED"
  gate_failed  : 0 if PASS, else 1-7
  reasons      : list[str]
"""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlparse

# Bug classes that ARE NEVER paid standalone — must be chained or downgraded
ALWAYS_REJECTED_PATTERNS = [
    (r"missing.*(csp|hsts|x-frame|x-content)", "missing security header alone"),
    (r"missing.*(security|content-security).*header", "missing security header alone"),
    (r"graphql.*introspection.*(?!.*chain|.*expos)", "GraphQL introspection alone"),
    (r"self[\s-]?xss", "self-XSS"),
    (r"(?<!stored.)open redirect(?!.*oauth|.*chain|.*token)", "open redirect alone"),
    (r"ssrf.*dns.*only", "SSRF DNS-only"),
    (r"logout csrf", "logout CSRF"),
    (r"(?:cookie.*(?:flag|secure|httponly).*missing|missing.*(?:secure|httponly).*flag)",
     "cookie flag missing alone"),
    (r"(?:banner|version)\s+(?:disclosure|leak)", "banner/version disclosure alone"),
    (r"clickjack(?!.*sensitive|.*account|.*money|.*payment)",
     "clickjacking on non-sensitive action"),
    (r"username\s+enumer", "username enumeration"),
    (r"email\s+enumer", "email enumeration"),
    (r"outdated.*librar(?!.*cve|.*exploit|.*rce)", "outdated library without exploit"),
]

THEORETICAL_LANGUAGE = [
    r"\bcould potentially\b", r"\bmay allow\b", r"\bmight\b",
    r"\bcould lead to\b", r"\bcould be chained\b",
    r"\btheoretically\b", r"\bif an attacker were able\b",
    r"\bin certain circumstances\b", r"\bunder specific conditions\b",
]

# Severities that don't need provable impact to count as worth submitting
HIGH_VALUE_SEVERITIES = {"CRITICAL", "HIGH"}


def _has_http_request_evidence(evidence: str) -> bool:
    """Does the evidence contain something that looks like an HTTP request/response?"""
    if not evidence:
        return False
    e = evidence.lower()
    signals = [
        "http/1.", "host:", "user-agent:", "authorization:",
        "get /", "post /", "put /", "delete /", "patch /",
        "curl ", "200 ok", "302 found", "401 unauthor", "403 forbid",
        "set-cookie:", "content-type:",
        '"status":', '"url":',
    ]
    return any(s in e for s in signals)


def _has_url_evidence(evidence: str, location: str) -> bool:
    """Either evidence or location should reference a real URL."""
    for blob in (evidence, location):
        if blob and re.search(r"https?://[^\s\"'<>]+", blob):
            return True
    return False


def _location_in_scope(location: str, scope: list[str], oos: list[str]) -> tuple[bool, str]:
    """Match the finding's location against scope/OOS lists."""
    if not location:
        return True, ""  # can't disprove
    loc_lower = location.lower()
    host = ""
    parsed = urlparse(loc_lower if "://" in loc_lower else f"http://{loc_lower}")
    host = parsed.hostname or ""

    # OOS first
    for entry in (oos or []):
        e = entry.strip().lower().lstrip("*.")
        if not e:
            continue
        if e in loc_lower or (host and e in host):
            return False, f"matches out-of-scope '{entry}'"

    # If a scope list is provided, location must match at least one entry
    if scope:
        for entry in scope:
            e = entry.strip().lower().lstrip("*.")
            if not e:
                continue
            if e in loc_lower or (host and (host == e or host.endswith("." + e))):
                return True, ""
        return False, "location does not match any scope entry"

    return True, ""


def _matches_always_rejected(vuln_type: str, description: str) -> tuple[bool, str]:
    haystack = f"{vuln_type} {description}".lower()
    for pat, reason in ALWAYS_REJECTED_PATTERNS:
        if re.search(pat, haystack):
            return True, reason
    return False, ""


def _is_theoretical(description: str) -> tuple[bool, str]:
    if not description:
        return False, ""
    for pat in THEORETICAL_LANGUAGE:
        if re.search(pat, description, re.IGNORECASE):
            return True, f"theoretical language: '{pat}'"
    return False, ""


def validate(
    finding: dict,
    scope: list[str] | None = None,
    oos: list[str] | None = None,
    program_oos_classes: list[str] | None = None,
) -> dict:
    """
    Run the 7-Question Gate against a finding.

    Returns dict:
      verdict      : PASS | KILL | DOWNGRADE | CHAIN_REQUIRED
      gate_failed  : 0 (PASS) or first failing question 1-7
      reasons      : list[str] human-readable
      severity_adj : str | None — suggested severity downgrade (e.g. "INFO")
    """
    reasons: list[str] = []
    sev_adj: str | None = None

    severity    = (finding.get("severity") or "INFO").upper()
    vuln_type   = finding.get("vuln_type") or ""
    location    = finding.get("location") or ""
    description = finding.get("description") or ""
    evidence    = finding.get("evidence") or ""

    # Q1: Has working PoC / immediate exploitability
    if not evidence or len(evidence) < 30:
        reasons.append("Q1: evidence too thin (<30 chars) — no working PoC")
        return {"verdict": "KILL", "gate_failed": 1, "reasons": reasons, "severity_adj": None}
    if not (_has_http_request_evidence(evidence) or _has_url_evidence(evidence, location)):
        reasons.append("Q1: no concrete HTTP request/URL in evidence — looks theoretical")
        return {"verdict": "DOWNGRADE", "gate_failed": 1,
                "reasons": reasons, "severity_adj": "INFO"}

    # Q2: Program alignment — bug class on accepted list (heuristic)
    if program_oos_classes:
        for cls in program_oos_classes:
            if cls.lower() in vuln_type.lower():
                reasons.append(f"Q2: vuln class '{cls}' is on this program's exclusion list")
                return {"verdict": "KILL", "gate_failed": 2,
                        "reasons": reasons, "severity_adj": None}

    # Q3: Scope verification
    in_scope, why = _location_in_scope(location, scope or [], oos or [])
    if not in_scope:
        reasons.append(f"Q3: out of scope — {why}")
        return {"verdict": "KILL", "gate_failed": 3, "reasons": reasons, "severity_adj": None}

    # Q4: Access requirements — heuristic for >2 prerequisites
    pre_indicators = [
        "admin must", "victim must", "user must", "requires admin",
        "requires authenticated", "requires both", "if attacker has",
        "with knowledge of", "if user clicks", "user interaction",
    ]
    desc_lower = description.lower()
    pre_count = sum(1 for ind in pre_indicators if ind in desc_lower)
    if pre_count >= 3:
        reasons.append(f"Q4: requires {pre_count} preconditions — too many")
        sev_adj = "LOW"

    # Q5: Novelty — heuristic for 'documented' / 'known issue'
    if re.search(r"\b(documented|known issue|already disclosed|public knowledge)\b",
                 desc_lower):
        reasons.append("Q5: appears already documented/disclosed")
        return {"verdict": "DOWNGRADE", "gate_failed": 5,
                "reasons": reasons, "severity_adj": "INFO"}

    # Q6: Provable impact — theoretical language detector
    is_theo, why = _is_theoretical(description)
    if is_theo:
        reasons.append(f"Q6: {why}")
        if severity in HIGH_VALUE_SEVERITIES:
            sev_adj = "MEDIUM"
        else:
            return {"verdict": "DOWNGRADE", "gate_failed": 6,
                    "reasons": reasons, "severity_adj": "INFO"}

    # Q7: Always-rejected list
    rejected, why = _matches_always_rejected(vuln_type, description)
    if rejected:
        reasons.append(f"Q7: bug class on always-rejected list ({why})")
        if "alone" in why or "without" in why:
            return {"verdict": "CHAIN_REQUIRED", "gate_failed": 7,
                    "reasons": reasons, "severity_adj": "INFO"}
        return {"verdict": "KILL", "gate_failed": 7, "reasons": reasons, "severity_adj": None}

    # All gates passed (possibly with a severity adjustment)
    if sev_adj:
        return {"verdict": "DOWNGRADE", "gate_failed": 0,
                "reasons": reasons, "severity_adj": sev_adj}
    return {"verdict": "PASS", "gate_failed": 0, "reasons": reasons or ["all 7 gates passed"],
            "severity_adj": None}


def apply_verdict(finding: dict, verdict: dict) -> dict:
    """Apply the verdict back onto the finding (mutates and returns it)."""
    v = verdict.get("verdict", "PASS")
    finding["validation_verdict"] = v
    finding["validation_reasons"] = verdict.get("reasons", [])
    if v == "DOWNGRADE" and verdict.get("severity_adj"):
        finding["severity"] = verdict["severity_adj"]
        finding["downgraded_from"] = finding.get("severity")
    finding["validated"] = True
    finding["confirmed"] = (v == "PASS")
    return finding


def filter_findings(findings: list[dict], scope: list[str] | None = None,
                    oos: list[str] | None = None,
                    program_oos_classes: list[str] | None = None,
                    drop_killed: bool = True) -> tuple[list[dict], list[dict]]:
    """
    Run validate() on every finding. Returns (kept, dropped).
    DOWNGRADE findings are kept (with adjusted severity).
    KILL findings are dropped iff drop_killed=True; otherwise kept as INFO.
    """
    kept: list[dict] = []
    dropped: list[dict] = []
    for f in findings:
        v = validate(f, scope=scope, oos=oos, program_oos_classes=program_oos_classes)
        apply_verdict(f, v)
        if v["verdict"] == "KILL":
            if drop_killed:
                dropped.append(f)
                continue
            f["severity"] = "INFO"
        kept.append(f)
    return kept, dropped
