"""
HUNTER — Exploit chain builder.

A confirmed bug A is rarely the highest-paying form of itself. The hunter mindset:
  * Open redirect alone = $0
  * Open redirect → OAuth code theft → ATO = $5K-$30K
  * SSRF DNS-only = $0
  * SSRF → 169.254.169.254 → IAM keys → ATO = $20K-$50K
  * Subdomain takeover alone = $500
  * Takeover + cookie scope abuse → session hijack across all subdomains = $5K-$25K
  * Self-XSS alone = $0
  * Self-XSS + CSRF login → stored XSS in admin panel → $5K-$50K

This module:
  1. Given a confirmed finding, suggests B-side bug classes to test next.
  2. Knows the canonical chain library and which probes to fire for each.
  3. Records "chain_path" on the finding so the report shows full impact.
"""

from __future__ import annotations

from typing import Callable, Any

# ── Chain library ─────────────────────────────────────────────────────────────
# Each entry: vuln_type pattern -> list of chain candidates.
# Chain candidate fields:
#   name      : short label
#   probes    : list of (template_name, params_lambda) — ready to fire
#   evidence_field : what to look for in the probe output to confirm chain
#   final_severity : if the chain confirms, set finding severity to this
#   final_impact   : human-readable narrative for the report

CHAIN_LIBRARY: dict[str, list[dict]] = {

    # ── Open redirect → OAuth token theft ────────────────────────────────
    r"open[\s-]?redirect": [
        {
            "name":   "OAuth code/token theft via redirect_uri",
            "probes": ["oauth_attack_chain"],
            "params": lambda f: {"AUTHORIZE_URL": f.get("location",""),
                                 "TOKEN_URL": "", "CLIENT_ID": "client",
                                 "REDIRECT_URI": f.get("location",""), "COOKIES": ""},
            "final_severity": "CRITICAL",
            "final_impact": ("Open redirect chained with OAuth flow allows attacker "
                             "to receive the victim's authorization code, exchanging "
                             "it for full account access (ATO)."),
        },
        {
            "name":   "Phishing trust-amplification (SSO + brand)",
            "probes": [],
            "params": lambda f: {},
            "final_severity": "MEDIUM",
            "final_impact": ("Open redirect on a trusted domain lets attackers "
                             "send phishing links that pass URL filters."),
        },
    ],

    # ── SSRF → cloud metadata → ATO ───────────────────────────────────────
    r"\bssrf\b": [
        {
            "name":   "Cloud-metadata IAM key extraction (AWS/GCP/Azure)",
            "probes": ["ssrf_bypass"],
            "params": lambda f: {"TARGET_URLS": [f.get("location","")],
                                 "COOKIES": "", "TOKEN": "", "OOB_DOMAIN": ""},
            "final_severity": "CRITICAL",
            "final_impact": ("SSRF reaches 169.254.169.254 and dumps IAM "
                             "credentials — full AWS/GCP account takeover."),
        },
        {
            "name":   "Internal Redis/Mongo/Elastic data exfiltration",
            "probes": ["ssrf_bypass"],
            "params": lambda f: {"TARGET_URLS": [f.get("location","")],
                                 "COOKIES": "", "TOKEN": "", "OOB_DOMAIN": ""},
            "final_severity": "HIGH",
            "final_impact": ("SSRF reaches internal datastores (Redis 6379, "
                             "Mongo 27017, Elasticsearch 9200) without auth."),
        },
    ],

    # ── Subdomain takeover → cookie/session attacks ───────────────────────
    r"subdomain.*takeover|takeover.*subdomain": [
        {
            "name":   "Cookie-scope hijack across parent domain",
            "probes": [],
            "params": lambda f: {},
            "final_severity": "CRITICAL",
            "final_impact": ("Takeover of *.target.com subdomain inherits "
                             "cookies scoped to .target.com — session hijack "
                             "across the entire app."),
        },
        {
            "name":   "OAuth redirect_uri claim",
            "probes": [],
            "params": lambda f: {},
            "final_severity": "CRITICAL",
            "final_impact": ("Taken-over subdomain registered as an OAuth "
                             "redirect_uri lets attacker receive auth codes."),
        },
    ],

    # ── XSS → ATO via session theft / forced action ───────────────────────
    r"\bxss\b|cross[\s-]?site.*scripting": [
        {
            "name":   "Session cookie exfiltration",
            "probes": [],
            "params": lambda f: {},
            "final_severity": "HIGH",
            "final_impact": ("Stored/reflected XSS exfiltrates document.cookie "
                             "to attacker domain — full account takeover."),
        },
        {
            "name":   "Forced email change (HttpOnly bypass)",
            "probes": [],
            "params": lambda f: {},
            "final_severity": "CRITICAL",
            "final_impact": ("XSS triggers fetch() to /api/user/email with "
                             "credentials:include — attacker takes over the "
                             "account even when cookies are HttpOnly."),
        },
        {
            "name":   "Stored XSS landing in admin panel = privilege escalation",
            "probes": [],
            "params": lambda f: {},
            "final_severity": "CRITICAL",
            "final_impact": ("Stored XSS in user-controlled field renders in "
                             "an admin-only view (support, moderation, audit "
                             "panel) → admin account takeover."),
        },
    ],

    # ── IDOR → ATO when /change-email or /reset-password is a sibling ─────
    r"idor|bola|insecure direct object|broken object level": [
        {
            "name":   "Email-change sibling = ATO",
            "probes": ["bola_at_scale"],
            "params": lambda f: {"ENDPOINT_TEMPLATE": f.get("location",""),
                                 "COOKIES_A":"", "TOKEN_A":"", "COOKIES_B":"",
                                 "TOKEN_B":"", "KNOWN_VICTIM_ID":"1",
                                 "SCAN_RANGE_FROM":1,"SCAN_RANGE_TO":50},
            "final_severity": "CRITICAL",
            "final_impact": ("IDOR + missing auth on the sibling email-change "
                             "endpoint enables full account takeover."),
        },
        {
            "name":   "Mass exfil of PII via ID enumeration",
            "probes": ["bola_at_scale"],
            "params": lambda f: {"ENDPOINT_TEMPLATE": f.get("location",""),
                                 "COOKIES_A":"", "TOKEN_A":"", "COOKIES_B":"",
                                 "TOKEN_B":"", "KNOWN_VICTIM_ID":"1",
                                 "SCAN_RANGE_FROM":1,"SCAN_RANGE_TO":500},
            "final_severity": "HIGH",
            "final_impact": ("Confirmed IDOR scaled across N records = mass "
                             "PII breach. GDPR/CCPA territory."),
        },
    ],

    # ── SQLi → RCE (INTO OUTFILE) or auth bypass ──────────────────────────
    r"sql.?inject(?:ion)?": [
        {
            "name":   "INTO OUTFILE → web shell",
            "probes": [],
            "params": lambda f: {},
            "final_severity": "CRITICAL",
            "final_impact": ("MySQL SQLi with FILE privilege writes a PHP shell "
                             "to webroot — instant RCE."),
        },
        {
            "name":   "Authentication bypass via UNION SELECT user data",
            "probes": [],
            "params": lambda f: {},
            "final_severity": "CRITICAL",
            "final_impact": ("SQLi extracts admin password hash → crack offline → "
                             "admin login."),
        },
    ],

    # ── CORS misconfig + credentials → cross-origin data theft ────────────
    r"\bcors\b": [
        {
            "name":   "Cross-origin authenticated data theft",
            "probes": ["cors_credentials_chain"],
            "params": lambda f: {"TARGET_URLS": [f.get("location","")],
                                 "COOKIES":"", "TOKEN":""},
            "final_severity": "HIGH",
            "final_impact": ("ACAO reflects evil origin + ACAC=true → attacker "
                             "page reads authenticated responses cross-origin."),
        },
    ],

    # ── Self-XSS + CSRF → stored ──────────────────────────────────────────
    r"self.?xss": [
        {
            "name":   "Self-XSS + CSRF login → stored",
            "probes": [],
            "params": lambda f: {},
            "final_severity": "MEDIUM",
            "final_impact": ("Self-XSS becomes attacker-against-victim by "
                             "force-logging victim into attacker-controlled "
                             "account, then hijacking real session post-XSS."),
        },
    ],

    # ── JWT issues compound to full ATO ──────────────────────────────────
    r"\bjwt\b|json.?web.?token": [
        {
            "name":   "Forge admin JWT → full ATO",
            "probes": ["jwt_advanced"],
            "params": lambda f: {"TARGET_URL": f.get("location",""),
                                 "TOKEN":"", "COOKIES":"",
                                 "ATTACKER_JKU":"", "PUBLIC_KEY":""},
            "final_severity": "CRITICAL",
            "final_impact": ("JWT validation flaw lets attacker forge any user's "
                             "token, including admins."),
        },
    ],

    # ── Cache poisoning → mass impact ─────────────────────────────────────
    r"cache.?poison": [
        {
            "name":   "XSS-via-cache-poison → impact every user of the cached page",
            "probes": [],
            "params": lambda f: {},
            "final_severity": "CRITICAL",
            "final_impact": ("Poisoned cache key serves attacker payload to every "
                             "user requesting the page — unauthenticated stored XSS."),
        },
    ],

    # ── Mass assignment → privilege escalation ────────────────────────────
    r"mass.?assign": [
        {
            "name":   "is_admin=true persisted → full admin",
            "probes": [],
            "params": lambda f: {},
            "final_severity": "CRITICAL",
            "final_impact": ("PATCH /me with `{is_admin:true}` persists — user "
                             "becomes admin without any approval flow."),
        },
    ],

    # ── Default credentials = full takeover ───────────────────────────────
    r"default.?cred": [
        {
            "name":   "Pivot from admin panel to internal network",
            "probes": [],
            "params": lambda f: {},
            "final_severity": "CRITICAL",
            "final_impact": ("Default credential gives admin → use admin tools "
                             "(SSH/file-manager/db-shell) to pivot internally."),
        },
    ],
}


# ── Public API ────────────────────────────────────────────────────────────────
def suggest_chains(finding: dict) -> list[dict]:
    """
    Given a confirmed finding, return a list of candidate chains.
    Each entry has: name, probes (template names), params (dict), final_severity,
    final_impact.
    """
    import re
    vt = (finding.get("vuln_type") or "").lower()
    out: list[dict] = []
    for pat, candidates in CHAIN_LIBRARY.items():
        if re.search(pat, vt):
            for cand in candidates:
                out.append({
                    "name":            cand["name"],
                    "probe_templates": cand["probes"],
                    "params":          cand["params"](finding),
                    "final_severity":  cand["final_severity"],
                    "final_impact":    cand["final_impact"],
                })
    return out


def chain_briefing(finding: dict) -> str:
    """Markdown block describing chain potential — injected back to Claude."""
    chains = suggest_chains(finding)
    if not chains:
        return ""
    lines = [f"## CHAIN OPPORTUNITIES — {finding.get('vuln_type','')}",
             "Confirmed bug A is in hand. To MAXIMISE bounty, escalate via:"]
    for ch in chains:
        lines.append(f"- **{ch['name']}** → {ch['final_severity']}")
        lines.append(f"  Impact: {ch['final_impact']}")
        if ch.get("probe_templates"):
            lines.append(f"  Probe with: load_exploit_template({ch['probe_templates'][0]}, ...)")
    lines.append("")
    lines.append("Test each chain candidate before writing the report — this is what "
                 "turns a Medium into a Critical.")
    return "\n".join(lines)


# ── Auto-chain executor ──────────────────────────────────────────────────────
# Fires chain probes automatically after a PASS-verdict finding lands.
# Returns enriched chain results that get attached to the original finding.

# Heuristic: words in the probe output that indicate the chain confirmed.
CONFIRM_SIGNALS = [
    # Cloud / SSRF
    "ami-id", "AccessKeyId", "iam/security-credentials", "169.254.169.254",
    "metadata.google", "computeMetadata", "redis_version", "elasticsearch",
    "cluster_name", "kubelet",
    # Files / RCE
    "root:x:", "/etc/passwd", "uid=", "groups=", "[extensions]",
    # Auth / OAuth
    "access_token", "id_token", "code=", "evil.com",
    # Generic confirmations from our own templates
    "CONFIRMED", '"confirmed": true', '"severity": "CRITICAL"',
    '"severity": "HIGH"', "BYPASS", "PWN_HUNTER",
]


def _extract_urls(text: str) -> list[str]:
    import re
    return re.findall(r"https?://[^\s\"'<>)]+", text or "")


def auto_execute_chains(finding: dict,
                        dispatcher,
                        findings_list: list,
                        output_dir: str,
                        scope: list[str] | None = None,
                        oos: list[str] | None = None,
                        max_chains: int = 4) -> list[dict]:
    """
    For a confirmed finding, run each canonical chain probe and report results.

    Args:
        finding         : the confirmed finding dict (must have request_url or location)
        dispatcher      : a callable matching ai._dispatch(name, inputs, findings,
                          output_dir, context) — typically passed in from the AI loop
        findings_list   : the live findings list (so any newly-saved chain findings
                          get captured)
        output_dir      : directory to write chain artefacts into
        scope, oos      : scope guards (used by dispatcher's http_request)
        max_chains      : hard limit on chains attempted per finding

    Returns:
        list[dict] — one entry per chain attempted, with confirmation status.
        Mutates `finding` in-place: bumps severity if a chain confirms,
        appends `chain_outcomes` field for the report.
    """
    import json

    base_url = finding.get("request_url") or finding.get("location") or ""
    if not base_url:
        return []

    candidates = suggest_chains(finding)[:max_chains]
    if not candidates:
        return []

    outcomes: list[dict] = []
    context = {"target": base_url, "scope": scope or [], "oos": oos or [], "memory": None}

    for cand in candidates:
        templates = cand.get("probe_templates") or []
        if not templates:
            outcomes.append({
                "name": cand["name"],
                "executed": False,
                "reason": "Manual chain — no automated probe template",
                "final_severity": cand["final_severity"],
                "final_impact":   cand["final_impact"],
            })
            continue

        for tname in templates[:1]:  # one probe per chain
            params = dict(cand.get("params") or {})
            # Smart param fill — pull URLs from finding if template needs them
            for k in list(params.keys()):
                if not params[k]:
                    if k in ("TARGET_URL", "AUTHORIZE_URL", "PRIVATE_URL", "ENDPOINT_TEMPLATE"):
                        params[k] = base_url
                    elif k in ("TARGET_URLS",):
                        params[k] = [base_url]

            try:
                result_json = dispatcher("load_exploit_template",
                                         {"template": tname, "params": params, "run": True},
                                         findings_list, output_dir, context)
                try:
                    parsed = json.loads(result_json)
                except Exception:
                    parsed = {"raw": result_json}
                output_blob = (parsed.get("output", "") or "")[:6000]

                confirmed = any(sig in output_blob for sig in CONFIRM_SIGNALS)
                outcome = {
                    "name":             cand["name"],
                    "template":         tname,
                    "executed":         True,
                    "confirmed":        confirmed,
                    "final_severity":   cand["final_severity"],
                    "final_impact":     cand["final_impact"],
                    "evidence_excerpt": output_blob[:1500],
                }
                outcomes.append(outcome)

                if confirmed:
                    # Severity bump — only upgrade, never downgrade
                    SEV_RANK = {"INFO":0,"LOW":1,"MEDIUM":2,"HIGH":3,"CRITICAL":4}
                    cur = SEV_RANK.get(finding.get("severity",""), 0)
                    new = SEV_RANK.get(cand["final_severity"], cur)
                    if new > cur:
                        finding["severity"] = cand["final_severity"]
                        finding["chain_promoted_severity"] = True
                    finding.setdefault("chained_impact_lines", []).append(
                        f"{cand['name']} → {cand['final_severity']} — {cand['final_impact']}")
                    break  # stop iterating chains once one confirms
            except Exception as e:
                outcomes.append({
                    "name": cand["name"], "template": tname,
                    "executed": True, "error": str(e),
                })

    finding["chain_outcomes"] = outcomes
    return outcomes
