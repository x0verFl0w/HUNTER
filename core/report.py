"""
HUNTER — HTML report generator.

Produces a self-contained, dark-themed HTML report for a single bug-bounty
engagement session.

Usage:
    from hunter.core.report import add_finding, generate_html_report

    findings = []
    add_finding(findings, "HIGH", "Reflected XSS",
                "https://example.com/search?q=<script>",
                "User input reflected without encoding.",
                evidence="<script>alert(1)</script> rendered in response.",
                recommendation="Encode all user-controlled output.")

    path = generate_html_report(
        target="example.com",
        platform="web",
        program="HackerOne — Example Corp",
        duration_s=312,
        findings=findings,
        recon_summary={"subfinder": "47 subdomains", "httpx": "12 live hosts"},
        output_dir="/tmp/hunter_reports",
    )
    print(path)
"""

import html
import os
from datetime import datetime
from typing import Dict, List, Optional

# ---------------------------------------------------------------------------
# Severity ordering and colours
# ---------------------------------------------------------------------------

SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]

SEVERITY_COLOURS: Dict[str, Dict[str, str]] = {
    "CRITICAL": {"badge": "#da2d37", "text": "#ff6b73", "bg": "rgba(218,45,55,0.12)"},
    "HIGH":     {"badge": "#e8622a", "text": "#ff9166", "bg": "rgba(232,98,42,0.12)"},
    "MEDIUM":   {"badge": "#d4a017", "text": "#ffd166", "bg": "rgba(212,160,23,0.12)"},
    "LOW":      {"badge": "#3a86c8", "text": "#74b9ff", "bg": "rgba(58,134,200,0.12)"},
    "INFO":     {"badge": "#4a7fa5", "text": "#93c4de", "bg": "rgba(74,127,165,0.12)"},
}

# ---------------------------------------------------------------------------
# Public helpers
# ---------------------------------------------------------------------------

def add_finding(
    findings_list: list,
    severity: str,
    vuln_type: str,
    location: str,
    description: str,
    evidence: str = "",
    recommendation: str = "",
) -> dict:
    """
    Build a structured finding dict, append it to *findings_list*, and
    return it.

    Parameters
    ----------
    findings_list   : list to append to (mutated in-place)
    severity        : one of CRITICAL / HIGH / MEDIUM / LOW / INFO
    vuln_type       : short vulnerability class label (e.g. "Reflected XSS")
    location        : URL, file path, or other identifier of the affected asset
    description     : human-readable description of the issue
    evidence        : raw output / PoC / snippet supporting the finding
    recommendation  : remediation guidance
    """
    severity = severity.upper().strip()
    if severity not in SEVERITY_ORDER:
        severity = "INFO"

    finding = {
        "severity":       severity,
        "vuln_type":      vuln_type,
        "location":       location,
        "description":    description,
        "evidence":       evidence,
        "recommendation": recommendation,
        "id":             len(findings_list) + 1,
    }
    findings_list.append(finding)
    return finding


# ---------------------------------------------------------------------------
# HTML generation
# ---------------------------------------------------------------------------

def _h(s) -> str:
    """HTML-escape a value coerced to string."""
    return html.escape(str(s) if s is not None else "")


def _severity_counts(findings: List[dict]) -> Dict[str, int]:
    counts = {s: 0 for s in SEVERITY_ORDER}
    for f in findings:
        sev = f.get("severity", "INFO").upper()
        if sev in counts:
            counts[sev] += 1
    return counts


def _fmt_duration(seconds: float) -> str:
    seconds = int(seconds)
    h, rem = divmod(seconds, 3600)
    m, s   = divmod(rem, 60)
    parts  = []
    if h:
        parts.append(f"{h}h")
    if m:
        parts.append(f"{m}m")
    parts.append(f"{s}s")
    return " ".join(parts) if parts else "0s"


def _build_css() -> str:
    return """
    *, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }

    :root {
        --bg:           #080b14;
        --bg2:          #0d1120;
        --bg3:          #131929;
        --border:       #1e2a40;
        --text:         #e8f0ff;
        --text-muted:   #8899bb;
        --accent:       #da2d37;
        --accent-glow:  rgba(218, 45, 55, 0.25);
        --font-mono:    'Cascadia Code', 'Fira Code', 'Consolas', monospace;
        --font-sans:    'Segoe UI', 'Inter', system-ui, sans-serif;
        --radius:       6px;
        --radius-lg:    10px;
    }

    html { scroll-behavior: smooth; }

    body {
        background: var(--bg);
        color: var(--text);
        font-family: var(--font-sans);
        font-size: 14px;
        line-height: 1.6;
        padding: 0 0 60px;
    }

    /* ── Top banner ──────────────────────────────────────── */
    .banner {
        background: linear-gradient(135deg, #0d0010 0%, #100020 40%, #0a0018 100%);
        border-bottom: 2px solid var(--accent);
        box-shadow: 0 0 40px var(--accent-glow);
        padding: 32px 48px 28px;
        position: relative;
        overflow: hidden;
    }
    .banner::before {
        content: '';
        position: absolute;
        inset: 0;
        background: repeating-linear-gradient(
            90deg,
            transparent,
            transparent 60px,
            rgba(218,45,55,0.03) 60px,
            rgba(218,45,55,0.03) 61px
        );
        pointer-events: none;
    }
    .banner-title {
        font-size: 28px;
        font-weight: 700;
        letter-spacing: 3px;
        color: var(--accent);
        text-shadow: 0 0 20px var(--accent-glow);
        text-transform: uppercase;
    }
    .banner-subtitle {
        font-size: 13px;
        color: var(--text-muted);
        margin-top: 4px;
        letter-spacing: 1px;
    }

    /* ── Layout container ────────────────────────────────── */
    .container { max-width: 1200px; margin: 0 auto; padding: 0 32px; }

    /* ── Meta grid ───────────────────────────────────────── */
    .meta-grid {
        display: grid;
        grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
        gap: 12px;
        margin: 28px 0;
    }
    .meta-card {
        background: var(--bg2);
        border: 1px solid var(--border);
        border-radius: var(--radius);
        padding: 14px 18px;
    }
    .meta-card .label {
        font-size: 10px;
        letter-spacing: 1.5px;
        text-transform: uppercase;
        color: var(--text-muted);
        margin-bottom: 4px;
    }
    .meta-card .value {
        font-size: 15px;
        font-weight: 600;
        color: var(--text);
        word-break: break-all;
    }

    /* ── Section headings ────────────────────────────────── */
    .section-heading {
        font-size: 12px;
        font-weight: 700;
        letter-spacing: 2px;
        text-transform: uppercase;
        color: var(--accent);
        border-bottom: 1px solid var(--border);
        padding-bottom: 8px;
        margin: 36px 0 18px;
    }

    /* ── Severity badges ─────────────────────────────────── */
    .badge {
        display: inline-block;
        font-size: 10px;
        font-weight: 700;
        letter-spacing: 1px;
        text-transform: uppercase;
        padding: 3px 9px;
        border-radius: 3px;
        white-space: nowrap;
    }
    .badge-CRITICAL { background: rgba(218,45,55,0.2);  color: #ff6b73; border: 1px solid #da2d37; }
    .badge-HIGH     { background: rgba(232,98,42,0.2);  color: #ff9166; border: 1px solid #e8622a; }
    .badge-MEDIUM   { background: rgba(212,160,23,0.2); color: #ffd166; border: 1px solid #d4a017; }
    .badge-LOW      { background: rgba(58,134,200,0.2); color: #74b9ff; border: 1px solid #3a86c8; }
    .badge-INFO     { background: rgba(74,127,165,0.2); color: #93c4de; border: 1px solid #4a7fa5; }

    /* ── Severity summary bar ────────────────────────────── */
    .sev-bar {
        display: flex;
        gap: 12px;
        flex-wrap: wrap;
        margin-bottom: 24px;
    }
    .sev-pill {
        display: flex;
        align-items: center;
        gap: 8px;
        background: var(--bg2);
        border: 1px solid var(--border);
        border-radius: 50px;
        padding: 6px 16px 6px 6px;
    }
    .sev-pill .dot {
        width: 10px; height: 10px;
        border-radius: 50%;
    }
    .sev-pill .sev-label { font-size: 11px; font-weight: 600; color: var(--text-muted); }
    .sev-pill .sev-count { font-size: 15px; font-weight: 700; }

    /* ── Findings table ──────────────────────────────────── */
    .findings-table {
        width: 100%;
        border-collapse: collapse;
        font-size: 13px;
    }
    .findings-table thead tr {
        background: var(--bg3);
        text-align: left;
    }
    .findings-table th {
        padding: 10px 14px;
        font-size: 10px;
        letter-spacing: 1.5px;
        text-transform: uppercase;
        color: var(--text-muted);
        border-bottom: 1px solid var(--border);
        white-space: nowrap;
    }
    .findings-table td {
        padding: 10px 14px;
        border-bottom: 1px solid var(--border);
        vertical-align: top;
    }
    .findings-table tbody tr:hover { background: var(--bg3); cursor: pointer; }
    .findings-table .loc {
        font-family: var(--font-mono);
        font-size: 11px;
        color: var(--text-muted);
        max-width: 320px;
        overflow: hidden;
        text-overflow: ellipsis;
        white-space: nowrap;
    }

    /* ── Expandable detail rows ──────────────────────────── */
    .detail-row { display: none; }
    .detail-row.open { display: table-row; }
    .detail-cell {
        padding: 0 14px 14px 14px !important;
        border-bottom: 1px solid var(--border);
    }
    .detail-inner {
        background: var(--bg2);
        border: 1px solid var(--border);
        border-radius: var(--radius);
        padding: 16px;
        display: grid;
        grid-template-columns: 1fr 1fr;
        gap: 16px;
    }
    @media (max-width: 700px) { .detail-inner { grid-template-columns: 1fr; } }
    .detail-block h4 {
        font-size: 10px;
        letter-spacing: 1.5px;
        text-transform: uppercase;
        color: var(--text-muted);
        margin-bottom: 6px;
    }
    .detail-block p, .detail-block pre {
        font-size: 12px;
        color: var(--text);
        line-height: 1.6;
    }
    .detail-block pre {
        font-family: var(--font-mono);
        background: var(--bg);
        border: 1px solid var(--border);
        border-radius: var(--radius);
        padding: 10px 12px;
        overflow-x: auto;
        white-space: pre-wrap;
        word-break: break-all;
        max-height: 220px;
    }
    .detail-block.full-width { grid-column: 1 / -1; }

    /* ── Recon summary ───────────────────────────────────── */
    .recon-grid {
        display: grid;
        grid-template-columns: repeat(auto-fill, minmax(260px, 1fr));
        gap: 10px;
    }
    .recon-card {
        background: var(--bg2);
        border: 1px solid var(--border);
        border-radius: var(--radius);
        padding: 12px 16px;
        display: flex;
        align-items: flex-start;
        gap: 12px;
    }
    .recon-card .tool-name {
        font-family: var(--font-mono);
        font-size: 12px;
        font-weight: 600;
        color: var(--accent);
        white-space: nowrap;
        min-width: 90px;
    }
    .recon-card .tool-result {
        font-size: 12px;
        color: var(--text-muted);
        line-height: 1.5;
        word-break: break-word;
    }

    /* ── Empty state ─────────────────────────────────────── */
    .empty {
        text-align: center;
        padding: 48px 0;
        color: var(--text-muted);
        font-size: 13px;
    }

    /* ── Footer ──────────────────────────────────────────── */
    .footer {
        margin-top: 64px;
        padding: 20px 48px;
        border-top: 1px solid var(--border);
        font-size: 11px;
        color: var(--text-muted);
        text-align: center;
    }
    """


def _build_js() -> str:
    return """
    function toggleDetail(rowId) {
        var row = document.getElementById('detail-' + rowId);
        if (!row) return;
        row.classList.toggle('open');
    }
    """


def _sev_dot_color(sev: str) -> str:
    return SEVERITY_COLOURS.get(sev, SEVERITY_COLOURS["INFO"])["badge"]


def _sev_text_color(sev: str) -> str:
    return SEVERITY_COLOURS.get(sev, SEVERITY_COLOURS["INFO"])["text"]


def generate_html_report(
    target: str,
    platform: str,
    program: str,
    duration_s: float,
    findings: List[dict],
    recon_summary: Dict[str, str],
    output_dir: str,
) -> str:
    """
    Generate a dark-themed HTML report for a HUNTER engagement session.

    Parameters
    ----------
    target        : primary target (hostname, IP, package name, etc.)
    platform      : engagement platform/type (e.g. "web", "android")
    program       : bug-bounty program name or description
    duration_s    : total scan duration in seconds
    findings      : list of finding dicts produced by add_finding()
    recon_summary : mapping of tool_name -> one-line result summary
    output_dir    : directory where the HTML file will be saved

    Returns
    -------
    str : absolute path to the saved HTML file
    """
    os.makedirs(output_dir, exist_ok=True)

    now      = datetime.now()
    date_str = now.strftime("%Y-%m-%d %H:%M:%S")
    slug     = "".join(c if c.isalnum() or c in "-_." else "_" for c in target)
    filename = f"hunter_{slug}_{now.strftime('%Y%m%d_%H%M%S')}.html"
    path     = os.path.join(output_dir, filename)

    counts = _severity_counts(findings)

    # Sort findings by severity then by id
    sev_rank = {s: i for i, s in enumerate(SEVERITY_ORDER)}
    sorted_findings = sorted(
        findings,
        key=lambda f: (sev_rank.get(f.get("severity", "INFO"), 99), f.get("id", 0)),
    )

    # ------------------------------------------------------------------ #
    # Build HTML pieces
    # ------------------------------------------------------------------ #

    # Severity summary pills
    pill_html = ""
    for sev in SEVERITY_ORDER:
        n = counts[sev]
        dot_col  = _sev_dot_color(sev)
        text_col = _sev_text_color(sev)
        pill_html += (
            f'<div class="sev-pill">'
            f'<span class="dot" style="background:{dot_col}"></span>'
            f'<span class="sev-label">{_h(sev)}</span>'
            f'<span class="sev-count" style="color:{text_col}">{n}</span>'
            f'</div>\n'
        )

    # Findings table rows
    if not sorted_findings:
        table_html = '<p class="empty">No findings recorded.</p>'
    else:
        rows = ""
        for f in sorted_findings:
            fid  = f.get("id", 0)
            sev  = f.get("severity", "INFO")
            vt   = _h(f.get("vuln_type", ""))
            loc  = _h(f.get("location", ""))
            desc = _h(f.get("description", ""))
            ev   = _h(f.get("evidence", ""))
            rec  = _h(f.get("recommendation", ""))

            # Summary row (clickable)
            rows += (
                f'<tr onclick="toggleDetail({fid})">'
                f'<td><span class="badge badge-{sev}">{_h(sev)}</span></td>'
                f'<td>{vt}</td>'
                f'<td><span class="loc" title="{loc}">{loc}</span></td>'
                f'<td>{desc[:160] + ("…" if len(desc) > 160 else "")}</td>'
                f'</tr>\n'
            )

            # Detail row (hidden by default, toggled by click)
            ev_block = (
                f'<div class="detail-block">'
                f'<h4>Evidence / PoC</h4>'
                f'<pre>{ev if ev else "—"}</pre>'
                f'</div>' if ev else
                f'<div class="detail-block"><h4>Evidence / PoC</h4><p>—</p></div>'
            )
            rec_block = (
                f'<div class="detail-block">'
                f'<h4>Recommendation</h4>'
                f'<p>{rec if rec else "—"}</p>'
                f'</div>'
            )
            desc_block = (
                f'<div class="detail-block full-width">'
                f'<h4>Full Description</h4>'
                f'<p>{_h(f.get("description", ""))}</p>'
                f'</div>'
            )
            rows += (
                f'<tr id="detail-{fid}" class="detail-row">'
                f'<td class="detail-cell" colspan="4">'
                f'<div class="detail-inner">'
                f'{desc_block}'
                f'{ev_block}'
                f'{rec_block}'
                f'</div>'
                f'</td>'
                f'</tr>\n'
            )

        table_html = (
            '<table class="findings-table">'
            '<thead><tr>'
            '<th>Severity</th><th>Type</th><th>Location</th><th>Description</th>'
            '</tr></thead>'
            f'<tbody>{rows}</tbody>'
            '</table>'
        )

    # Recon summary cards
    if recon_summary:
        recon_cards = ""
        for tool, result in recon_summary.items():
            recon_cards += (
                f'<div class="recon-card">'
                f'<span class="tool-name">{_h(tool)}</span>'
                f'<span class="tool-result">{_h(result)}</span>'
                f'</div>\n'
            )
        recon_html = f'<div class="recon-grid">{recon_cards}</div>'
    else:
        recon_html = '<p class="empty">No recon data recorded.</p>'

    total_findings = len(findings)
    duration_fmt   = _fmt_duration(duration_s)

    # ------------------------------------------------------------------ #
    # Assemble full document
    # ------------------------------------------------------------------ #
    html_doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>HUNTER Report — {_h(target)}</title>
<style>
{_build_css()}
</style>
</head>
<body>

<!-- ── Banner ─────────────────────────────────────────────────────── -->
<div class="banner">
  <div class="container">
    <div class="banner-title">HUNTER</div>
    <div class="banner-subtitle">Bug Bounty Intelligence Report &nbsp;|&nbsp; {_h(date_str)}</div>
  </div>
</div>

<div class="container">

  <!-- ── Meta cards ───────────────────────────────────────────────── -->
  <div class="meta-grid">
    <div class="meta-card">
      <div class="label">Target</div>
      <div class="value">{_h(target)}</div>
    </div>
    <div class="meta-card">
      <div class="label">Platform</div>
      <div class="value">{_h(platform.capitalize())}</div>
    </div>
    <div class="meta-card">
      <div class="label">Program</div>
      <div class="value">{_h(program)}</div>
    </div>
    <div class="meta-card">
      <div class="label">Duration</div>
      <div class="value">{_h(duration_fmt)}</div>
    </div>
    <div class="meta-card">
      <div class="label">Total Findings</div>
      <div class="value">{total_findings}</div>
    </div>
    <div class="meta-card">
      <div class="label">Generated</div>
      <div class="value">{_h(date_str)}</div>
    </div>
  </div>

  <!-- ── Severity summary ─────────────────────────────────────────── -->
  <div class="section-heading">Severity Summary</div>
  <div class="sev-bar">
    {pill_html}
  </div>

  <!-- ── Findings ─────────────────────────────────────────────────── -->
  <div class="section-heading">Findings &nbsp;<span style="font-weight:400;color:var(--text-muted)">(click row to expand)</span></div>
  {table_html}

  <!-- ── Recon summary ────────────────────────────────────────────── -->
  <div class="section-heading">Recon Summary</div>
  {recon_html}

</div><!-- /container -->

<div class="footer">
  Generated by HUNTER &nbsp;|&nbsp; {_h(date_str)} &nbsp;|&nbsp; Target: {_h(target)}
</div>

<script>
{_build_js()}
</script>

</body>
</html>
"""

    with open(path, "w", encoding="utf-8") as fh:
        fh.write(html_doc)

    return os.path.abspath(path)
