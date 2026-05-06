"""
HUNTER — CI/CD attack-surface scanner.

Detects high-impact vulnerabilities in public GitHub Actions workflows:
  * pull_request_target + checkout of PR head    → secret exfiltration
  * Expression injection in `run:` blocks         → arbitrary command execution
  * Self-hosted runners without isolation         → escape to org infra
  * Artifact downloads without integrity checks   → supply-chain poisoning
  * Hardcoded secrets / tokens in workflow YAML
  * Overly permissive GITHUB_TOKEN usage

Usage:
    from core.cicd import scan_repo, scan_org, scan_workflow_file
    findings = scan_repo("https://github.com/foo/bar")
    findings = scan_org("foo")           # scans all public repos in an org
    findings = scan_workflow_file("/path/to/.github/workflows/ci.yml")
"""

from __future__ import annotations

import json
import os
import re
import tempfile
import urllib.parse
import urllib.request
from typing import Any

from core.logger import c, log

_GH_API = "https://api.github.com"
_TIMEOUT = 15
_UA = "Mozilla/5.0 (HUNTER cicd-scanner)"


def _gh_headers() -> dict[str, str]:
    h = {"Accept": "application/vnd.github+json", "User-Agent": _UA}
    tok = os.environ.get("GITHUB_TOKEN", "")
    if tok:
        h["Authorization"] = f"Bearer {tok}"
    return h


def _gh_get(url: str) -> Any | None:
    req = urllib.request.Request(url, headers=_gh_headers())
    try:
        with urllib.request.urlopen(req, timeout=_TIMEOUT) as r:
            return json.loads(r.read().decode("utf-8", errors="replace"))
    except Exception as exc:
        log(f"cicd: gh_get {url[:80]} failed: {exc}", level="warn")
        return None


def _gh_get_raw(url: str) -> str:
    req = urllib.request.Request(url, headers=_gh_headers())
    try:
        with urllib.request.urlopen(req, timeout=_TIMEOUT) as r:
            return r.read().decode("utf-8", errors="replace")
    except Exception:
        return ""


# ── Vulnerability rules ──────────────────────────────────────────────────────

DANGEROUS_TRIGGERS = ("pull_request_target", "issue_comment", "issues", "fork")

EXPR_INJECTION_CONTEXTS = [
    r"github\.event\.issue\.title",
    r"github\.event\.issue\.body",
    r"github\.event\.pull_request\.title",
    r"github\.event\.pull_request\.body",
    r"github\.event\.pull_request\.head\.ref",
    r"github\.event\.comment\.body",
    r"github\.event\.review\.body",
    r"github\.event\.review_comment\.body",
    r"github\.event\.commits\..*\.message",
    r"github\.event\.head_commit\.message",
    r"github\.head_ref",
]

SECRET_PATTERNS = [
    (r"AKIA[0-9A-Z]{16}", "AWS Access Key"),
    (r"(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{36,}", "GitHub PAT"),
    (r"xox[baprs]-[A-Za-z0-9-]{10,}", "Slack token"),
    (r"sk-[A-Za-z0-9]{20,}", "OpenAI/API key prefix"),
    (r"-----BEGIN (?:RSA|EC|OPENSSH|DSA) PRIVATE KEY-----", "Private key"),
    (r"AIza[0-9A-Za-z_-]{35}", "Google API key"),
]


def _finding(severity: str, vuln_type: str, location: str, description: str,
             evidence: str = "", recommendation: str = "") -> dict:
    return {
        "severity":       severity,
        "vuln_type":      vuln_type,
        "location":       location,
        "description":    description,
        "evidence":       evidence[:3000],
        "recommendation": recommendation,
        "category":       "CI/CD",
    }


# ── Scanners ──────────────────────────────────────────────────────────────────

def scan_workflow_text(repo: str, path: str, text: str) -> list[dict]:
    """Static-analyze a single workflow YAML's source text."""
    findings: list[dict] = []
    loc = f"{repo}#{path}" if repo else path
    text_lower = text.lower()

    # 1. pull_request_target + checkout of PR head = critical
    if "pull_request_target" in text_lower:
        if re.search(r"actions/checkout@.*\n[\s\S]*?ref:\s*\$\{\{\s*github\.event\.pull_request\.head\.(sha|ref)",
                     text, re.I) or \
           re.search(r"actions/checkout@v?\d+\s*\n(?:\s*with:[\s\S]{0,300}?)?ref:.*head\.(sha|ref)",
                     text, re.I):
            findings.append(_finding(
                "CRITICAL",
                "GitHub Actions: pull_request_target + PR checkout",
                loc,
                "Workflow runs with repo secrets after checking out attacker-controlled PR code. "
                "Any external contributor can exfiltrate secrets.",
                evidence=_grab_context(text, "pull_request_target", 30),
                recommendation="Use 'pull_request' trigger instead, or guard with 'if: "
                               "github.event.pull_request.head.repo.full_name == github.repository'.",
            ))

    # 2. Expression injection inside run blocks
    for ctx in EXPR_INJECTION_CONTEXTS:
        # look for: run: ... ${{ <ctx> }} ...
        for m in re.finditer(
            r"^\s*run:\s*\|?[\s\S]{0,400}?\$\{\{\s*" + ctx + r"\s*\}\}",
            text,
            re.M | re.I,
        ):
            snippet = m.group(0)
            findings.append(_finding(
                "HIGH",
                "GitHub Actions: expression injection in run block",
                loc,
                f"Untrusted context `{ctx}` is interpolated into a shell `run:` step. "
                "An attacker controls the value and can inject arbitrary commands.",
                evidence=snippet[:500],
                recommendation="Read the value via env var instead of ${{ }} interpolation: "
                               "env: TITLE: ${{ github.event.issue.title }} ; run: echo \"$TITLE\".",
            ))
            break  # one finding per context per file is enough

    # 3. Self-hosted runner
    if re.search(r"runs-on:\s*\[?\s*self-hosted", text, re.I):
        findings.append(_finding(
            "MEDIUM",
            "GitHub Actions: self-hosted runner",
            loc,
            "Workflow uses a self-hosted runner. If the repo is public, forks can run code "
            "on infrastructure that may have network access to internal systems.",
            evidence=_grab_context(text, "self-hosted", 5),
            recommendation="Use ephemeral runners, restrict to specific events, never on public repos.",
        ))

    # 4. Artifact download without integrity check
    if re.search(r"actions/download-artifact@v?\d+", text):
        if not re.search(r"sha256|integrity|checksum|signature", text, re.I):
            findings.append(_finding(
                "LOW",
                "GitHub Actions: artifact download without integrity check",
                loc,
                "Workflow downloads an artifact without verifying its hash. "
                "If the upstream artifact is poisoned, this workflow will execute it.",
                evidence=_grab_context(text, "download-artifact", 10),
                recommendation="Pin artifact source by run ID and verify SHA256 before use.",
            ))

    # 5. Hardcoded secrets / tokens
    for pat, label in SECRET_PATTERNS:
        m = re.search(pat, text)
        if m:
            findings.append(_finding(
                "HIGH",
                f"GitHub Actions: hardcoded secret ({label})",
                loc,
                f"Workflow contains a hardcoded {label}. Anyone reading the repo gets the credential.",
                evidence=m.group(0)[:80],
                recommendation="Move to repository secrets (Settings → Secrets → Actions) and reference via ${{ secrets.NAME }}.",
            ))

    # 6. Overly permissive GITHUB_TOKEN
    if re.search(r"permissions:\s*write-all", text, re.I):
        findings.append(_finding(
            "MEDIUM",
            "GitHub Actions: write-all permissions",
            loc,
            "Workflow grants the GITHUB_TOKEN every write permission. Compromised step = full repo write.",
            evidence=_grab_context(text, "write-all", 3),
            recommendation="Apply least privilege: explicit permission keys (contents: read, etc.).",
        ))

    return findings


def _grab_context(text: str, needle: str, lines_around: int = 5) -> str:
    """Return ~lines_around lines around the first occurrence of needle."""
    idx = text.lower().find(needle.lower())
    if idx == -1:
        return ""
    start = text.rfind("\n", 0, idx)
    end = idx
    for _ in range(lines_around):
        nl = text.find("\n", end + 1)
        if nl == -1:
            break
        end = nl
    return text[max(start, 0): end][:600]


def scan_workflow_file(path: str) -> list[dict]:
    if not os.path.isfile(path):
        return []
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        text = fh.read()
    return scan_workflow_text("", path, text)


def scan_repo(repo_url_or_slug: str) -> list[dict]:
    """
    Scan a single GitHub repo's .github/workflows/ for CI/CD vulnerabilities.
    Accepts 'owner/name' or 'https://github.com/owner/name'.
    """
    slug = _normalize_repo(repo_url_or_slug)
    if not slug:
        log(f"cicd: cannot parse repo {repo_url_or_slug!r}", level="warn")
        return []

    log(f"cicd: scanning {slug}", level="info")
    api = f"{_GH_API}/repos/{slug}/contents/.github/workflows"
    listing = _gh_get(api)
    if not isinstance(listing, list):
        return []

    findings: list[dict] = []
    for entry in listing:
        if entry.get("type") != "file":
            continue
        if not entry.get("name", "").lower().endswith((".yml", ".yaml")):
            continue
        raw_url = entry.get("download_url")
        if not raw_url:
            continue
        text = _gh_get_raw(raw_url)
        if not text:
            continue
        findings.extend(scan_workflow_text(slug, f".github/workflows/{entry['name']}", text))

    log(f"cicd: {slug} → {len(findings)} CI/CD finding(s)", level="ok")
    return findings


def scan_org(org: str, max_repos: int = 30) -> list[dict]:
    """Scan up to max_repos public repos in an org."""
    repos = _gh_get(f"{_GH_API}/orgs/{org}/repos?type=public&per_page={max_repos}")
    if not isinstance(repos, list):
        return []
    findings: list[dict] = []
    for r in repos[:max_repos]:
        slug = r.get("full_name")
        if not slug:
            continue
        findings.extend(scan_repo(slug))
    return findings


def _normalize_repo(s: str) -> str:
    if not s:
        return ""
    s = s.strip().rstrip("/")
    m = re.search(r"github\.com[/:]([^/\s]+/[^/\s]+?)(?:\.git)?$", s)
    if m:
        return m.group(1)
    if re.match(r"^[\w.-]+/[\w.-]+$", s):
        return s
    return ""


def discover_org_from_target(target: str) -> str:
    """
    Heuristic: given a target URL/domain, guess the GitHub org.
    Tries: target hostname suffix, common branding patterns.
    Returns "" when uncertain — caller should ask the user instead of guessing.
    """
    if not target:
        return ""
    host = re.sub(r"^https?://", "", target).split("/")[0].lower()
    parts = host.split(".")
    if len(parts) >= 2:
        # primary-label as candidate org
        candidate = parts[-2]
        # Sanity-check the org actually exists
        if _gh_get(f"{_GH_API}/orgs/{candidate}"):
            return candidate
    return ""
