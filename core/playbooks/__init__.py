"""HUNTER playbook loader — injected into Claude system prompts."""

import os
from functools import lru_cache

_DIR = os.path.dirname(os.path.abspath(__file__))

PLATFORM_PLAYBOOKS = {
    "web":        ["hunting-rules", "web2-vuln-classes", "security-arsenal", "reporting-rules"],
    "api":        ["hunting-rules", "web2-vuln-classes", "security-arsenal", "reporting-rules"],
    "android":    ["hunting-rules", "reporting-rules"],
    "ios":        ["hunting-rules", "reporting-rules"],
    "network":    ["hunting-rules", "reporting-rules"],
    "code":       ["hunting-rules", "web2-vuln-classes", "reporting-rules"],
    "cloud":      ["hunting-rules", "security-arsenal", "reporting-rules"],
    "blockchain": ["hunting-rules", "web3-bugs", "reporting-rules"],
    "desktop":    ["hunting-rules", "reporting-rules"],
    "hardware":   ["hunting-rules", "reporting-rules"],
}


@lru_cache(maxsize=16)
def load(name: str) -> str:
    path = os.path.join(_DIR, f"{name}.md")
    if not os.path.isfile(path):
        return ""
    with open(path, "r", encoding="utf-8") as fh:
        return fh.read().strip()


def for_platform(platform: str, include_methodology: bool = True) -> str:
    """Return concatenated playbook text for a given platform."""
    names = list(PLATFORM_PLAYBOOKS.get(platform, ["hunting-rules", "reporting-rules"]))
    if include_methodology:
        names.insert(0, "bb-methodology")
    parts = []
    for n in names:
        body = load(n)
        if body:
            parts.append(f"# === PLAYBOOK: {n} ===\n\n{body}")
    return "\n\n---\n\n".join(parts)
