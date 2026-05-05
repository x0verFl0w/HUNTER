"""
HUNTER — Shared utilities
All helper functions used across platform modules and core logic.
"""

import json
import os
import re
import shutil
import subprocess
import tempfile
from datetime import datetime
from typing import List, Optional


# ---------------------------------------------------------------------------
# Binary / PATH helpers
# ---------------------------------------------------------------------------

def _cmd_exists(name: str) -> bool:
    """Return True if *name* is findable on PATH via shutil.which."""
    return shutil.which(name) is not None


# ---------------------------------------------------------------------------
# Shell execution helpers
# ---------------------------------------------------------------------------

def _run(cmd: str, timeout: int = 120) -> str:
    """
    Run *cmd* in a shell, return stdout as a string.
    Stderr is suppressed. Never raises on non-zero exit.
    """
    try:
        result = subprocess.run(
            cmd,
            shell=True,
            capture_output=True,
            timeout=timeout,
            errors="replace",
        )
        return result.stdout.strip()
    except subprocess.TimeoutExpired:
        return ""
    except Exception:
        return ""


def _run_json(cmd: str, timeout: int = 120) -> list:
    """
    Run *cmd* in a shell and parse newline-delimited JSON from stdout.
    Returns a list of dicts; silently skips malformed lines.
    """
    raw = _run(cmd, timeout=timeout)
    results: list = []
    for line in raw.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
            results.append(obj)
        except json.JSONDecodeError:
            continue
    return results


# ---------------------------------------------------------------------------
# File helpers
# ---------------------------------------------------------------------------

def _tmp_write(path: str, lines: List[str]) -> str:
    """
    Write *lines* (one per line) to *path*.
    If *path* is empty / None a fresh temp file is created.
    Returns the final path as a string.
    """
    if not path:
        fd, path = tempfile.mkstemp(prefix="hunter_", suffix=".txt")
        os.close(fd)
    with open(path, "w", errors="replace") as fh:
        fh.write("\n".join(lines))
    return path


def _read_file(path: str) -> str:
    """Read *path* and return its contents. Returns empty string on any error."""
    try:
        with open(path, "r", errors="replace") as fh:
            return fh.read()
    except Exception:
        return ""


# ---------------------------------------------------------------------------
# Target / string normalisation
# ---------------------------------------------------------------------------

def extract_domain(target: str) -> str:
    """
    Strip scheme, path, and port from a URL or plain hostname / IP.
    Examples:
        "https://example.com/path"  -> "example.com"
        "http://192.168.1.1:8080"   -> "192.168.1.1"
        "example.com"               -> "example.com"
    """
    # Remove scheme
    target = re.sub(r"^[a-zA-Z][a-zA-Z0-9+\-.]*://", "", target)
    # Remove path, query, fragment
    target = re.split(r"[/?#]", target)[0]
    # Remove port
    # IPv6 literal in brackets: [::1]:80
    target = re.sub(r"^\[.*?\](:\d+)?$", lambda m: m.group(0).split("]")[0].lstrip("["), target)
    # Plain host:port
    target = re.sub(r":\d+$", "", target)
    return target.strip()


def is_ip(s: str) -> Optional[str]:
    """
    Return *s* unchanged if it looks like an IPv4 address or CIDR range,
    otherwise return None.
    Accepts: "1.2.3.4", "10.0.0.0/8", "192.168.1.1/32"
    """
    pattern = re.compile(
        r"^(\d{1,3}\.){3}\d{1,3}(/\d{1,2})?$"
    )
    if pattern.match(s.strip()):
        return s.strip()
    return None


def slugify(s: str) -> str:
    """
    Convert an arbitrary string (URL, hostname, IP) into a filesystem-safe
    identifier by replacing all non-alphanumeric characters with underscores
    and collapsing consecutive underscores.
    Example: "https://example.com/path" -> "https___example_com_path"
    """
    slug = re.sub(r"[^\w\-]", "_", s)
    slug = re.sub(r"_+", "_", slug)
    return slug.strip("_")


# ---------------------------------------------------------------------------
# Timestamp
# ---------------------------------------------------------------------------

def now_str() -> str:
    """Return the current local time as an ISO-8601 string (seconds precision)."""
    return datetime.now().isoformat(timespec="seconds")
