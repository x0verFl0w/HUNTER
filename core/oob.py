"""
HUNTER — Local OOB (Out-Of-Band) callback listener.

Tiny HTTP server that captures inbound requests, indexed by per-test tokens.
Used by exploit templates to confirm blind SSRF / XXE / RCE.

Usage:
  from core.oob import OOBListener
  oob = OOBListener(port=4444)
  oob.start_background()
  token = oob.new_token()                 # unique tag for one test
  payload_url = oob.url_for(token)        # http://x.x.x.x:4444/<token>
  ... fire exploit pointing at payload_url ...
  hits = oob.hits(token, timeout=8)       # list of inbound requests for that token

This is HTTP-only. For DNS callbacks use interactsh-server externally —
HUNTER's templates accept any OOB_DOMAIN so you can plug in either.
"""

from __future__ import annotations

import json
import os
import secrets
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any


def _detect_external_ip() -> str:
    """Best-effort detection of the LAN IP this box advertises."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 53))
        return s.getsockname()[0]
    except Exception:
        return "127.0.0.1"
    finally:
        s.close()


class OOBListener:
    def __init__(self, host: str = "0.0.0.0", port: int = 4444,
                 public_host: str | None = None):
        self.host = host
        self.port = port
        self.public_host = public_host or _detect_external_ip()
        self._hits: dict[str, list[dict]] = {}
        self._lock = threading.Lock()
        self._server = None
        self._thread = None

    def new_token(self, prefix: str = "h") -> str:
        return f"{prefix}{secrets.token_hex(6)}"

    def url_for(self, token: str) -> str:
        return f"http://{self.public_host}:{self.port}/{token}"

    def hits(self, token: str, timeout: float = 0) -> list[dict]:
        deadline = time.time() + timeout
        while True:
            with self._lock:
                hits = list(self._hits.get(token, []))
            if hits or time.time() >= deadline:
                return hits
            time.sleep(0.5)

    def all_hits(self) -> dict[str, list[dict]]:
        with self._lock:
            return {k: list(v) for k, v in self._hits.items()}

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()

    def _record(self, token: str, request_info: dict) -> None:
        with self._lock:
            self._hits.setdefault(token, []).append(request_info)

    def start_background(self) -> str:
        outer = self
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args): pass
            def _capture(self):
                token = self.path.lstrip("/").split("/", 1)[0].split("?")[0]
                if not token:
                    token = "_unscoped"
                content_length = int(self.headers.get("Content-Length", 0) or 0)
                body = self.rfile.read(content_length) if content_length else b""
                outer._record(token, {
                    "ts":      time.time(),
                    "method":  self.command,
                    "path":    self.path,
                    "headers": dict(self.headers),
                    "client":  self.client_address[0],
                    "body":    body[:2000].decode("utf-8", errors="replace"),
                })
                self.send_response(200)
                self.send_header("Content-Type","text/plain")
                self.end_headers()
                self.wfile.write(b"hunter-oob-ok")
            def do_GET(self):    self._capture()
            def do_POST(self):   self._capture()
            def do_PUT(self):    self._capture()
            def do_DELETE(self): self._capture()
            def do_HEAD(self):   self._capture()
        self._server = ThreadingHTTPServer((self.host, self.port), Handler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return f"http://{self.public_host}:{self.port}"

    def stop(self):
        if self._server:
            self._server.shutdown(); self._server.server_close()


# Module-level singleton for cross-call use
_singleton: OOBListener | None = None


def get_listener(port: int = 4444, public_host: str | None = None) -> OOBListener:
    global _singleton
    if _singleton is None:
        _singleton = OOBListener(port=port, public_host=public_host)
        _singleton.start_background()
    return _singleton


# CLI entry: python -m core.oob
if __name__ == "__main__":
    import sys
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 4444
    listener = OOBListener(port=port)
    base = listener.start_background()
    print(f"HUNTER OOB listener: {base}")
    print(f"Public IP guess:     {listener.public_host}")
    print(f"Use templates with OOB_DOMAIN={listener.public_host}:{port}")
    print("Hits stream below (Ctrl-C to stop)\n")
    try:
        seen = 0
        while True:
            time.sleep(2)
            all_hits = listener.all_hits()
            total = sum(len(v) for v in all_hits.values())
            if total > seen:
                # print new hits
                for token, hits in all_hits.items():
                    for h in hits[seen:]:
                        print(f"[{token}] {h['method']} {h['path']} from {h['client']}")
                seen = total
    except KeyboardInterrupt:
        listener.stop()
        print("\nStopped.")
