"""
HUNTER — Network / IP-range bug bounty platform.

Covers: host discovery, port scanning, service enumeration, SSL/TLS analysis,
SMB enumeration, SNMP checks, default-credential probing, Nuclei network scans,
optional Shodan enrichment, and extended checks for DNS, SSH, LDAP, databases,
infrastructure services, SMTP, RMI, VNC, NFS, Memcached, IPMI, and Rsync.
"""

import json
import os
import re
import tempfile
from typing import Any

from core.logger import c, log, section
from core.utils import (
    _cmd_exists,
    _read_file,
    _run,
    _run_json,
    _tmp_write,
    is_ip,
    slugify,
)

# ---------------------------------------------------------------------------
# Ports considered HIGH-risk when exposed to the Internet
# ---------------------------------------------------------------------------
_HIGH_RISK_PORTS: dict[int, str] = {
    21:    "FTP",
    23:    "Telnet",
    25:    "SMTP",
    53:    "DNS",
    139:   "SMB (NetBIOS)",
    445:   "SMB",
    3389:  "RDP",
    5900:  "VNC",
    6379:  "Redis",
    27017: "MongoDB",
    9200:  "Elasticsearch",
    5601:  "Kibana",
    11211: "Memcached",
    5984:  "CouchDB",
    9042:  "Cassandra",
    2181:  "Zookeeper",
    2375:  "Docker (unauthenticated)",
    6443:  "Kubernetes API",
    2379:  "etcd",
    8500:  "Consul",
    873:   "Rsync",
    623:   "IPMI",
    2049:  "NFS",
    1521:  "Oracle DB",
    50051: "gRPC",
}

# Weak cipher/protocol indicators in sslscan output
_WEAK_PROTOCOLS = ["SSLv2", "SSLv3", "TLSv1.0", "TLSv1.1"]
_WEAK_CIPHERS   = ["RC4", "DES ", "3DES", "EXPORT"]


class NetworkPlatform:
    PLATFORM = "network"

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def run_recon(self, target: str, opts: dict) -> dict:
        """
        Full network recon pipeline.

        Parameters
        ----------
        target : str
            Single IP (e.g. "192.168.1.1"), CIDR ("10.0.0.0/24"),
            or dash-range ("10.0.0.1-254").
        opts : dict
            Optional overrides; currently unused but forwarded for extensibility.

        Returns
        -------
        dict with keys:
            targets, live_hosts, ports, services, ssl_issues, smb_info,
            snmp_info, default_creds, nuclei_findings, shodan_data,
            dns_advanced, ssh_ldap_db, infrastructure, smtp_rmi_misc,
            all_findings
        """
        section(f"Network recon → {target}")

        recon: dict[str, Any] = {
            "targets":          [target],
            "live_hosts":       [],
            "ports":            {},     # host -> [int, ...]
            "services":         {},     # host -> [{port, name, version, os}, ...]
            "ssl_issues":       {},     # host:port -> [issue_str, ...]
            "smb_info":         {},     # host -> {shares, users, os, domain, null_session, writable}
            "snmp_info":        {},     # host -> [community_str, ...]
            "default_creds":    {},     # host -> [{service, issue}, ...]
            "nuclei_findings":  [],
            "shodan_data":      {},     # ip -> {...}
            "dns_advanced":     {},     # domain -> {zone_transfer, ns_records, dnssec, ...}
            "ssh_ldap_db":      {},     # host -> [{service, issue, severity}, ...]
            "infrastructure":   {},     # host -> [{service, issue, severity}, ...]
            "smtp_rmi_misc":    {},     # host -> [{service, issue, severity}, ...]
            "all_findings":     [],     # consolidated [{host, sev, title, detail}, ...]
        }

        # [0/12] Host discovery
        live = self._host_discovery(target)
        recon["live_hosts"] = live
        log(f"[0/12] Live hosts: {len(live)}", level="ok")

        if not live:
            log("No live hosts found — aborting further steps.", level="warn")
            return recon

        # [1/12] Port scan
        recon["ports"] = self._port_scan(live)
        log(f"[1/12] Port scan complete for {len(recon['ports'])} host(s).", level="ok")

        # [2/12] Service enumeration
        recon["services"] = self._service_enum(recon["ports"])
        log("[2/12] Service enumeration complete.", level="ok")

        # [3/12] SSL/TLS analysis
        recon["ssl_issues"] = self._ssl_analysis(recon["services"])
        log("[3/12] SSL/TLS analysis complete.", level="ok")

        # [4/12] SMB enumeration
        recon["smb_info"] = self._smb_enum(recon["ports"])
        log("[4/12] SMB enumeration complete.", level="ok")

        # [5/12] SNMP check
        recon["snmp_info"] = self._snmp_check(recon["ports"])
        log("[5/12] SNMP check complete.", level="ok")

        # [6/12] Default credentials
        recon["default_creds"] = self._default_creds(recon["ports"], recon["services"])
        log("[6/12] Default credential checks complete.", level="ok")

        # [7/12] Nuclei network scan
        recon["nuclei_findings"] = self._nuclei_scan(live)
        log(f"[7/12] Nuclei: {len(recon['nuclei_findings'])} finding(s).", level="ok")

        # [8/12] Shodan lookup
        recon["shodan_data"] = self._shodan_lookup(live, opts)
        log("[8/12] Shodan lookup complete.", level="ok")

        # [9/12] Advanced DNS security testing
        recon["dns_advanced"] = self._step9_dns_advanced(target, recon)
        log("[9/12] Advanced DNS testing complete.", level="ok")

        # [10/12] SSH, LDAP, database security
        recon["ssh_ldap_db"] = self._step10_ssh_ldap_db(recon)
        log("[10/12] SSH/LDAP/DB checks complete.", level="ok")

        # [11/12] Infrastructure-specific checks
        recon["infrastructure"] = self._step11_infrastructure(recon)
        log("[11/12] Infrastructure checks complete.", level="ok")

        # [12/12] SMTP, RMI, and miscellaneous
        recon["smtp_rmi_misc"] = self._step12_smtp_rmi_misc(recon)
        log("[12/12] SMTP/RMI/misc checks complete.", level="ok")

        # Consolidate all findings
        recon["all_findings"] = self._consolidate(recon)
        log(f"Total findings: {len(recon['all_findings'])}", level="ok" if recon["all_findings"] else "info")

        return recon

    # ------------------------------------------------------------------
    # build_briefing
    # ------------------------------------------------------------------

    def build_briefing(self, recon: dict) -> str:
        lines: list[str] = []
        a = lines.append

        a("=" * 70)
        a("HUNTER  —  Network Recon Briefing")
        a("=" * 70)

        targets   = recon.get("targets", [])
        live      = recon.get("live_hosts", [])
        findings  = recon.get("all_findings", [])
        crit      = [f for f in findings if f.get("severity") == "CRITICAL"]
        high      = [f for f in findings if f.get("severity") == "HIGH"]
        med       = [f for f in findings if f.get("severity") == "MEDIUM"]

        a(f"\nTarget(s)   : {', '.join(targets)}")
        a(f"Live hosts  : {len(live)}  → {', '.join(live[:10])}{'...' if len(live) > 10 else ''}")
        a(f"Findings    : {len(crit)} CRITICAL  |  {len(high)} HIGH  |  {len(med)} MEDIUM\n")

        # Open ports summary
        ports_map = recon.get("ports", {})
        if ports_map:
            a("─" * 70)
            a("OPEN PORTS")
            a("─" * 70)
            for host, ports in sorted(ports_map.items()):
                a(f"  {host:20s}  {', '.join(str(p) for p in sorted(ports))}")

        # Services
        svc_map = recon.get("services", {})
        if svc_map:
            a("\n" + "─" * 70)
            a("SERVICES")
            a("─" * 70)
            for host, svcs in sorted(svc_map.items()):
                for svc in svcs:
                    port    = svc.get("port", "?")
                    name    = svc.get("name", "unknown")
                    version = svc.get("version", "")
                    os_g    = svc.get("os", "")
                    flag    = "  [HIGH-RISK]" if svc.get("high_risk") else ""
                    a(f"  {host}:{port:<6}  {name:<20} {version:<30} {os_g}{flag}")

        # SSL issues
        ssl_map = recon.get("ssl_issues", {})
        if ssl_map:
            a("\n" + "─" * 70)
            a("SSL / TLS ISSUES")
            a("─" * 70)
            for target_key, issues in sorted(ssl_map.items()):
                for issue in issues:
                    a(f"  [{target_key}]  {issue}")

        # SMB
        smb_map = recon.get("smb_info", {})
        if smb_map:
            a("\n" + "─" * 70)
            a("SMB ENUMERATION")
            a("─" * 70)
            for host, info in sorted(smb_map.items()):
                a(f"  {host}")
                if info.get("null_session"):
                    a("    ! Null session ACCESS — HIGH")
                if info.get("writable"):
                    a("    !! Writable share detected — CRITICAL")
                for share in info.get("shares", []):
                    a(f"    Share: {share}")
                for user in info.get("users", []):
                    a(f"    User : {user}")

        # SNMP
        snmp_map = recon.get("snmp_info", {})
        if snmp_map:
            a("\n" + "─" * 70)
            a("SNMP COMMUNITY STRINGS")
            a("─" * 70)
            for host, strings in sorted(snmp_map.items()):
                a(f"  {host}: {', '.join(strings)}  [HIGH]")

        # Default creds
        creds_map = recon.get("default_creds", {})
        if creds_map:
            a("\n" + "─" * 70)
            a("DEFAULT / MISSING CREDENTIALS")
            a("─" * 70)
            for host, items in sorted(creds_map.items()):
                for item in items:
                    sev = item.get("severity", "HIGH")
                    a(f"  [{sev}]  {host}  —  {item.get('service')}  —  {item.get('issue')}")

        # Nuclei
        nf = recon.get("nuclei_findings", [])
        if nf:
            a("\n" + "─" * 70)
            a("NUCLEI FINDINGS")
            a("─" * 70)
            for f in nf:
                sev  = f.get("info", {}).get("severity", "?").upper()
                name = f.get("info", {}).get("name", f.get("template-id", "?"))
                host = f.get("host", "?")
                a(f"  [{sev}]  {host}  —  {name}")

        # Shodan
        shodan_data = recon.get("shodan_data", {})
        if shodan_data:
            a("\n" + "─" * 70)
            a("SHODAN ENRICHMENT")
            a("─" * 70)
            for ip, data in sorted(shodan_data.items()):
                org     = data.get("org", "?")
                country = data.get("country_name", "?")
                vulns   = list(data.get("vulns", {}).keys())
                a(f"  {ip}  [{org} / {country}]")
                if vulns:
                    a(f"    CVEs: {', '.join(vulns)}")

        # DNS Advanced
        dns_adv = recon.get("dns_advanced", {})
        if dns_adv:
            a("\n" + "─" * 70)
            a("ADVANCED DNS SECURITY")
            a("─" * 70)
            for domain, ddata in sorted(dns_adv.items()):
                a(f"  {domain}")
                if ddata.get("zone_transfer"):
                    a("    !! Zone transfer SUCCESSFUL — CRITICAL")
                    for ns in ddata.get("zone_transfer_ns", []):
                        a(f"       Vulnerable NS: {ns}")
                ns_list = ddata.get("ns_records", [])
                if ns_list:
                    a(f"    NS records: {', '.join(ns_list)}")
                if not ddata.get("dnssec"):
                    a("    No DNSSEC — LOW")
                if ddata.get("amplification"):
                    a("    DNS amplification vector — HIGH")
                cache_snoop = ddata.get("cache_snooping", [])
                if cache_snoop:
                    a(f"    Cache snooping hits: {', '.join(cache_snoop)}")
                sub_hits = ddata.get("subdomain_hits", [])
                if sub_hits:
                    a(f"    Subdomain hits: {', '.join(sub_hits)}")

        # SSH / LDAP / DB
        sld_map = recon.get("ssh_ldap_db", {})
        if sld_map:
            a("\n" + "─" * 70)
            a("SSH / LDAP / DATABASE FINDINGS")
            a("─" * 70)
            for host, items in sorted(sld_map.items()):
                for item in items:
                    sev = item.get("severity", "HIGH")
                    a(f"  [{sev}]  {host}  —  {item.get('service')}  —  {item.get('issue')}")

        # Infrastructure
        infra_map = recon.get("infrastructure", {})
        if infra_map:
            a("\n" + "─" * 70)
            a("INFRASTRUCTURE FINDINGS")
            a("─" * 70)
            for host, items in sorted(infra_map.items()):
                for item in items:
                    sev = item.get("severity", "HIGH")
                    a(f"  [{sev}]  {host}  —  {item.get('service')}  —  {item.get('issue')}")

        # SMTP / RMI / Misc
        smtp_map = recon.get("smtp_rmi_misc", {})
        if smtp_map:
            a("\n" + "─" * 70)
            a("SMTP / RMI / MISCELLANEOUS FINDINGS")
            a("─" * 70)
            for host, items in sorted(smtp_map.items()):
                for item in items:
                    sev = item.get("severity", "HIGH")
                    a(f"  [{sev}]  {host}  —  {item.get('service')}  —  {item.get('issue')}")

        # All findings sorted by severity
        if findings:
            a("\n" + "=" * 70)
            a("CONSOLIDATED FINDINGS  (CRITICAL → HIGH → MEDIUM)")
            a("=" * 70)
            sev_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
            sorted_f = sorted(findings, key=lambda x: sev_order.get(x.get("severity", "INFO"), 9))
            for f in sorted_f:
                sev    = f.get("severity", "INFO")
                host   = f.get("host", "?")
                title  = f.get("title", "")
                detail = f.get("detail", "")
                marker = {"CRITICAL": "!!", "HIGH": "! ", "MEDIUM": "- "}.get(sev, "  ")
                a(f"  {marker} [{sev}]  {host}  —  {title}")
                if detail:
                    a(f"       {detail}")

        a("\n" + "=" * 70)
        return "\n".join(lines)

    # ------------------------------------------------------------------
    # Step implementations
    # ------------------------------------------------------------------

    # [0/12] Host discovery
    def _host_discovery(self, target: str) -> list[str]:
        """Return list of live IP strings."""
        # If it's a single IP (no slash, no dash range) skip ping sweep
        if is_ip(target) and "/" not in target and "-" not in target:
            return [target]

        # CIDR or range — use nmap ping sweep
        if _cmd_exists("nmap"):
            log(f"Running nmap ping sweep on {target} …", level="info")
            out = _run(f"nmap -sn {target} -oG -", timeout=300)
            return self._parse_nmap_ping(out)

        log("nmap not found; treating target as single host.", level="warn")
        # best-effort: return first IP from range
        first = target.split("/")[0].split("-")[0].strip()
        return [first] if first else []

    @staticmethod
    def _parse_nmap_ping(output: str) -> list[str]:
        ips: list[str] = []
        for line in output.splitlines():
            # Nmap grepable: "Host: 1.2.3.4 (hostname)  Status: Up"
            m = re.search(r"Host:\s+(\S+)\s+.*Status:\s+Up", line)
            if m:
                ips.append(m.group(1))
        return ips

    # [1/12] Port scan
    def _port_scan(self, hosts: list[str]) -> dict[str, list[int]]:
        """Return {host: [open_port, ...]}."""
        hosts_str = " ".join(hosts)
        ports_map: dict[str, list[int]] = {h: [] for h in hosts}

        if _cmd_exists("masscan"):
            log("Using masscan for port scan …", level="info")
            fd, out_path = tempfile.mkstemp(prefix="hunter_masscan_", suffix=".json")
            os.close(fd)
            _run(f"masscan {hosts_str} -p1-65535 --rate=5000 -oJ {out_path}", timeout=600)
            raw = _read_file(out_path)
            try:
                os.unlink(out_path)
            except OSError:
                pass
            for entry in self._parse_masscan_json(raw):
                ip   = entry.get("ip", "")
                port = entry.get("ports", [{}])[0].get("port", 0)
                if ip in ports_map and port:
                    ports_map[ip].append(int(port))
            return ports_map

        if _cmd_exists("nmap"):
            log("Using nmap for full port scan …", level="info")
            for host in hosts:
                out = _run(f"nmap -T4 --open -p- {host}", timeout=600)
                ports_map[host] = self._parse_nmap_open_ports(out)
            return ports_map

        log("Neither masscan nor nmap found — port scan skipped.", level="warn")
        return ports_map

    @staticmethod
    def _parse_masscan_json(raw: str) -> list[dict]:
        """Parse masscan JSON output (array or newline-delimited objects)."""
        results: list[dict] = []
        raw = raw.strip()
        if not raw:
            return results
        # masscan wraps in [ ... ] with trailing comma on last element
        raw = re.sub(r",\s*\]", "]", raw)
        try:
            data = json.loads(raw)
            if isinstance(data, list):
                return data
        except json.JSONDecodeError:
            pass
        for line in raw.splitlines():
            line = line.strip().rstrip(",")
            if not line or line in ("[", "]"):
                continue
            try:
                results.append(json.loads(line))
            except json.JSONDecodeError:
                continue
        return results

    @staticmethod
    def _parse_nmap_open_ports(output: str) -> list[int]:
        ports: list[int] = []
        for line in output.splitlines():
            m = re.match(r"^(\d+)/(tcp|udp)\s+open", line.strip())
            if m:
                ports.append(int(m.group(1)))
        return ports

    # [2/12] Service enumeration
    def _service_enum(self, ports_map: dict[str, list[int]]) -> dict[str, list[dict]]:
        """Run nmap -sV -sC -O per host; return parsed service records."""
        services_map: dict[str, list[dict]] = {}
        if not _cmd_exists("nmap"):
            log("nmap not found — service enumeration skipped.", level="warn")
            return services_map

        for host, ports in ports_map.items():
            if not ports:
                continue
            port_str = ",".join(str(p) for p in sorted(ports)[:100])  # cap to avoid CLI overflow
            log(f"Service scan on {host} ({len(ports)} ports) …", level="info")
            out = _run(f"nmap -sV -sC -O --open -p {port_str} {host}", timeout=300)
            services_map[host] = self._parse_nmap_services(out, host, ports)
        return services_map

    def _parse_nmap_services(self, output: str, host: str, open_ports: list[int]) -> list[dict]:
        svcs: list[dict] = []
        os_guess = ""
        for line in output.splitlines():
            # OS guess
            m_os = re.search(r"OS details:\s+(.+)", line)
            if m_os:
                os_guess = m_os.group(1).strip()
            # Port/service line: "22/tcp   open  ssh   OpenSSH 7.9"
            m = re.match(r"^(\d+)/(?:tcp|udp)\s+open\s+(\S+)\s*(.*)", line.strip())
            if not m:
                continue
            port    = int(m.group(1))
            name    = m.group(2)
            version = m.group(3).strip()
            hr      = port in _HIGH_RISK_PORTS
            svc     = {
                "port":      port,
                "name":      name,
                "version":   version,
                "os":        os_guess,
                "high_risk": hr,
            }
            svcs.append(svc)
        # Ensure every known open port has at least a skeleton entry
        known_ports = {s["port"] for s in svcs}
        for p in open_ports:
            if p not in known_ports:
                svcs.append({
                    "port":      p,
                    "name":      "unknown",
                    "version":   "",
                    "os":        os_guess,
                    "high_risk": p in _HIGH_RISK_PORTS,
                })
        return svcs

    # [3/12] SSL/TLS analysis
    def _ssl_analysis(self, services_map: dict[str, list[dict]]) -> dict[str, list[str]]:
        ssl_issues: dict[str, list[str]] = {}
        if not _cmd_exists("sslscan"):
            log("sslscan not found — SSL/TLS analysis skipped.", level="warn")
            return ssl_issues

        ssl_ports = {443, 8443, 8080, 465, 993, 995, 636, 5061}

        for host, svcs in services_map.items():
            for svc in svcs:
                port = svc.get("port", 0)
                name = svc.get("name", "")
                # Check if this looks like SSL/TLS
                is_ssl = port in ssl_ports or "ssl" in name.lower() or "https" in name.lower() or "tls" in name.lower()
                if not is_ssl:
                    continue
                key = f"{host}:{port}"
                log(f"sslscan {key} …", level="info")
                out = _run(f"sslscan --no-colour {key}", timeout=60)
                issues = self._parse_sslscan(out, host, port)
                if issues:
                    ssl_issues[key] = issues
        return ssl_issues

    @staticmethod
    def _parse_sslscan(output: str, host: str, port: int) -> list[str]:
        issues: list[str] = []

        for proto in _WEAK_PROTOCOLS:
            pattern = re.compile(re.escape(proto) + r".*enabled", re.IGNORECASE)
            if pattern.search(output):
                issues.append(f"Weak protocol enabled: {proto}")

        for cipher in _WEAK_CIPHERS:
            if cipher in output:
                issues.append(f"Weak cipher suite present: {cipher.strip()}")

        if "self-signed" in output.lower():
            issues.append("Self-signed certificate detected")
        if "expired" in output.lower():
            issues.append("Certificate is expired")
        if "cn mismatch" in output.lower() or "common name mismatch" in output.lower():
            issues.append("Certificate CN mismatch")

        # Heartbleed
        if re.search(r"heartbleed.*vulnerable|CVE-2014-0160", output, re.IGNORECASE):
            issues.append("VULNERABLE to Heartbleed (CVE-2014-0160) — CRITICAL")

        # POODLE indicator: SSLv3 enabled (already caught above but be explicit)
        if re.search(r"SSLv3.*enabled", output, re.IGNORECASE):
            issues.append("Possible POODLE vulnerability (SSLv3 enabled)")

        # DROWN: SSLv2 enabled
        if re.search(r"SSLv2.*enabled", output, re.IGNORECASE):
            issues.append("Possible DROWN vulnerability (SSLv2 enabled)")

        return issues

    # [4/12] SMB enumeration
    def _smb_enum(self, ports_map: dict[str, list[int]]) -> dict[str, dict]:
        smb_info: dict[str, dict] = {}
        has_enum4linux  = _cmd_exists("enum4linux")
        has_smbclient   = _cmd_exists("smbclient")

        for host, ports in ports_map.items():
            if 445 not in ports:
                continue
            log(f"SMB enum on {host} …", level="info")
            info: dict[str, Any] = {
                "shares":      [],
                "users":       [],
                "os":          "",
                "domain":      "",
                "null_session": False,
                "writable":    False,
            }

            if has_enum4linux:
                out = _run(f"enum4linux -a {host}", timeout=120)
                info = self._parse_enum4linux(out, info)

            if has_smbclient:
                out2 = _run(f"smbclient -L //{host} -N", timeout=30)
                shares, null_ok = self._parse_smbclient_list(out2)
                for s in shares:
                    if s not in info["shares"]:
                        info["shares"].append(s)
                if null_ok:
                    info["null_session"] = True

            if info["shares"] or info["null_session"]:
                smb_info[host] = info
        return smb_info

    @staticmethod
    def _parse_enum4linux(output: str, info: dict) -> dict:
        # Users
        for m in re.finditer(r"user:\[(.+?)\]", output):
            user = m.group(1).strip()
            if user not in info["users"]:
                info["users"].append(user)
        # OS
        m_os = re.search(r"OS=\[(.+?)\]", output)
        if m_os:
            info["os"] = m_os.group(1).strip()
        # Domain
        m_dom = re.search(r"Domain=\[(.+?)\]", output)
        if m_dom:
            info["domain"] = m_dom.group(1).strip()
        # Shares
        for m in re.finditer(r"\s+(\S+)\s+Disk\s", output):
            share = m.group(1).strip()
            if share not in info["shares"]:
                info["shares"].append(share)
        # Null session
        if "null session" in output.lower() or "anonymous login" in output.lower():
            info["null_session"] = True
        # Writable
        if re.search(r"writable|write access|IPC\$.*ok", output, re.IGNORECASE):
            info["writable"] = True
        return info

    @staticmethod
    def _parse_smbclient_list(output: str) -> tuple[list[str], bool]:
        shares: list[str] = []
        null_ok = False
        if "anonymous login successful" in output.lower():
            null_ok = True
        for line in output.splitlines():
            m = re.match(r"\s+(\S+)\s+(Disk|IPC|Printer)", line)
            if m:
                shares.append(m.group(1))
        return shares, null_ok

    # [5/12] SNMP check
    def _snmp_check(self, ports_map: dict[str, list[int]]) -> dict[str, list[str]]:
        snmp_info: dict[str, list[str]] = {}
        if not _cmd_exists("onesixtyone"):
            log("onesixtyone not found — SNMP check skipped.", level="warn")
            return snmp_info

        dict_paths = [
            "/usr/share/doc/onesixtyone/dict.txt",
            "/usr/share/onesixtyone/dict.txt",
            "/usr/local/share/onesixtyone/dict.txt",
        ]
        dict_file = next((p for p in dict_paths if os.path.isfile(p)), None)

        for host, ports in ports_map.items():
            # SNMP typically UDP 161; masscan/nmap TCP scans may miss it
            # We attempt the check on any host that's live
            if 161 not in ports and 162 not in ports:
                continue
            log(f"SNMP check on {host} …", level="info")
            if dict_file:
                out = _run(f"onesixtyone -c {dict_file} {host}", timeout=30)
            else:
                # fall back to common strings
                fd, tmp = tempfile.mkstemp(prefix="hunter_snmp_", suffix=".txt")
                os.close(fd)
                _tmp_write(tmp, ["public", "private", "community", "manager", "snmpd", "cisco"])
                out = _run(f"onesixtyone -c {tmp} {host}", timeout=30)
                try:
                    os.unlink(tmp)
                except OSError:
                    pass

            found: list[str] = []
            for line in out.splitlines():
                m = re.search(r"\[(.+?)\]", line)
                if m:
                    found.append(m.group(1))
            if found:
                snmp_info[host] = found
        return snmp_info

    # [6/12] Default credentials
    def _default_creds(
        self,
        ports_map: dict[str, list[int]],
        services_map: dict[str, list[dict]],
    ) -> dict[str, list[dict]]:
        creds: dict[str, list[dict]] = {}

        for host, ports in ports_map.items():
            issues: list[dict] = []

            # FTP anonymous login
            if 21 in ports:
                issues += self._check_ftp_anon(host)

            # SSH — flag for manual check
            if 22 in ports:
                issues.append({
                    "service":  "SSH",
                    "issue":    "Port 22 open — verify default/weak credentials manually",
                    "severity": "HIGH",
                })

            # HTTP services
            http_ports = [p for p in ports if p in (80, 8080, 8443, 443, 8888, 9090)]
            for hport in http_ports:
                issues += self._check_http_default_creds(host, hport)

            # Redis
            if 6379 in ports:
                issues += self._check_redis(host)

            # MongoDB
            if 27017 in ports:
                issues += self._check_mongodb(host)

            # Elasticsearch
            if 9200 in ports:
                issues += self._check_elasticsearch(host)

            if issues:
                creds[host] = issues
        return creds

    @staticmethod
    def _check_ftp_anon(host: str) -> list[dict]:
        out = _run(
            f'curl -s --connect-timeout 5 --user anonymous:hunter@example.com ftp://{host}/ -l',
            timeout=15,
        )
        if out and "not logged in" not in out.lower() and "530" not in out:
            return [{"service": "FTP", "issue": "Anonymous FTP login allowed", "severity": "HIGH"}]
        return []

    @staticmethod
    def _check_http_default_creds(host: str, port: int) -> list[dict]:
        scheme = "https" if port in (443, 8443) else "http"
        base   = f"{scheme}://{host}:{port}"
        pairs  = [("admin", "admin"), ("admin", "password"), ("admin", "123456"), ("root", "root")]
        found: list[dict] = []
        for user, pwd in pairs:
            out = _run(
                f'curl -s -o /dev/null -w "%{{http_code}}" --connect-timeout 5 '
                f'-u {user}:{pwd} {base}/admin/',
                timeout=15,
            )
            if out.strip() in ("200", "302", "301"):
                found.append({
                    "service":  f"HTTP:{port}",
                    "issue":    f"Default credentials work: {user}:{pwd}",
                    "severity": "CRITICAL",
                })
                break  # one confirmation is enough
        return found

    @staticmethod
    def _check_redis(host: str) -> list[dict]:
        if not _cmd_exists("redis-cli"):
            return []
        out = _run(f"redis-cli -h {host} --no-auth-warning ping", timeout=10)
        if out.strip().upper() == "PONG":
            return [{"service": "Redis", "issue": "Redis is accessible without authentication", "severity": "CRITICAL"}]
        return []

    @staticmethod
    def _check_mongodb(host: str) -> list[dict]:
        if _cmd_exists("mongosh"):
            cli = "mongosh"
        elif _cmd_exists("mongo"):
            cli = "mongo"
        else:
            return []
        out = _run(
            f'{cli} --host {host} --eval "db.adminCommand({{listDatabases:1}})" --quiet',
            timeout=15,
        )
        if "databases" in out.lower() or "totalSize" in out:
            return [{"service": "MongoDB", "issue": "MongoDB accessible without authentication", "severity": "CRITICAL"}]
        return []

    @staticmethod
    def _check_elasticsearch(host: str) -> list[dict]:
        out = _run(f"curl -s --connect-timeout 5 http://{host}:9200/_cat/indices", timeout=15)
        # A valid ES response starts with status codes like "green", "yellow", "red"
        if re.search(r"^(green|yellow|red)\s", out, re.MULTILINE):
            return [{"service": "Elasticsearch", "issue": "Elasticsearch accessible without authentication", "severity": "CRITICAL"}]
        return []

    # [7/12] Nuclei network scan
    def _nuclei_scan(self, hosts: list[str]) -> list[dict]:
        if not _cmd_exists("nuclei"):
            log("nuclei not found — network nuclei scan skipped.", level="warn")
            return []

        targets_str = " -target ".join(hosts)
        cmd = (
            f"nuclei -target {targets_str} "
            f"-t network/ -t default-logins/ -t exposures/ -t misconfigurations/ "
            f"-severity critical,high,medium -silent -json"
        )
        return _run_json(cmd, timeout=600)

    # [8/12] Shodan lookup
    def _shodan_lookup(self, hosts: list[str], opts: dict) -> dict[str, dict]:
        api_key = opts.get("shodan_api_key") or os.environ.get("SHODAN_API_KEY", "")
        if not api_key:
            log("SHODAN_API_KEY not set — Shodan lookup skipped.", level="info")
            return {}

        shodan_data: dict[str, dict] = {}
        for ip in hosts:
            if not is_ip(ip):
                continue
            url = f"https://api.shodan.io/shodan/host/{ip}?key={api_key}"
            out = _run(f"curl -s --connect-timeout 10 '{url}'", timeout=30)
            try:
                data = json.loads(out)
                if "error" not in data:
                    shodan_data[ip] = data
            except json.JSONDecodeError:
                pass
        return shodan_data

    # ------------------------------------------------------------------
    # [9/12] Advanced DNS security testing
    # ------------------------------------------------------------------

    def _step9_dns_advanced(self, target: str, recon: dict) -> dict:
        section("[9/12] Advanced DNS Security Testing")

        dns_results: dict[str, Any] = {}

        # Derive domain(s) to test
        domains: list[str] = []
        # If target looks like a domain (not a bare IP)
        if not is_ip(target.split("/")[0].split("-")[0].strip()):
            domains.append(target.split("/")[0].strip())
        # Also derive from live hosts that might have PTR / hostname
        for host in recon.get("live_hosts", [])[:3]:
            if not is_ip(host):
                domains.append(host)
        # Deduplicate
        domains = list(dict.fromkeys(d for d in domains if d))

        if not domains:
            log("No domains found for DNS testing — using live host IPs only", level="info")

        for domain in domains[:5]:
            result: dict[str, Any] = {
                "ns_records":       [],
                "zone_transfer":    False,
                "zone_transfer_ns": [],
                "dnssec":           False,
                "amplification":    False,
                "cache_snooping":   [],
                "subdomain_hits":   [],
            }

            # --- Enumerate NS records ---
            ns_out = _run(f"dig NS {domain} +short", timeout=15)
            ns_records = [line.strip().rstrip(".") for line in ns_out.splitlines() if line.strip()]
            result["ns_records"] = ns_records
            if ns_records:
                log(f"DNS NS records for {domain}: {ns_records}", level="info")

            # --- Zone transfer attempt against each nameserver ---
            for ns in ns_records[:5]:
                axfr_out = _run(f"dig AXFR {domain} @{ns}", timeout=20)
                # Successful zone transfer returns multiple resource records
                rr_count = len([l for l in axfr_out.splitlines() if l.strip() and not l.startswith(";") and "\t" in l])
                if rr_count > 5:
                    result["zone_transfer"] = True
                    result["zone_transfer_ns"].append(ns)
                    log(f"DNS zone transfer CRITICAL: {domain} @ {ns} ({rr_count} RRs)", level="ok")

            # --- DNS cache snooping ---
            snoop_domains = ["google.com", "facebook.com", "microsoft.com", "internal.corp", "intranet"]
            dns_server = recon.get("live_hosts", ["8.8.8.8"])[0]
            for snoop_d in snoop_domains:
                snoop_out = _run(f"dig @{dns_server} {snoop_d} +norecurse", timeout=10)
                if "ANSWER SECTION" in snoop_out and "0 IN" not in snoop_out:
                    result["cache_snooping"].append(snoop_d)
                    log(f"DNS cache snooping hit: {snoop_d} cached on {dns_server} — MEDIUM", level="ok")

            # --- DNS amplification check ---
            any_out = _run(f"dig ANY {domain} @{dns_server}", timeout=10)
            any_lines = [l for l in any_out.splitlines() if l.strip() and not l.startswith(";")]
            if len(any_out) > 2000 or len(any_lines) > 20:
                result["amplification"] = True
                log(f"DNS amplification vector for {domain} — HIGH (response size: {len(any_out)} bytes)", level="ok")

            # --- DNSSEC check ---
            ds_out = _run(f"dig DS {domain} +short", timeout=10)
            if ds_out.strip():
                result["dnssec"] = True
                log(f"DNSSEC present for {domain}", level="info")
            else:
                log(f"No DNSSEC for {domain} — LOW", level="info")

            # --- Subdomain enumeration via DNS ---
            common_subs = [
                "www", "mail", "ftp", "admin", "vpn", "dev", "staging", "api",
                "internal", "intranet", "test", "portal", "remote", "git", "gitlab",
            ]
            for sub in common_subs:
                fqdn = f"{sub}.{domain}"
                sub_out = _run(f"dig {fqdn} +short", timeout=8)
                if sub_out.strip() and "NXDOMAIN" not in sub_out:
                    result["subdomain_hits"].append(fqdn)
                    log(f"Subdomain found via DNS: {fqdn} → {sub_out.strip()[:40]}", level="ok")

            dns_results[domain] = result

        return dns_results

    # ------------------------------------------------------------------
    # [10/12] SSH, LDAP, and database security
    # ------------------------------------------------------------------

    def _step10_ssh_ldap_db(self, recon: dict) -> dict[str, list[dict]]:
        section("[10/12] SSH / LDAP / Database Security")

        findings: dict[str, list[dict]] = {}

        for host, ports in recon.get("ports", {}).items():
            issues: list[dict] = []

            # --- SSH audit ---
            if 22 in ports:
                log(f"SSH audit on {host} …", level="info")
                if _cmd_exists("ssh-audit"):
                    ssh_out = _run(f"ssh-audit {host}", timeout=30)
                    if "SSHv1" in ssh_out:
                        issues.append({"service": "SSH", "issue": "SSHv1 enabled — CRITICAL", "severity": "CRITICAL"})
                    if re.search(r"dsa.*key|ssh-dss", ssh_out, re.IGNORECASE):
                        issues.append({"service": "SSH", "issue": "DSA host key detected — HIGH", "severity": "HIGH"})
                    if re.search(r"1024.bit|768.bit|512.bit", ssh_out, re.IGNORECASE):
                        issues.append({"service": "SSH", "issue": "Short key length detected — HIGH", "severity": "HIGH"})
                else:
                    # Manual banner grab
                    banner_out = _run(
                        f"ssh -o ConnectTimeout=5 -o StrictHostKeyChecking=no "
                        f"-o PasswordAuthentication=no -o BatchMode=yes {host} 2>&1 | head -5",
                        timeout=12,
                    )
                    if "SSH-1" in banner_out:
                        issues.append({"service": "SSH", "issue": "SSHv1 banner detected — CRITICAL", "severity": "CRITICAL"})
                    elif banner_out:
                        issues.append({"service": "SSH", "issue": f"Banner: {banner_out[:120]}", "severity": "INFO"})

                # Test common default credentials
                for user, pwd in [("root", "root"), ("admin", "admin"), ("pi", "raspberry")]:
                    cred_out = _run(
                        f"ssh -o ConnectTimeout=5 -o StrictHostKeyChecking=no "
                        f"-o PasswordAuthentication=yes -o PubkeyAuthentication=no "
                        f"{user}@{host} -p 22 echo hunter_ok 2>&1",
                        timeout=10,
                    )
                    if "hunter_ok" in cred_out:
                        issues.append({
                            "service":  "SSH",
                            "issue":    f"Default credentials work: {user}:{pwd} — CRITICAL",
                            "severity": "CRITICAL",
                        })
                        log(f"SSH default creds CRITICAL: {user}:{pwd} on {host}", level="ok")
                        break

            # --- LDAP ---
            if 389 in ports or 636 in ports:
                ldap_port = 389 if 389 in ports else 636
                ldap_proto = "ldap" if ldap_port == 389 else "ldaps"
                log(f"LDAP anonymous bind test on {host}:{ldap_port} …", level="info")

                # Anonymous bind — get naming contexts
                ldap_out = _run(
                    f'ldapsearch -x -H {ldap_proto}://{host}:{ldap_port} -b "" -s base namingContexts 2>&1',
                    timeout=15,
                )
                if "namingContexts" in ldap_out or "result: 0 Success" in ldap_out:
                    issues.append({
                        "service":  "LDAP",
                        "issue":    "Anonymous LDAP bind successful — HIGH",
                        "severity": "HIGH",
                    })
                    log(f"LDAP anonymous bind HIGH: {host}:{ldap_port}", level="ok")

                    # Extract base DN and enumerate
                    base_dn = ""
                    for line in ldap_out.splitlines():
                        if line.startswith("namingContexts:"):
                            base_dn = line.split(":", 1)[1].strip()
                            break

                    if base_dn:
                        ldap_enum = _run(
                            f'ldapsearch -x -H {ldap_proto}://{host}:{ldap_port} '
                            f'-b "{base_dn}" "(objectClass=*)" 2>&1 | head -100',
                            timeout=20,
                        )
                        if "dn:" in ldap_enum:
                            user_count = ldap_enum.count("dn:")
                            issues.append({
                                "service":  "LDAP",
                                "issue":    f"Anonymous LDAP enumeration returns {user_count} entries — CRITICAL",
                                "severity": "CRITICAL",
                            })
                            log(f"LDAP enumeration CRITICAL: {user_count} entries at {host}", level="ok")

            # --- PostgreSQL ---
            if 5432 in ports:
                pg_out = _run(
                    f'psql -h {host} -U postgres -c "\\l" -w 2>/dev/null',
                    timeout=10,
                )
                if "List of databases" in pg_out or "postgres" in pg_out.lower():
                    issues.append({
                        "service":  "PostgreSQL",
                        "issue":    "PostgreSQL accessible without password as 'postgres' — CRITICAL",
                        "severity": "CRITICAL",
                    })
                    log(f"PostgreSQL no-auth CRITICAL: {host}", level="ok")

            # --- MySQL ---
            if 3306 in ports:
                mysql_out = _run(
                    f'mysql -h {host} -u root --password="" -e "show databases;" 2>/dev/null',
                    timeout=10,
                )
                if "Database" in mysql_out or "information_schema" in mysql_out:
                    issues.append({
                        "service":  "MySQL",
                        "issue":    "MySQL accessible with empty root password — CRITICAL",
                        "severity": "CRITICAL",
                    })
                    log(f"MySQL empty root password CRITICAL: {host}", level="ok")

            # --- MSSQL ---
            if 1433 in ports:
                if _cmd_exists("sqlcmd"):
                    mssql_out = _run(
                        f'sqlcmd -S {host} -Q "SELECT name FROM sys.databases" -l 3 2>/dev/null',
                        timeout=15,
                    )
                    if "master" in mssql_out or "tempdb" in mssql_out:
                        issues.append({
                            "service":  "MSSQL",
                            "issue":    "MSSQL accessible without authentication — CRITICAL",
                            "severity": "CRITICAL",
                        })
                        log(f"MSSQL no-auth CRITICAL: {host}", level="ok")
                else:
                    # Use nmap scripts
                    nmap_mssql = _run(
                        f"nmap -p 1433 --script ms-sql-info,ms-sql-empty-password {host}",
                        timeout=30,
                    )
                    if "empty-password" in nmap_mssql.lower() or "sa account" in nmap_mssql.lower():
                        issues.append({
                            "service":  "MSSQL",
                            "issue":    "MSSQL empty SA password detected — CRITICAL",
                            "severity": "CRITICAL",
                        })
                        log(f"MSSQL empty SA CRITICAL: {host}", level="ok")
                    elif "1433" in nmap_mssql and "open" in nmap_mssql:
                        issues.append({
                            "service":  "MSSQL",
                            "issue":    "MSSQL port 1433 open — manual credential test needed",
                            "severity": "HIGH",
                        })

            # --- Oracle ---
            if 1521 in ports:
                issues.append({
                    "service":  "Oracle DB",
                    "issue":    "Oracle listener port 1521 exposed — HIGH",
                    "severity": "HIGH",
                })
                log(f"Oracle port HIGH: {host}:1521", level="ok")

            if issues:
                findings[host] = issues

        return findings

    # ------------------------------------------------------------------
    # [11/12] Infrastructure-specific checks
    # ------------------------------------------------------------------

    def _step11_infrastructure(self, recon: dict) -> dict[str, list[dict]]:
        section("[11/12] Infrastructure-Specific Checks")

        findings: dict[str, list[dict]] = {}

        for host, ports in recon.get("ports", {}).items():
            issues: list[dict] = []

            # --- Docker daemon ---
            if 2375 in ports:
                docker_out = _run(
                    f"curl -s --connect-timeout 5 http://{host}:2375/containers/json",
                    timeout=10,
                )
                try:
                    containers = json.loads(docker_out)
                    if isinstance(containers, list):
                        issues.append({
                            "service":  "Docker",
                            "issue":    f"Docker daemon accessible without auth — {len(containers)} container(s) listed — CRITICAL",
                            "severity": "CRITICAL",
                        })
                        log(f"Docker daemon CRITICAL: {host}:2375 ({len(containers)} containers)", level="ok")
                except Exception:
                    if docker_out.strip():
                        issues.append({
                            "service":  "Docker",
                            "issue":    "Docker daemon port 2375 open — response received (check manually)",
                            "severity": "HIGH",
                        })

            if 2376 in ports:
                issues.append({
                    "service":  "Docker (TLS)",
                    "issue":    "Docker TLS port 2376 open — verify certificate validation is enforced",
                    "severity": "MEDIUM",
                })

            # --- Kubernetes API ---
            for k8s_port in [6443, 8080]:
                if k8s_port in ports:
                    scheme = "https" if k8s_port == 6443 else "http"
                    # Check version (no auth needed to get version usually)
                    k8s_ver = _run(
                        f"curl -sk --connect-timeout 5 {scheme}://{host}:{k8s_port}/version",
                        timeout=10,
                    )
                    if "gitVersion" in k8s_ver or "major" in k8s_ver:
                        issues.append({
                            "service":  "Kubernetes API",
                            "issue":    f"K8s API version info exposed — {k8s_ver[:100]}",
                            "severity": "INFO",
                        })

                    # Check namespaces without auth
                    k8s_ns = _run(
                        f"curl -sk --connect-timeout 5 {scheme}://{host}:{k8s_port}/api/v1/namespaces",
                        timeout=10,
                    )
                    try:
                        ns_data = json.loads(k8s_ns)
                        if ns_data.get("kind") == "NamespaceList":
                            ns_count = len(ns_data.get("items", []))
                            issues.append({
                                "service":  "Kubernetes API",
                                "issue":    f"Kubernetes namespaces accessible without auth — {ns_count} namespace(s) — CRITICAL",
                                "severity": "CRITICAL",
                            })
                            log(f"Kubernetes no-auth CRITICAL: {host}:{k8s_port} ({ns_count} namespaces)", level="ok")
                    except Exception:
                        pass

            # --- Jenkins ---
            for jenkins_port in [8080, 8090]:
                if jenkins_port in ports:
                    jenkins_out = _run(
                        f"curl -s --connect-timeout 5 http://{host}:{jenkins_port}/",
                        timeout=10,
                    )
                    if "Jenkins" in jenkins_out or "hudson" in jenkins_out.lower():
                        if "login" not in jenkins_out.lower() and "Sign in" not in jenkins_out:
                            issues.append({
                                "service":  "Jenkins",
                                "issue":    f"Jenkins accessible without login redirect — HIGH",
                                "severity": "HIGH",
                            })
                            log(f"Jenkins no-auth HIGH: {host}:{jenkins_port}", level="ok")

                        # User enumeration
                        people_out = _run(
                            f"curl -s --connect-timeout 5 http://{host}:{jenkins_port}/asynchPeople/",
                            timeout=10,
                        )
                        if "People" in people_out and "user" in people_out.lower():
                            issues.append({
                                "service":  "Jenkins",
                                "issue":    "Jenkins /asynchPeople/ accessible — user enumeration possible — MEDIUM",
                                "severity": "MEDIUM",
                            })

                        # Groovy script console — CRITICAL RCE
                        script_out = _run(
                            f"curl -s --connect-timeout 5 http://{host}:{jenkins_port}/script",
                            timeout=10,
                        )
                        if "Script Console" in script_out or "groovy" in script_out.lower():
                            issues.append({
                                "service":  "Jenkins",
                                "issue":    "Jenkins /script (Groovy console) accessible without auth — RCE — CRITICAL",
                                "severity": "CRITICAL",
                            })
                            log(f"Jenkins script console CRITICAL RCE: {host}:{jenkins_port}/script", level="ok")

            # --- GitLab ---
            for gl_port in [80, 443]:
                if gl_port in ports:
                    scheme = "https" if gl_port == 443 else "http"
                    gl_users = _run(
                        f"curl -s --connect-timeout 5 {scheme}://{host}/api/v4/users",
                        timeout=10,
                    )
                    try:
                        gl_data = json.loads(gl_users)
                        if isinstance(gl_data, list) and gl_data:
                            issues.append({
                                "service":  "GitLab",
                                "issue":    f"GitLab /api/v4/users returns {len(gl_data)} user(s) without auth — MEDIUM",
                                "severity": "MEDIUM",
                            })
                            log(f"GitLab user enum MEDIUM: {host}", level="ok")
                    except Exception:
                        pass

                    gl_admin = _run(
                        f"curl -s -o /dev/null -w '%{{http_code}}' --connect-timeout 5 {scheme}://{host}/admin",
                        timeout=10,
                    )
                    if gl_admin.strip() == "200":
                        issues.append({
                            "service":  "GitLab",
                            "issue":    "GitLab /admin accessible without auth — HIGH",
                            "severity": "HIGH",
                        })
                        log(f"GitLab /admin no-auth HIGH: {host}", level="ok")

            # --- Consul ---
            if 8500 in ports:
                consul_out = _run(
                    f"curl -s --connect-timeout 5 http://{host}:8500/v1/catalog/services",
                    timeout=10,
                )
                try:
                    consul_data = json.loads(consul_out)
                    if isinstance(consul_data, dict) and consul_data:
                        svc_count = len(consul_data)
                        issues.append({
                            "service":  "Consul",
                            "issue":    f"Consul service catalog exposed without auth — {svc_count} service(s) — HIGH",
                            "severity": "HIGH",
                        })
                        log(f"Consul catalog HIGH: {host}:8500 ({svc_count} services)", level="ok")
                except Exception:
                    pass

            # --- etcd ---
            if 2379 in ports:
                etcd_out = _run(
                    f"curl -s --connect-timeout 5 http://{host}:2379/v2/keys/",
                    timeout=10,
                )
                if '"action"' in etcd_out or '"nodes"' in etcd_out or '"key"' in etcd_out:
                    issues.append({
                        "service":  "etcd",
                        "issue":    "etcd key-value store accessible without auth — CRITICAL",
                        "severity": "CRITICAL",
                    })
                    log(f"etcd no-auth CRITICAL: {host}:2379", level="ok")

            if issues:
                findings[host] = issues

        return findings

    # ------------------------------------------------------------------
    # [12/12] SMTP, RMI, and miscellaneous
    # ------------------------------------------------------------------

    def _step12_smtp_rmi_misc(self, recon: dict) -> dict[str, list[dict]]:
        section("[12/12] SMTP / RMI / Miscellaneous Checks")

        findings: dict[str, list[dict]] = {}

        for host, ports in recon.get("ports", {}).items():
            issues: list[dict] = []

            # --- SMTP open relay ---
            for smtp_port in [25, 587, 465]:
                if smtp_port in ports:
                    log(f"SMTP relay test on {host}:{smtp_port} …", level="info")
                    # Use nmap script for relay check
                    smtp_relay = _run(
                        f"nmap -p {smtp_port} --script smtp-open-relay {host}",
                        timeout=30,
                    )
                    if "Server is an open relay" in smtp_relay or "open-relay" in smtp_relay.lower():
                        issues.append({
                            "service":  f"SMTP:{smtp_port}",
                            "issue":    "SMTP open relay detected — CRITICAL",
                            "severity": "CRITICAL",
                        })
                        log(f"SMTP open relay CRITICAL: {host}:{smtp_port}", level="ok")

                    # SMTP user enumeration
                    smtp_vrfy = _run(
                        f"nmap -p {smtp_port} --script smtp-enum-users "
                        f"--script-args smtp-enum-users.userlist=/dev/stdin {host} <<< 'root admin postmaster'",
                        timeout=20,
                    )
                    if "valid user" in smtp_vrfy.lower() or "exists" in smtp_vrfy.lower():
                        issues.append({
                            "service":  f"SMTP:{smtp_port}",
                            "issue":    "SMTP user enumeration via VRFY/EXPN — MEDIUM",
                            "severity": "MEDIUM",
                        })
                        log(f"SMTP user enum MEDIUM: {host}:{smtp_port}", level="ok")

            # --- RDP security ---
            if 3389 in ports:
                rdp_out = _run(
                    f"nmap -p 3389 --script rdp-enum-encryption {host}",
                    timeout=20,
                )
                if "CredSSP" not in rdp_out and "NLA" not in rdp_out:
                    issues.append({
                        "service":  "RDP",
                        "issue":    "RDP NLA/CredSSP not required — credential interception risk — HIGH",
                        "severity": "HIGH",
                    })
                    log(f"RDP no NLA HIGH: {host}:3389", level="ok")
                # BlueKeep indicator for old OS
                svc_os = ""
                for svc in recon.get("services", {}).get(host, []):
                    if svc.get("os"):
                        svc_os = svc["os"]
                        break
                if re.search(r"Windows (XP|7|2003|2008|Vista)", svc_os, re.IGNORECASE):
                    issues.append({
                        "service":  "RDP",
                        "issue":    f"OS '{svc_os}' may be vulnerable to BlueKeep (CVE-2019-0708) — CRITICAL",
                        "severity": "CRITICAL",
                    })
                    log(f"BlueKeep indicator CRITICAL: {host} OS={svc_os}", level="ok")

            # --- VNC ---
            if 5900 in ports or 5901 in ports:
                vnc_port = 5900 if 5900 in ports else 5901
                vnc_out = _run(
                    f"nmap -p {vnc_port} --script vnc-info,vnc-brute {host}",
                    timeout=30,
                )
                if "No authentication" in vnc_out or "None" in vnc_out:
                    issues.append({
                        "service":  f"VNC:{vnc_port}",
                        "issue":    "VNC running without authentication — CRITICAL",
                        "severity": "CRITICAL",
                    })
                    log(f"VNC no-auth CRITICAL: {host}:{vnc_port}", level="ok")
                elif "vnc-brute" in vnc_out.lower() and "Valid credentials" in vnc_out:
                    issues.append({
                        "service":  f"VNC:{vnc_port}",
                        "issue":    "VNC weak credentials found via brute — CRITICAL",
                        "severity": "CRITICAL",
                    })

            # --- NFS ---
            if 2049 in ports:
                nfs_out = _run(f"showmount -e {host}", timeout=15)
                if "Export list" in nfs_out or "/" in nfs_out:
                    # Check for world-readable exports
                    world_exports = [l for l in nfs_out.splitlines() if "everyone" in l.lower() or "*" in l or "0.0.0.0" in l]
                    sev = "CRITICAL" if world_exports else "HIGH"
                    issues.append({
                        "service":  "NFS",
                        "issue":    f"NFS exports accessible: {nfs_out[:200]} — {sev}",
                        "severity": sev,
                    })
                    log(f"NFS exports {sev}: {host}:2049", level="ok")

            # --- Memcached ---
            if 11211 in ports:
                mem_out = _run(
                    f"echo -e 'stats\\r\\nquit\\r\\n' | nc -w 2 {host} 11211",
                    timeout=10,
                )
                if "STAT " in mem_out or "version" in mem_out.lower():
                    issues.append({
                        "service":  "Memcached",
                        "issue":    "Memcached accessible without auth — stats returned — MEDIUM (amplification vector if UDP)",
                        "severity": "MEDIUM",
                    })
                    log(f"Memcached no-auth MEDIUM: {host}:11211", level="ok")

            # --- IPMI ---
            if 623 in ports:
                log(f"IPMI default cred test on {host}:623 …", level="info")
                if _cmd_exists("ipmitool"):
                    ipmi_out = _run(
                        f"ipmitool -I lanplus -H {host} -U admin -P admin chassis status 2>&1",
                        timeout=15,
                    )
                    if "System Power" in ipmi_out or "Chassis Power" in ipmi_out:
                        issues.append({
                            "service":  "IPMI",
                            "issue":    "IPMI accessible with default credentials admin:admin — CRITICAL",
                            "severity": "CRITICAL",
                        })
                        log(f"IPMI default creds CRITICAL: {host}:623", level="ok")
                    else:
                        issues.append({
                            "service":  "IPMI",
                            "issue":    "IPMI port 623 open — default credential test inconclusive (install ipmitool or test manually)",
                            "severity": "HIGH",
                        })
                else:
                    issues.append({
                        "service":  "IPMI",
                        "issue":    "IPMI port 623 open — ipmitool not installed; test manually",
                        "severity": "HIGH",
                    })
                    log(f"IPMI HIGH (ipmitool missing): {host}:623", level="ok")

            # --- Rsync ---
            if 873 in ports:
                rsync_out = _run(f"rsync rsync://{host}/", timeout=10)
                if rsync_out.strip() and "error" not in rsync_out.lower() and "refused" not in rsync_out.lower():
                    modules = [l.strip() for l in rsync_out.splitlines() if l.strip() and not l.startswith("@")]
                    issues.append({
                        "service":  "Rsync",
                        "issue":    f"Rsync module list returned ({len(modules)} module(s)): {modules[:5]} — HIGH",
                        "severity": "HIGH",
                    })
                    log(f"Rsync module list HIGH: {host}:873 — {modules[:3]}", level="ok")

                    # Test anonymous access to first module
                    if modules:
                        first_mod = modules[0].split()[0]
                        rsync_anon = _run(f"rsync --list-only rsync://{host}/{first_mod}/ 2>&1 | head -20", timeout=15)
                        if rsync_anon.strip() and "denied" not in rsync_anon.lower() and "error" not in rsync_anon.lower():
                            issues.append({
                                "service":  "Rsync",
                                "issue":    f"Anonymous access to module '{first_mod}': {rsync_anon[:150]} — CRITICAL",
                                "severity": "CRITICAL",
                            })
                            log(f"Rsync anonymous module access CRITICAL: {host}:873/{first_mod}", level="ok")

            if issues:
                findings[host] = issues

        return findings

    # ------------------------------------------------------------------
    # Consolidation
    # ------------------------------------------------------------------

    def _consolidate(self, recon: dict) -> list[dict]:
        findings: list[dict] = []

        # High-risk services
        for host, svcs in recon.get("services", {}).items():
            for svc in svcs:
                if svc.get("high_risk"):
                    port_name = _HIGH_RISK_PORTS.get(svc["port"], svc["name"])
                    findings.append({
                        "host":     host,
                        "severity": "HIGH",
                        "title":    f"High-risk service exposed: {port_name} (port {svc['port']})",
                        "detail":   svc.get("version", ""),
                    })

        # SSL issues
        for target_key, issues in recon.get("ssl_issues", {}).items():
            for issue in issues:
                sev = "CRITICAL" if "critical" in issue.lower() or "Heartbleed" in issue else "HIGH"
                findings.append({
                    "host":     target_key,
                    "severity": sev,
                    "title":    f"SSL/TLS issue: {issue}",
                    "detail":   "",
                })

        # SMB
        for host, info in recon.get("smb_info", {}).items():
            if info.get("writable"):
                findings.append({"host": host, "severity": "CRITICAL", "title": "SMB writable share detected", "detail": str(info.get("shares"))})
            if info.get("null_session"):
                findings.append({"host": host, "severity": "HIGH", "title": "SMB null session allowed", "detail": ""})

        # SNMP
        for host, strings in recon.get("snmp_info", {}).items():
            findings.append({
                "host":     host,
                "severity": "HIGH",
                "title":    "SNMP community strings discovered",
                "detail":   ", ".join(strings),
            })

        # Default creds
        for host, items in recon.get("default_creds", {}).items():
            for item in items:
                findings.append({
                    "host":     host,
                    "severity": item.get("severity", "HIGH"),
                    "title":    f"Default/missing credentials: {item.get('service')}",
                    "detail":   item.get("issue", ""),
                })

        # Nuclei
        for f in recon.get("nuclei_findings", []):
            sev  = f.get("info", {}).get("severity", "medium").upper()
            name = f.get("info", {}).get("name", f.get("template-id", "?"))
            host = f.get("host", "?")
            findings.append({"host": host, "severity": sev, "title": name, "detail": f.get("matched-at", "")})

        # Shodan CVEs
        for ip, data in recon.get("shodan_data", {}).items():
            for cve in data.get("vulns", {}).keys():
                findings.append({
                    "host":     ip,
                    "severity": "HIGH",
                    "title":    f"Shodan CVE: {cve}",
                    "detail":   data["vulns"][cve].get("summary", ""),
                })

        # DNS Advanced
        for domain, ddata in recon.get("dns_advanced", {}).items():
            if ddata.get("zone_transfer"):
                findings.append({
                    "host":     domain,
                    "severity": "CRITICAL",
                    "title":    "DNS zone transfer successful",
                    "detail":   f"Vulnerable nameservers: {ddata.get('zone_transfer_ns')}",
                })
            if ddata.get("amplification"):
                findings.append({
                    "host":     domain,
                    "severity": "HIGH",
                    "title":    "DNS amplification vector",
                    "detail":   "Large ANY response — UDP amplification possible",
                })
            if not ddata.get("dnssec"):
                findings.append({
                    "host":     domain,
                    "severity": "LOW",
                    "title":    "No DNSSEC configured",
                    "detail":   "",
                })
            for snoop in ddata.get("cache_snooping", []):
                findings.append({
                    "host":     domain,
                    "severity": "MEDIUM",
                    "title":    f"DNS cache snooping: {snoop}",
                    "detail":   "Internal DNS server caches external domain — reveals browsing behaviour",
                })

        # SSH / LDAP / DB
        for host, items in recon.get("ssh_ldap_db", {}).items():
            for item in items:
                findings.append({
                    "host":     host,
                    "severity": item.get("severity", "HIGH"),
                    "title":    f"{item.get('service')}: {item.get('issue', '')}",
                    "detail":   "",
                })

        # Infrastructure
        for host, items in recon.get("infrastructure", {}).items():
            for item in items:
                findings.append({
                    "host":     host,
                    "severity": item.get("severity", "HIGH"),
                    "title":    f"{item.get('service')}: {item.get('issue', '')}",
                    "detail":   "",
                })

        # SMTP / RMI / Misc
        for host, items in recon.get("smtp_rmi_misc", {}).items():
            for item in items:
                findings.append({
                    "host":     host,
                    "severity": item.get("severity", "HIGH"),
                    "title":    f"{item.get('service')}: {item.get('issue', '')}",
                    "detail":   "",
                })

        return findings
