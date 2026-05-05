"""
HUNTER — Cloud infrastructure bug bounty platform.

Covers: cloud provider detection, public bucket/blob enumeration, AWS/GCP/Azure
assessments, metadata service exposure testing, Nuclei cloud scans,
Kubernetes security assessment, container registry checks, CI/CD and Terraform
secrets, serverless function enumeration and logging gaps, and cross-account
IAM privilege escalation checks.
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
    extract_domain,
    is_ip,
    slugify,
)

# ---------------------------------------------------------------------------
# Cloud-specific constants
# ---------------------------------------------------------------------------

# Sensitive ports to flag when 0.0.0.0/0 is allowed
_SENSITIVE_PORTS = {
    22, 23, 25, 53, 80, 110, 135, 139, 143, 443,
    445, 1433, 1521, 2181, 3306, 3389, 5432, 5900,
    6379, 8080, 8443, 9042, 9200, 11211, 27017,
}

# AWS metadata endpoint
_AWS_METADATA    = "http://169.254.169.254/latest/meta-data/"
# GCP metadata endpoint
_GCP_METADATA    = "http://metadata.google.internal/computeMetadata/v1/"
# Azure metadata endpoint
_AZURE_METADATA  = "http://169.254.169.254/metadata/instance"

# Domain variants to test for bucket enumeration
_BUCKET_SUFFIXES = [
    "", "-backup", "-dev", "-staging", "-prod", "-assets",
    "-static", "-uploads", "-data", "-files", "-media",
    "-images", "-logs", "-archive", "-public", "-private",
    "-internal", "-test", "-demo", "-www", "-cdn",
]

# Patterns for sensitive env-var keys in Lambda / Cloud Functions / CI
_SECRET_KEY_PAT = re.compile(
    r"(?:password|passwd|secret|api_key|apikey|token|private_key|"
    r"access_key|credential|auth|key)",
    re.IGNORECASE,
)


class CloudPlatform:
    PLATFORM = "cloud"

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def run_recon(self, target: str, opts: dict) -> dict:
        """
        Full cloud infrastructure recon pipeline.

        Parameters
        ----------
        target : str
            AWS account ID, GCP project name, Azure subscription ID, or
            a domain/IP from which cloud assets will be discovered.
        opts : dict
            Supports:
              cloud_provider      : "aws" | "gcp" | "azure" | "auto" (default)
              aws_profile         : AWS CLI profile name
              gcp_project         : GCP project ID override
              azure_subscription  : Azure subscription ID override

        Returns
        -------
        dict with keys:
            target, provider, public_buckets, aws_findings, gcp_findings,
            azure_findings, metadata_exposed, nuclei_findings,
            kubernetes_findings, registry_findings, cicd_findings,
            serverless_findings, iam_advanced_findings, all_findings
        """
        section(f"Cloud recon → {target}")

        recon: dict[str, Any] = {
            "target":                target,
            "provider":              "unknown",
            "public_buckets":        [],
            "aws_findings":          [],
            "gcp_findings":          [],
            "azure_findings":        [],
            "metadata_exposed":      [],
            "nuclei_findings":       [],
            "kubernetes_findings":   [],
            "registry_findings":     [],
            "cicd_findings":         [],
            "serverless_findings":   [],
            "iam_advanced_findings": [],
            "all_findings":          [],
        }

        # [0/11] Cloud provider detection
        provider = self._detect_provider(target, opts)
        recon["provider"] = provider
        log(f"[0/11] Provider detected: {provider}", level="ok")

        # [1/11] Public asset discovery
        recon["public_buckets"] = self._public_asset_discovery(target, provider, opts)
        log(f"[1/11] Public buckets/blobs: {len(recon['public_buckets'])} finding(s).", level="ok")

        # [2/11] AWS assessment
        if provider in ("aws", "multi"):
            recon["aws_findings"] = self._aws_assessment(target, opts)
            log(f"[2/11] AWS: {len(recon['aws_findings'])} finding(s).", level="ok")
        else:
            log("[2/11] AWS assessment skipped (provider not AWS).", level="info")

        # [3/11] GCP assessment
        if provider in ("gcp", "multi"):
            recon["gcp_findings"] = self._gcp_assessment(target, opts)
            log(f"[3/11] GCP: {len(recon['gcp_findings'])} finding(s).", level="ok")
        else:
            log("[3/11] GCP assessment skipped (provider not GCP).", level="info")

        # [4/11] Azure assessment
        if provider in ("azure", "multi"):
            recon["azure_findings"] = self._azure_assessment(target, opts)
            log(f"[4/11] Azure: {len(recon['azure_findings'])} finding(s).", level="ok")
        else:
            log("[4/11] Azure assessment skipped (provider not Azure).", level="info")

        # [5/11] Metadata service exposure
        recon["metadata_exposed"] = self._metadata_exposure(target, opts)
        log(f"[5/11] Metadata exposure: {len(recon['metadata_exposed'])} finding(s).", level="ok")

        # [6/11] Nuclei cloud scan
        recon["nuclei_findings"] = self._nuclei_scan(target)
        log(f"[6/11] Nuclei: {len(recon['nuclei_findings'])} finding(s).", level="ok")

        # [7/11] Kubernetes security assessment
        recon["kubernetes_findings"] = self._step7_kubernetes(opts)
        log(f"[7/11] Kubernetes: {len(recon['kubernetes_findings'])} finding(s).", level="ok")

        # [8/11] Container registry checks
        recon["registry_findings"] = self._step8_container_registry(opts)
        log(f"[8/11] Container registry: {len(recon['registry_findings'])} finding(s).", level="ok")

        # [9/11] CI/CD and Terraform secrets
        recon["cicd_findings"] = self._step9_cicd_terraform(target, opts)
        log(f"[9/11] CI/CD & Terraform: {len(recon['cicd_findings'])} finding(s).", level="ok")

        # [10/11] Serverless functions and logging gaps
        recon["serverless_findings"] = self._step10_serverless_logging(opts)
        log(f"[10/11] Serverless/logging: {len(recon['serverless_findings'])} finding(s).", level="ok")

        # [11/11] Cross-account IAM privilege escalation
        recon["iam_advanced_findings"] = self._step11_cross_account_iam(opts)
        log(f"[11/11] IAM advanced: {len(recon['iam_advanced_findings'])} finding(s).", level="ok")

        # Consolidate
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
        a("HUNTER  —  Cloud Infrastructure Briefing")
        a("=" * 70)

        findings = recon.get("all_findings", [])
        crit     = [f for f in findings if f.get("severity") == "CRITICAL"]
        high     = [f for f in findings if f.get("severity") == "HIGH"]
        med      = [f for f in findings if f.get("severity") == "MEDIUM"]

        a(f"\nTarget      : {recon.get('target', '?')}")
        a(f"Provider    : {recon.get('provider', 'unknown').upper()}")
        a(f"Findings    : {len(crit)} CRITICAL  |  {len(high)} HIGH  |  {len(med)} MEDIUM\n")

        # Public buckets
        buckets = recon.get("public_buckets", [])
        if buckets:
            a("─" * 70)
            a("PUBLIC / EXPOSED CLOUD STORAGE")
            a("─" * 70)
            for b in buckets:
                sev    = b.get("severity", "HIGH")
                url    = b.get("url", "?")
                prov   = b.get("provider", "?").upper()
                note   = b.get("note", "")
                status = b.get("status", "?")
                a(f"  [{sev}]  [{prov}]  {url}  (HTTP {status})  —  {note}")

        # AWS findings
        aws_f = recon.get("aws_findings", [])
        if aws_f:
            a("\n" + "─" * 70)
            a("AWS FINDINGS")
            a("─" * 70)
            for f in aws_f:
                sev    = f.get("severity", "HIGH")
                title  = f.get("title", "?")
                detail = f.get("detail", "")[:120]
                a(f"  [{sev}]  {title}")
                if detail:
                    a(f"       {detail}")

        # GCP findings
        gcp_f = recon.get("gcp_findings", [])
        if gcp_f:
            a("\n" + "─" * 70)
            a("GCP FINDINGS")
            a("─" * 70)
            for f in gcp_f:
                sev    = f.get("severity", "HIGH")
                title  = f.get("title", "?")
                detail = f.get("detail", "")[:120]
                a(f"  [{sev}]  {title}")
                if detail:
                    a(f"       {detail}")

        # Azure findings
        az_f = recon.get("azure_findings", [])
        if az_f:
            a("\n" + "─" * 70)
            a("AZURE FINDINGS")
            a("─" * 70)
            for f in az_f:
                sev    = f.get("severity", "HIGH")
                title  = f.get("title", "?")
                detail = f.get("detail", "")[:120]
                a(f"  [{sev}]  {title}")
                if detail:
                    a(f"       {detail}")

        # Metadata
        meta = recon.get("metadata_exposed", [])
        if meta:
            a("\n" + "─" * 70)
            a("METADATA SERVICE EXPOSURE")
            a("─" * 70)
            for f in meta:
                sev    = f.get("severity", "CRITICAL")
                url    = f.get("url", "?")
                detail = f.get("detail", "")
                a(f"  [{sev}]  {url}  —  {detail}")

        # Nuclei
        nf = recon.get("nuclei_findings", [])
        if nf:
            a("\n" + "─" * 70)
            a("NUCLEI CLOUD FINDINGS")
            a("─" * 70)
            for f in nf:
                sev  = f.get("info", {}).get("severity", "?").upper()
                name = f.get("info", {}).get("name", f.get("template-id", "?"))
                host = f.get("host", "?")
                a(f"  [{sev}]  {host}  —  {name}")

        # Kubernetes
        k8s_f = recon.get("kubernetes_findings", [])
        if k8s_f:
            a("\n" + "─" * 70)
            a("KUBERNETES SECURITY FINDINGS")
            a("─" * 70)
            for f in k8s_f:
                sev    = f.get("severity", "HIGH")
                title  = f.get("title", "?")
                detail = f.get("detail", "")[:120]
                a(f"  [{sev}]  {title}")
                if detail:
                    a(f"       {detail}")

        # Container registry
        reg_f = recon.get("registry_findings", [])
        if reg_f:
            a("\n" + "─" * 70)
            a("CONTAINER REGISTRY FINDINGS")
            a("─" * 70)
            for f in reg_f:
                sev    = f.get("severity", "HIGH")
                title  = f.get("title", "?")
                detail = f.get("detail", "")[:120]
                a(f"  [{sev}]  {title}")
                if detail:
                    a(f"       {detail}")

        # CI/CD and Terraform
        cicd_f = recon.get("cicd_findings", [])
        if cicd_f:
            a("\n" + "─" * 70)
            a("CI/CD & TERRAFORM FINDINGS")
            a("─" * 70)
            for f in cicd_f:
                sev    = f.get("severity", "HIGH")
                title  = f.get("title", "?")
                detail = f.get("detail", "")[:120]
                a(f"  [{sev}]  {title}")
                if detail:
                    a(f"       {detail}")

        # Serverless and logging
        sls_f = recon.get("serverless_findings", [])
        if sls_f:
            a("\n" + "─" * 70)
            a("SERVERLESS / LOGGING FINDINGS")
            a("─" * 70)
            for f in sls_f:
                sev    = f.get("severity", "HIGH")
                title  = f.get("title", "?")
                detail = f.get("detail", "")[:120]
                a(f"  [{sev}]  {title}")
                if detail:
                    a(f"       {detail}")

        # IAM advanced / cross-account
        iam_f = recon.get("iam_advanced_findings", [])
        if iam_f:
            a("\n" + "─" * 70)
            a("IAM PRIVILEGE ESCALATION / CROSS-ACCOUNT FINDINGS")
            a("─" * 70)
            for f in iam_f:
                sev    = f.get("severity", "HIGH")
                title  = f.get("title", "?")
                detail = f.get("detail", "")[:120]
                a(f"  [{sev}]  {title}")
                if detail:
                    a(f"       {detail}")

        # All findings
        if findings:
            a("\n" + "=" * 70)
            a("CONSOLIDATED FINDINGS  (CRITICAL → HIGH → MEDIUM)")
            a("=" * 70)
            sev_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
            sorted_f  = sorted(findings, key=lambda x: sev_order.get(x.get("severity", "INFO"), 9))
            for f in sorted_f:
                sev    = f.get("severity", "INFO")
                title  = f.get("title", "")
                detail = f.get("detail", "")[:100]
                marker = {"CRITICAL": "!!", "HIGH": "! ", "MEDIUM": "- "}.get(sev, "  ")
                a(f"  {marker} [{sev}]  {title}")
                if detail:
                    a(f"       {detail}")

        a("\n" + "=" * 70)
        return "\n".join(lines)

    # ------------------------------------------------------------------
    # Step implementations
    # ------------------------------------------------------------------

    # [0/11] Cloud provider detection
    def _detect_provider(self, target: str, opts: dict) -> str:
        """
        Determine the cloud provider from opts, DNS/HTTP indicators, or
        heuristics about the target string.
        """
        # Explicit override wins
        explicit = opts.get("cloud_provider", "auto").lower()
        if explicit != "auto":
            return explicit

        # Heuristic on the target string itself
        target_lower = target.lower()
        if "amazonaws.com" in target_lower or re.match(r"^\d{12}$", target):
            return "aws"
        if "googleapis.com" in target_lower or "google" in target_lower:
            return "gcp"
        if "azure.com" in target_lower or "microsoft.com" in target_lower:
            return "azure"

        # DNS / HTTP probe when target looks like a domain
        domain = extract_domain(target)
        if not is_ip(domain) and "." in domain:
            return self._probe_cloud_indicators(domain)

        return "unknown"

    @staticmethod
    def _probe_cloud_indicators(domain: str) -> str:
        """Check DNS CNAME / HTTP response headers for cloud fingerprints."""
        # DNS CNAME probe
        cname_out = _run(f"dig +short CNAME {domain}", timeout=10)
        cname_out_lower = cname_out.lower()

        aws_indicators   = ["amazonaws.com", "cloudfront.net", "s3.amazonaws.com", "elasticloadbalancing"]
        gcp_indicators   = ["googleapis.com", "googlehosted.com", "appspot.com"]
        azure_indicators = ["azure.com", "cloudapp.net", "azurewebsites.net", "trafficmanager.net"]

        for indicator in aws_indicators:
            if indicator in cname_out_lower:
                return "aws"
        for indicator in gcp_indicators:
            if indicator in cname_out_lower:
                return "gcp"
        for indicator in azure_indicators:
            if indicator in cname_out_lower:
                return "azure"

        # HTTP header probe
        http_out = _run(f"curl -sI --connect-timeout 5 https://{domain} 2>/dev/null", timeout=15)
        http_lower = http_out.lower()

        if "cloudfront" in http_lower or "x-amz-" in http_lower or "x-amzn-" in http_lower:
            return "aws"
        if "x-goog-" in http_lower or "via: google" in http_lower:
            return "gcp"
        if "x-ms-" in http_lower or "azure" in http_lower:
            return "azure"

        return "unknown"

    # [1/11] Public asset discovery
    def _public_asset_discovery(self, target: str, provider: str, opts: dict) -> list[dict]:
        domain  = extract_domain(target)
        company = domain.split(".")[0] if "." in domain else slugify(target)

        # Generate bucket name variants
        candidate_names: list[str] = []
        for suffix in _BUCKET_SUFFIXES:
            candidate_names.append(f"{domain}{suffix}")
            if company and company != domain:
                candidate_names.append(f"{company}{suffix}")

        # Deduplicate while preserving order
        seen: set[str] = set()
        unique_names: list[str] = []
        for n in candidate_names:
            if n not in seen:
                seen.add(n)
                unique_names.append(n)

        findings: list[dict] = []

        for bucket in unique_names:
            # AWS S3
            if provider in ("aws", "unknown", "multi"):
                result = self._test_s3_bucket(bucket)
                if result:
                    findings.append(result)

            # GCS
            if provider in ("gcp", "unknown", "multi"):
                result = self._test_gcs_bucket(bucket)
                if result:
                    findings.append(result)

            # Azure Blob — requires a container name; try common ones
            if provider in ("azure", "unknown", "multi"):
                company_slug = slugify(company)
                for container in ["", "data", "uploads", "public", "static", "backup"]:
                    result = self._test_azure_blob(company_slug, container or bucket)
                    if result:
                        findings.append(result)
                        break  # one per company slug is enough

        return findings

    @staticmethod
    def _test_s3_bucket(bucket: str) -> dict | None:
        url = f"https://{bucket}.s3.amazonaws.com/"
        out = _run(f"curl -s -o /dev/null -w '%{{http_code}}' --connect-timeout 5 '{url}'", timeout=15)
        code = out.strip()
        if code == "200":
            return {
                "url":      url,
                "provider": "aws",
                "status":   code,
                "severity": "CRITICAL",
                "note":     "S3 bucket is PUBLICLY READABLE",
            }
        if code == "403":
            # Bucket exists but is private — still useful intel
            return {
                "url":      url,
                "provider": "aws",
                "status":   code,
                "severity": "INFO",
                "note":     "S3 bucket exists (private — 403 Forbidden)",
            }
        return None

    @staticmethod
    def _test_gcs_bucket(bucket: str) -> dict | None:
        url = f"https://storage.googleapis.com/{bucket}/"
        out = _run(f"curl -s -o /dev/null -w '%{{http_code}}' --connect-timeout 5 '{url}'", timeout=15)
        code = out.strip()
        if code == "200":
            return {
                "url":      url,
                "provider": "gcp",
                "status":   code,
                "severity": "CRITICAL",
                "note":     "GCS bucket is PUBLICLY READABLE",
            }
        if code == "403":
            return {
                "url":      url,
                "provider": "gcp",
                "status":   code,
                "severity": "INFO",
                "note":     "GCS bucket exists (private — 403 Forbidden)",
            }
        return None

    @staticmethod
    def _test_azure_blob(account: str, container: str) -> dict | None:
        url = (
            f"https://{account}.blob.core.windows.net/{container}"
            f"/?restype=container&comp=list"
        )
        out = _run(f"curl -s -o /dev/null -w '%{{http_code}}' --connect-timeout 5 '{url}'", timeout=15)
        code = out.strip()
        if code == "200":
            return {
                "url":      url,
                "provider": "azure",
                "status":   code,
                "severity": "CRITICAL",
                "note":     "Azure Blob container is PUBLICLY LISTABLE",
            }
        if code == "403":
            return {
                "url":      url,
                "provider": "azure",
                "status":   code,
                "severity": "INFO",
                "note":     "Azure Blob container exists (private — 403 Forbidden)",
            }
        return None

    # [2/11] AWS assessment
    def _aws_assessment(self, target: str, opts: dict) -> list[dict]:
        profile_flag = f"--profile {opts['aws_profile']}" if opts.get("aws_profile") else ""
        aws          = f"aws {profile_flag}"

        # Verify credentials
        identity = _run(f"{aws} sts get-caller-identity --output json", timeout=20)
        try:
            id_data = json.loads(identity)
        except (json.JSONDecodeError, TypeError):
            log("AWS credentials not available — AWS assessment skipped.", level="warn")
            return []

        log(f"AWS identity: {id_data.get('Arn', '?')}", level="info")
        findings: list[dict] = []

        # S3 bucket ACLs
        findings += self._aws_s3_check(aws)

        # EC2 security groups
        findings += self._aws_sg_check(aws)

        # IAM — users, roles, credential report
        findings += self._aws_iam_check(aws)

        # RDS — public accessibility
        findings += self._aws_rds_check(aws)

        # Lambda — env vars with secrets
        findings += self._aws_lambda_check(aws)

        # Prowler comprehensive scan
        if _cmd_exists("prowler"):
            log("Running prowler aws scan …", level="info")
            for item in _run_json(f"prowler aws --output-formats json-ocsf -q 2>/dev/null", timeout=600):
                sev = item.get("severity", "medium").upper()
                if sev not in ("CRITICAL", "HIGH", "MEDIUM"):
                    continue
                findings.append({
                    "severity": sev,
                    "title":    item.get("title", item.get("check_id", "Prowler finding")),
                    "detail":   item.get("status_extended", ""),
                    "_tool":    "prowler",
                })
        else:
            log("prowler not found — skipping comprehensive AWS scan.", level="warn")

        return findings

    @staticmethod
    def _aws_s3_check(aws: str) -> list[dict]:
        findings: list[dict] = []
        buckets_out = _run(f"{aws} s3 ls --output json 2>/dev/null", timeout=30)
        # "aws s3 ls" output is not JSON — parse lines: "2023-01-01 12:00:00 bucket-name"
        bucket_names: list[str] = []
        for line in buckets_out.splitlines():
            parts = line.strip().split()
            if len(parts) >= 3:
                bucket_names.append(parts[-1])

        for bucket in bucket_names:
            acl_out = _run(f"{aws} s3api get-bucket-acl --bucket {bucket} --output json 2>/dev/null", timeout=15)
            try:
                acl_data = json.loads(acl_out)
            except (json.JSONDecodeError, TypeError):
                continue
            for grant in acl_data.get("Grants", []):
                grantee = grant.get("Grantee", {})
                uri     = grantee.get("URI", "")
                perms   = grant.get("Permission", "")
                if "AllUsers" in uri or "AuthenticatedUsers" in uri:
                    sev = "CRITICAL" if "AllUsers" in uri else "HIGH"
                    findings.append({
                        "severity": sev,
                        "title":    f"S3 bucket public ACL: {bucket}",
                        "detail":   f"Grantee: {uri}  Permission: {perms}",
                        "_tool":    "aws-s3api",
                    })

        return findings

    @staticmethod
    def _aws_sg_check(aws: str) -> list[dict]:
        findings: list[dict] = []
        out = _run(f"{aws} ec2 describe-security-groups --output json 2>/dev/null", timeout=30)
        try:
            data = json.loads(out)
        except (json.JSONDecodeError, TypeError):
            return findings
        for sg in data.get("SecurityGroups", []):
            sg_id   = sg.get("GroupId", "?")
            sg_name = sg.get("GroupName", "?")
            for rule in sg.get("IpPermissions", []):
                from_port = rule.get("FromPort", 0)
                to_port   = rule.get("ToPort", 65535)
                for ip_range in rule.get("IpRanges", []):
                    cidr = ip_range.get("CidrIp", "")
                    if cidr in ("0.0.0.0/0", "::/0"):
                        # Check if any sensitive port is in range
                        exposed = [
                            p for p in _SENSITIVE_PORTS
                            if from_port <= p <= to_port
                        ]
                        if exposed or from_port == 0:
                            findings.append({
                                "severity": "HIGH",
                                "title":    f"EC2 security group {sg_name} ({sg_id}) allows 0.0.0.0/0",
                                "detail":   f"Ports {from_port}-{to_port}  Sensitive: {exposed}",
                                "_tool":    "aws-ec2",
                            })
        return findings

    @staticmethod
    def _aws_iam_check(aws: str) -> list[dict]:
        findings: list[dict] = []

        # Trigger credential report generation
        _run(f"{aws} iam generate-credential-report 2>/dev/null", timeout=30)
        import time; time.sleep(3)
        report_out = _run(f"{aws} iam get-credential-report --output json 2>/dev/null", timeout=15)

        try:
            report_data = json.loads(report_out)
            import base64
            csv_content = base64.b64decode(report_data.get("Content", "")).decode("utf-8", errors="replace")
            lines = csv_content.splitlines()
            if len(lines) > 1:
                headers = lines[0].split(",")
                for row_line in lines[1:]:
                    row = dict(zip(headers, row_line.split(",")))
                    user = row.get("user", "?")
                    if row.get("mfa_active", "false").lower() == "false" and user != "<root_account>":
                        findings.append({
                            "severity": "HIGH",
                            "title":    f"IAM user '{user}' has no MFA enabled",
                            "detail":   "",
                            "_tool":    "aws-iam-report",
                        })
                    if row.get("access_key_1_active", "false").lower() == "true":
                        last_used = row.get("access_key_1_last_used_date", "N/A")
                        if last_used in ("N/A", "no_information"):
                            findings.append({
                                "severity": "MEDIUM",
                                "title":    f"IAM user '{user}' has an access key that was never used",
                                "detail":   "",
                                "_tool":    "aws-iam-report",
                            })
        except Exception:
            pass

        return findings

    @staticmethod
    def _aws_rds_check(aws: str) -> list[dict]:
        findings: list[dict] = []
        out = _run(f"{aws} rds describe-db-instances --output json 2>/dev/null", timeout=30)
        try:
            data = json.loads(out)
        except (json.JSONDecodeError, TypeError):
            return findings
        for db in data.get("DBInstances", []):
            if db.get("PubliclyAccessible"):
                db_id = db.get("DBInstanceIdentifier", "?")
                findings.append({
                    "severity": "CRITICAL",
                    "title":    f"RDS instance '{db_id}' is publicly accessible",
                    "detail":   f"Engine: {db.get('Engine')}  Endpoint: {db.get('Endpoint', {}).get('Address', '?')}",
                    "_tool":    "aws-rds",
                })
        return findings

    @staticmethod
    def _aws_lambda_check(aws: str) -> list[dict]:
        findings: list[dict] = []
        out = _run(f"{aws} lambda list-functions --output json 2>/dev/null", timeout=30)
        try:
            data = json.loads(out)
        except (json.JSONDecodeError, TypeError):
            return findings

        for fn in data.get("Functions", []):
            fn_name = fn.get("FunctionName", "?")
            env_vars = fn.get("Environment", {}).get("Variables", {})
            for key, value in env_vars.items():
                if _SECRET_KEY_PAT.search(key) and value:
                    findings.append({
                        "severity": "HIGH",
                        "title":    f"Lambda '{fn_name}' has sensitive env var: {key}",
                        "detail":   "Value present — review for hardcoded secrets",
                        "_tool":    "aws-lambda",
                    })
        return findings

    # [3/11] GCP assessment
    def _gcp_assessment(self, target: str, opts: dict) -> list[dict]:
        # Check active gcloud account
        auth_out = _run("gcloud auth list --format=json 2>/dev/null", timeout=15)
        try:
            auth_data = json.loads(auth_out)
            if not auth_data:
                log("No active gcloud account — GCP assessment skipped.", level="warn")
                return []
        except (json.JSONDecodeError, TypeError):
            log("gcloud not configured — GCP assessment skipped.", level="warn")
            return []

        project = opts.get("gcp_project") or self._gcp_active_project()
        if not project:
            log("Could not determine GCP project — GCP assessment skipped.", level="warn")
            return []

        log(f"GCP project: {project}", level="info")
        findings: list[dict] = []

        # IAM policy — allUsers / allAuthenticatedUsers
        findings += self._gcp_iam_check(project)

        # GCS bucket ACLs
        findings += self._gcp_gcs_check()

        # Firewall rules — 0.0.0.0/0 on sensitive ports
        findings += self._gcp_firewall_check(project)

        # Cloud SQL public instances
        findings += self._gcp_sql_check(project)

        return findings

    @staticmethod
    def _gcp_active_project() -> str:
        out = _run("gcloud config get-value project 2>/dev/null", timeout=10)
        return out.strip()

    @staticmethod
    def _gcp_iam_check(project: str) -> list[dict]:
        findings: list[dict] = []
        out = _run(f"gcloud projects get-iam-policy {project} --format=json 2>/dev/null", timeout=30)
        try:
            data = json.loads(out)
        except (json.JSONDecodeError, TypeError):
            return findings
        for binding in data.get("bindings", []):
            role    = binding.get("role", "?")
            members = binding.get("members", [])
            for member in members:
                if member in ("allUsers", "allAuthenticatedUsers"):
                    sev = "CRITICAL" if member == "allUsers" else "HIGH"
                    findings.append({
                        "severity": sev,
                        "title":    f"GCP IAM: {member} has role {role}",
                        "detail":   f"Project: {project}",
                        "_tool":    "gcloud-iam",
                    })
        return findings

    @staticmethod
    def _gcp_gcs_check() -> list[dict]:
        findings: list[dict] = []
        buckets_out = _run("gsutil ls 2>/dev/null", timeout=30)
        for line in buckets_out.splitlines():
            bucket = line.strip().rstrip("/")
            if not bucket.startswith("gs://"):
                continue
            acl_out = _run(f"gsutil acl get {bucket} 2>/dev/null", timeout=15)
            try:
                acl_data = json.loads(acl_out)
            except (json.JSONDecodeError, TypeError):
                continue
            for entry in acl_data if isinstance(acl_data, list) else []:
                scope = entry.get("scope", {})
                role  = entry.get("role", "?")
                scope_type = scope.get("type", "")
                if scope_type in ("AllUsers", "AllAuthenticatedUsers"):
                    sev = "CRITICAL" if scope_type == "AllUsers" else "HIGH"
                    findings.append({
                        "severity": sev,
                        "title":    f"GCS bucket public ACL: {bucket}",
                        "detail":   f"Scope: {scope_type}  Role: {role}",
                        "_tool":    "gsutil",
                    })
        return findings

    @staticmethod
    def _gcp_firewall_check(project: str) -> list[dict]:
        findings: list[dict] = []
        out = _run(f"gcloud compute firewall-rules list --project {project} --format=json 2>/dev/null", timeout=30)
        try:
            rules = json.loads(out)
        except (json.JSONDecodeError, TypeError):
            return findings
        for rule in rules:
            if rule.get("direction") != "INGRESS":
                continue
            sources = rule.get("sourceRanges", [])
            if "0.0.0.0/0" not in sources and "::/0" not in sources:
                continue
            allowed = rule.get("allowed", [])
            for allow in allowed:
                ports = allow.get("ports", [])
                for port_spec in ports:
                    # port_spec may be "22", "80-443"
                    try:
                        if "-" in str(port_spec):
                            lo, hi = (int(x) for x in str(port_spec).split("-"))
                        else:
                            lo = hi = int(port_spec)
                        exposed = [p for p in _SENSITIVE_PORTS if lo <= p <= hi]
                        if exposed:
                            findings.append({
                                "severity": "HIGH",
                                "title":    f"GCP firewall rule '{rule.get('name')}' allows 0.0.0.0/0",
                                "detail":   f"Ports {port_spec}  Sensitive: {exposed}",
                                "_tool":    "gcloud-firewall",
                            })
                    except (ValueError, TypeError):
                        continue
        return findings

    @staticmethod
    def _gcp_sql_check(project: str) -> list[dict]:
        findings: list[dict] = []
        out = _run(f"gcloud sql instances list --project {project} --format=json 2>/dev/null", timeout=30)
        try:
            instances = json.loads(out)
        except (json.JSONDecodeError, TypeError):
            return findings
        for inst in instances:
            name = inst.get("name", "?")
            settings = inst.get("settings", {})
            auth_networks = settings.get("ipConfiguration", {}).get("authorizedNetworks", [])
            for network in auth_networks:
                if network.get("value") in ("0.0.0.0/0", "::/0"):
                    findings.append({
                        "severity": "CRITICAL",
                        "title":    f"Cloud SQL instance '{name}' allows 0.0.0.0/0",
                        "detail":   f"Database: {inst.get('databaseVersion', '?')}",
                        "_tool":    "gcloud-sql",
                    })
        return findings

    # [4/11] Azure assessment
    def _azure_assessment(self, target: str, opts: dict) -> list[dict]:
        # Check active Azure account
        account_out = _run("az account show --output json 2>/dev/null", timeout=15)
        try:
            account_data = json.loads(account_out)
            if not account_data.get("id"):
                log("No active Azure session — Azure assessment skipped.", level="warn")
                return []
        except (json.JSONDecodeError, TypeError):
            log("az CLI not configured — Azure assessment skipped.", level="warn")
            return []

        sub = opts.get("azure_subscription") or account_data.get("id", "")
        log(f"Azure subscription: {sub}", level="info")
        findings: list[dict] = []

        # Storage accounts — public blob access
        findings += self._azure_storage_check()

        # NSG rules — 0.0.0.0/0
        findings += self._azure_nsg_check()

        # SQL servers — public access
        findings += self._azure_sql_check()

        # Key Vault — access policies
        findings += self._azure_keyvault_check()

        return findings

    @staticmethod
    def _azure_storage_check() -> list[dict]:
        findings: list[dict] = []
        out = _run("az storage account list --output json 2>/dev/null", timeout=30)
        try:
            accounts = json.loads(out)
        except (json.JSONDecodeError, TypeError):
            return findings
        for acc in accounts:
            name = acc.get("name", "?")
            # Public blob access allowed at account level
            allow_blob = (
                acc.get("allowBlobPublicAccess")
                or acc.get("properties", {}).get("allowBlobPublicAccess")
            )
            if allow_blob:
                findings.append({
                    "severity": "HIGH",
                    "title":    f"Azure storage account '{name}' allows public blob access",
                    "detail":   f"Location: {acc.get('location', '?')}",
                    "_tool":    "az-storage",
                })
        return findings

    @staticmethod
    def _azure_nsg_check() -> list[dict]:
        findings: list[dict] = []
        out = _run("az network nsg list --output json 2>/dev/null", timeout=30)
        try:
            nsgs = json.loads(out)
        except (json.JSONDecodeError, TypeError):
            return findings
        for nsg in nsgs:
            nsg_name = nsg.get("name", "?")
            for rule in nsg.get("securityRules", []):
                if rule.get("direction") != "Inbound":
                    continue
                if rule.get("access") != "Allow":
                    continue
                src = rule.get("sourceAddressPrefix", "")
                if src not in ("*", "0.0.0.0/0", "Internet", "Any"):
                    continue
                port_range = rule.get("destinationPortRange", "")
                # "*" means all ports
                exposed: list[int] = []
                if port_range == "*":
                    exposed = list(_SENSITIVE_PORTS)[:5]  # sample
                else:
                    try:
                        if "-" in str(port_range):
                            lo, hi = (int(x) for x in str(port_range).split("-"))
                            exposed = [p for p in _SENSITIVE_PORTS if lo <= p <= hi]
                        else:
                            p = int(port_range)
                            if p in _SENSITIVE_PORTS:
                                exposed = [p]
                    except (ValueError, TypeError):
                        pass
                if exposed or port_range == "*":
                    findings.append({
                        "severity": "HIGH",
                        "title":    f"Azure NSG '{nsg_name}' rule '{rule.get('name')}' allows 0.0.0.0/0",
                        "detail":   f"Port(s): {port_range}  Sensitive: {exposed}",
                        "_tool":    "az-nsg",
                    })
        return findings

    @staticmethod
    def _azure_sql_check() -> list[dict]:
        findings: list[dict] = []
        out = _run("az sql server list --output json 2>/dev/null", timeout=30)
        try:
            servers = json.loads(out)
        except (json.JSONDecodeError, TypeError):
            return findings
        for srv in servers:
            name = srv.get("name", "?")
            rg   = srv.get("resourceGroup", "?")
            # Check firewall rules for 0.0.0.0/0
            fw_out = _run(
                f"az sql server firewall-rule list --server {name} --resource-group {rg} --output json 2>/dev/null",
                timeout=15,
            )
            try:
                rules = json.loads(fw_out)
            except (json.JSONDecodeError, TypeError):
                rules = []
            for rule in rules:
                if rule.get("startIpAddress") == "0.0.0.0" and rule.get("endIpAddress") in ("0.0.0.0", "255.255.255.255"):
                    findings.append({
                        "severity": "CRITICAL",
                        "title":    f"Azure SQL Server '{name}' allows 0.0.0.0/0 via firewall rule '{rule.get('name')}'",
                        "detail":   f"Resource group: {rg}",
                        "_tool":    "az-sql",
                    })
        return findings

    @staticmethod
    def _azure_keyvault_check() -> list[dict]:
        findings: list[dict] = []
        out = _run("az keyvault list --output json 2>/dev/null", timeout=30)
        try:
            vaults = json.loads(out)
        except (json.JSONDecodeError, TypeError):
            return findings
        for vault in vaults:
            name = vault.get("name", "?")
            props = vault.get("properties", {})
            # Check if soft-delete is disabled (risk of permanent deletion)
            if not props.get("enableSoftDelete", True):
                findings.append({
                    "severity": "HIGH",
                    "title":    f"Azure Key Vault '{name}' has soft-delete DISABLED",
                    "detail":   "Secrets could be permanently deleted without recovery",
                    "_tool":    "az-keyvault",
                })
            # Check for public network access
            public_access = props.get("publicNetworkAccess", "Enabled")
            if public_access == "Enabled":
                # Check if there is no private endpoint
                pe = props.get("privateEndpointConnections", [])
                if not pe:
                    findings.append({
                        "severity": "MEDIUM",
                        "title":    f"Azure Key Vault '{name}' is publicly accessible (no private endpoint)",
                        "detail":   "Consider restricting to VNet or private endpoint",
                        "_tool":    "az-keyvault",
                    })
        return findings

    # [5/11] Metadata service exposure
    def _metadata_exposure(self, target: str, opts: dict) -> list[dict]:
        """
        Test whether cloud metadata endpoints are reachable from a web target.
        If target is a domain/IP, probe directly (useful when running inside cloud).
        Also tests SSRF vectors if a web target is provided.
        """
        findings: list[dict] = []

        # Direct reachability (from agent's current network position)
        meta_endpoints = [
            {
                "url":      _AWS_METADATA,
                "provider": "aws",
                "headers":  "",
                "expected": "ami-id",
            },
            {
                "url":      _GCP_METADATA + "project/project-id",
                "provider": "gcp",
                "headers":  '-H "Metadata-Flavor: Google"',
                "expected": "",
            },
            {
                "url":      _AZURE_METADATA + "?api-version=2021-02-01&format=json",
                "provider": "azure",
                "headers":  '-H "Metadata: true"',
                "expected": "compute",
            },
        ]

        for ep in meta_endpoints:
            out = _run(
                f"curl -s --connect-timeout 3 {ep['headers']} '{ep['url']}'",
                timeout=10,
            )
            if out and (ep["expected"] in out or len(out) > 20):
                findings.append({
                    "url":      ep["url"],
                    "provider": ep["provider"],
                    "severity": "CRITICAL",
                    "detail":   f"Cloud metadata service ({ep['provider'].upper()}) is DIRECTLY REACHABLE — SSRF may yield credentials",
                })

        # If target is a web URL, attempt SSRF probe via common parameters
        domain = extract_domain(target)
        if domain and not is_ip(domain) and "." in domain:
            for scheme in ("http", "https"):
                base = f"{scheme}://{domain}"
                for param in ("url", "redirect", "dest", "target", "path", "uri", "link"):
                    ssrf_url = f"{base}/?{param}={_AWS_METADATA}"
                    out = _run(
                        f"curl -s --connect-timeout 5 '{ssrf_url}'",
                        timeout=10,
                    )
                    if out and ("ami-id" in out or "local-ipv4" in out or "instance-id" in out):
                        findings.append({
                            "url":      ssrf_url,
                            "provider": "aws",
                            "severity": "CRITICAL",
                            "detail":   f"SSRF via parameter '{param}' returned AWS metadata content",
                        })
                        break  # one confirmed SSRF is enough per scheme

        return findings

    # [6/11] Nuclei cloud scan
    def _nuclei_scan(self, target: str) -> list[dict]:
        if not _cmd_exists("nuclei"):
            log("nuclei not found — cloud nuclei scan skipped.", level="warn")
            return []

        domain = extract_domain(target)
        nuclei_target = f"https://{domain}" if domain and "." in domain else target

        cmd = (
            f"nuclei -target {nuclei_target} "
            f"-t cloud/ -t exposures/ -t misconfigurations/ "
            f"-severity critical,high,medium -silent -json"
        )
        return _run_json(cmd, timeout=600)

    # [7/11] Kubernetes security assessment
    def _step7_kubernetes(self, opts: dict) -> list[dict]:
        """
        Assess Kubernetes cluster security: permissions, privileged pods,
        RBAC misconfigurations, anonymous access, network policies, and
        exposed dashboard.
        """
        findings: list[dict] = []

        if not _cmd_exists("kubectl"):
            log("kubectl not found — Kubernetes assessment skipped.", level="warn")
            return findings

        # List all permissions for current service account / user
        perms_out = _run("kubectl auth can-i --list 2>/dev/null", timeout=20)
        if not perms_out.strip():
            log("kubectl auth can-i failed — cluster may not be reachable.", level="warn")
            return findings

        log("kubectl reachable — running Kubernetes checks.", level="info")

        # Enumerate pods, secrets, service accounts
        _run("kubectl get pods --all-namespaces 2>/dev/null", timeout=20)
        _run("kubectl get secrets --all-namespaces 2>/dev/null", timeout=20)
        _run("kubectl get serviceaccounts --all-namespaces 2>/dev/null", timeout=20)

        # Check for privileged pods
        pods_json = _run("kubectl get pods --all-namespaces -o json 2>/dev/null", timeout=30)
        try:
            pods_data = json.loads(pods_json)
            for item in pods_data.get("items", []):
                ns        = item.get("metadata", {}).get("namespace", "?")
                pod_name  = item.get("metadata", {}).get("name", "?")
                spec      = item.get("spec", {})
                sc        = spec.get("securityContext", {})

                if spec.get("hostPID") or spec.get("hostNetwork"):
                    findings.append({
                        "severity": "CRITICAL",
                        "title":    f"Pod '{pod_name}' in namespace '{ns}' uses hostPID or hostNetwork",
                        "detail":   f"hostPID={spec.get('hostPID')}  hostNetwork={spec.get('hostNetwork')}",
                        "_tool":    "kubectl-pods",
                    })

                for container in spec.get("containers", []) + spec.get("initContainers", []):
                    csc = container.get("securityContext", {})
                    if csc.get("privileged"):
                        findings.append({
                            "severity": "CRITICAL",
                            "title":    f"Container '{container.get('name')}' in pod '{pod_name}' (ns: {ns}) is privileged",
                            "detail":   "securityContext.privileged: true — full host access",
                            "_tool":    "kubectl-pods",
                        })

                # Check automountServiceAccountToken not explicitly disabled
                if spec.get("automountServiceAccountToken") is not False:
                    findings.append({
                        "severity": "MEDIUM",
                        "title":    f"Pod '{pod_name}' (ns: {ns}) does not disable automountServiceAccountToken",
                        "detail":   "Set automountServiceAccountToken: false if SA token is not needed",
                        "_tool":    "kubectl-pods",
                    })
        except (json.JSONDecodeError, TypeError):
            pass

        # RBAC — cluster-admin bindings for non-system accounts
        crb_json = _run("kubectl get clusterrolebindings -o json 2>/dev/null", timeout=20)
        try:
            crb_data = json.loads(crb_json)
            for binding in crb_data.get("items", []):
                role_ref = binding.get("roleRef", {})
                if role_ref.get("name") != "cluster-admin":
                    continue
                for subject in binding.get("subjects", []):
                    name = subject.get("name", "?")
                    ns   = subject.get("namespace", "")
                    if not name.startswith("system:"):
                        findings.append({
                            "severity": "CRITICAL",
                            "title":    f"cluster-admin binding for non-system account: {name}",
                            "detail":   f"Namespace: {ns}  Kind: {subject.get('kind')}",
                            "_tool":    "kubectl-rbac",
                        })
        except (json.JSONDecodeError, TypeError):
            pass

        # system:anonymous permissions check
        anon_out = _run("kubectl auth can-i --list --as=system:anonymous 2>/dev/null", timeout=15)
        if anon_out.strip() and "no" not in anon_out.lower()[:20]:
            findings.append({
                "severity": "CRITICAL",
                "title":    "system:anonymous has permissions in the cluster",
                "detail":   anon_out.strip()[:200],
                "_tool":    "kubectl-rbac",
            })

        # NetworkPolicy check — no policies means unrestricted pod-to-pod traffic
        netpol_out = _run("kubectl get networkpolicies --all-namespaces 2>/dev/null", timeout=15)
        if not netpol_out.strip() or "No resources found" in netpol_out:
            findings.append({
                "severity": "MEDIUM",
                "title":    "No Kubernetes NetworkPolicies found — unrestricted pod-to-pod traffic",
                "detail":   "Define NetworkPolicies to restrict ingress/egress between pods",
                "_tool":    "kubectl-netpol",
            })

        # Exposed Kubernetes dashboard
        dashboard_url = "http://localhost:8001/api/v1/namespaces/kubernetes-dashboard/"
        dash_out = _run(f"curl -s --connect-timeout 3 '{dashboard_url}' 2>/dev/null", timeout=10)
        if dash_out.strip() and "404" not in dash_out and len(dash_out) > 10:
            findings.append({
                "severity": "CRITICAL",
                "title":    "Kubernetes dashboard is accessible without authentication",
                "detail":   f"URL: {dashboard_url}",
                "_tool":    "kubectl-dashboard",
            })

        return findings

    # [8/11] Container registry checks
    def _step8_container_registry(self, opts: dict) -> list[dict]:
        """
        Check ECR (AWS), GCR/Artifact Registry (GCP), and DockerHub for
        publicly accessible or misconfigured container repositories.
        Also check image history for leaked secrets.
        """
        findings: list[dict] = []
        profile_flag = f"--profile {opts['aws_profile']}" if opts.get("aws_profile") else ""
        aws = f"aws {profile_flag}"

        # AWS ECR — private repositories
        ecr_out = _run(f"{aws} ecr describe-repositories --output json 2>/dev/null", timeout=30)
        try:
            ecr_data = json.loads(ecr_out)
            for repo in ecr_data.get("repositories", []):
                repo_name = repo.get("repositoryName", "?")
                repo_uri  = repo.get("repositoryUri", "?")

                # Check repository policy for wildcard principal
                policy_out = _run(
                    f"{aws} ecr get-repository-policy --repository-name {repo_name} --output json 2>/dev/null",
                    timeout=15,
                )
                try:
                    policy_data = json.loads(policy_out)
                    policy_text = policy_data.get("policyText", "{}")
                    policy_doc  = json.loads(policy_text) if isinstance(policy_text, str) else policy_text
                    for stmt in policy_doc.get("Statement", []):
                        principal = stmt.get("Principal", "")
                        if principal == "*" or (isinstance(principal, dict) and principal.get("AWS") == "*"):
                            findings.append({
                                "severity": "CRITICAL",
                                "title":    f"ECR repo '{repo_name}' has wildcard (*) principal in resource policy",
                                "detail":   f"URI: {repo_uri} — anyone can pull/push this image",
                                "_tool":    "aws-ecr",
                            })
                except (json.JSONDecodeError, TypeError):
                    pass

                # Check image history for secrets in ENV layers
                if _cmd_exists("docker"):
                    history_out = _run(
                        f"docker history --no-trunc {repo_uri} 2>/dev/null",
                        timeout=30,
                    )
                    for line in history_out.splitlines():
                        if _SECRET_KEY_PAT.search(line) and "ENV" in line:
                            findings.append({
                                "severity": "HIGH",
                                "title":    f"ECR image '{repo_name}' may have secret in ENV layer",
                                "detail":   line.strip()[:200],
                                "_tool":    "docker-history",
                            })
        except (json.JSONDecodeError, TypeError):
            pass

        # AWS ECR Public repositories
        ecr_pub_out = _run(f"{aws} ecr-public describe-repositories --output json 2>/dev/null", timeout=30)
        try:
            pub_data = json.loads(ecr_pub_out)
            for repo in pub_data.get("repositories", []):
                repo_name = repo.get("repositoryName", "?")
                findings.append({
                    "severity": "MEDIUM",
                    "title":    f"ECR Public repository found: {repo_name}",
                    "detail":   "Public ECR repos are world-accessible — verify intended publicity",
                    "_tool":    "aws-ecr-public",
                })
        except (json.JSONDecodeError, TypeError):
            pass

        # GCR — list images and check for stale latest tags
        gcr_out = _run("gcloud container images list --format=json 2>/dev/null", timeout=30)
        try:
            images = json.loads(gcr_out)
            for img in images:
                image_name = img.get("name", "?") if isinstance(img, dict) else str(img)
                tags_out = _run(
                    f"gcloud container images list-tags {image_name} --format=json 2>/dev/null",
                    timeout=15,
                )
                try:
                    tags = json.loads(tags_out)
                    for tag_entry in tags:
                        if "latest" in tag_entry.get("tags", []):
                            timestamp = tag_entry.get("timestamp", {}).get("datetime", "")
                            findings.append({
                                "severity": "MEDIUM",
                                "title":    f"GCR image '{image_name}' has a 'latest' tag",
                                "detail":   f"Timestamp: {timestamp} — check if this is a stale/outdated image",
                                "_tool":    "gcloud-gcr",
                            })
                except (json.JSONDecodeError, TypeError):
                    pass
        except (json.JSONDecodeError, TypeError):
            pass

        return findings

    # [9/11] CI/CD and Terraform secrets
    def _step9_cicd_terraform(self, target: str, opts: dict) -> list[dict]:
        """
        Check GitHub Actions, CircleCI, Terraform state files, and
        CloudFormation templates for leaked secrets and dangerous patterns.
        """
        findings: list[dict] = []

        # GitHub Actions — enumerate secret names via API
        repo_slug = opts.get("github_repo", "")
        if not repo_slug:
            # Try to infer from target (e.g. github.com/owner/repo)
            m = re.search(r"github\.com[:/]([^/]+/[^/\s]+?)(?:\.git)?$", target)
            if m:
                repo_slug = m.group(1)

        if repo_slug:
            gh_token = opts.get("github_token") or os.environ.get("GITHUB_TOKEN", "")
            auth_hdr = f'-H "Authorization: token {gh_token}"' if gh_token else ""
            secrets_out = _run(
                f'curl -s {auth_hdr} https://api.github.com/repos/{repo_slug}/actions/secrets',
                timeout=15,
            )
            try:
                secrets_data = json.loads(secrets_out)
                secret_names = [s.get("name", "?") for s in secrets_data.get("secrets", [])]
                if secret_names:
                    findings.append({
                        "severity": "MEDIUM",
                        "title":    f"GitHub Actions secrets enumerated for {repo_slug}",
                        "detail":   f"Secret names (not values): {', '.join(secret_names[:20])}",
                        "_tool":    "github-api",
                    })
            except (json.JSONDecodeError, TypeError):
                pass

        # Scan local .github/workflows for dangerous patterns
        local_dir = opts.get("local_dir", ".")
        workflows_dir = os.path.join(local_dir, ".github", "workflows")
        if os.path.isdir(workflows_dir):
            for fname in os.listdir(workflows_dir):
                if not fname.endswith((".yml", ".yaml")):
                    continue
                fpath   = os.path.join(workflows_dir, fname)
                content = _read_file(fpath)

                # Secrets echoed to logs
                if re.search(r"echo\s+\$\{\{\s*secrets\.", content, re.IGNORECASE):
                    findings.append({
                        "severity": "HIGH",
                        "title":    f"GitHub Actions workflow echoes secrets to logs: {fname}",
                        "detail":   fpath,
                        "_tool":    "github-actions",
                    })

                # pull_request_target + head.sha checkout — CRITICAL code injection
                if "pull_request_target" in content and "github.event.pull_request.head.sha" in content:
                    findings.append({
                        "severity": "CRITICAL",
                        "title":    f"GitHub Actions pull_request_target with head.sha checkout: {fname}",
                        "detail":   "Untrusted PR code can run with repository secrets — CRITICAL code injection",
                        "_tool":    "github-actions",
                    })

        # CircleCI — check for secret echoing
        circleci_cfg = os.path.join(local_dir, ".circleci", "config.yml")
        if os.path.isfile(circleci_cfg):
            content = _read_file(circleci_cfg)
            if re.search(r"echo\s+\$(?:CIRCLE_CI_API_TOKEN|[A-Z_]{6,})", content):
                findings.append({
                    "severity": "HIGH",
                    "title":    "CircleCI config may echo secret env vars to build logs",
                    "detail":   circleci_cfg,
                    "_tool":    "circleci",
                })

        # Terraform state files — grep for plaintext secrets
        for root, _dirs, files in os.walk(local_dir):
            _dirs[:] = [d for d in _dirs if d not in (".git", "node_modules", ".terraform")]
            for fname in files:
                fpath = os.path.join(root, fname)

                if fname.endswith(".tfstate") or fname == "terraform.tfstate":
                    content = _read_file(fpath)
                    if _SECRET_KEY_PAT.search(content):
                        findings.append({
                            "severity": "CRITICAL",
                            "title":    f"Terraform state file may contain plaintext secrets: {fname}",
                            "detail":   fpath,
                            "_tool":    "terraform-state",
                        })

                # CloudFormation templates — NoEcho: false on sensitive params
                if fname.endswith((".yml", ".yaml", ".json")) and "cloudformation" in fpath.lower():
                    content = _read_file(fpath)
                    if re.search(r"NoEcho\s*:\s*false", content, re.IGNORECASE):
                        findings.append({
                            "severity": "HIGH",
                            "title":    f"CloudFormation template has NoEcho: false on sensitive parameter",
                            "detail":   fpath,
                            "_tool":    "cloudformation",
                        })

        return findings

    # [10/11] Serverless functions and logging gaps
    def _step10_serverless_logging(self, opts: dict) -> list[dict]:
        """
        Enumerate Lambda functions and Cloud Functions for sensitive env vars,
        public invocation policies, and check CloudTrail, VPC Flow Logs,
        S3 server access logging, and CloudWatch alarms.
        """
        findings: list[dict] = []
        profile_flag = f"--profile {opts['aws_profile']}" if opts.get("aws_profile") else ""
        aws = f"aws {profile_flag}"

        # Lambda — detailed function config including env vars
        lambda_list_out = _run(f"{aws} lambda list-functions --output json 2>/dev/null", timeout=30)
        try:
            lambda_data = json.loads(lambda_list_out)
            for fn in lambda_data.get("Functions", []):
                fn_name = fn.get("FunctionName", "?")

                # Check env vars for secrets
                env_vars = fn.get("Environment", {}).get("Variables", {})
                for key, value in env_vars.items():
                    if _SECRET_KEY_PAT.search(key) and value:
                        findings.append({
                            "severity": "HIGH",
                            "title":    f"Lambda '{fn_name}' has sensitive env var in config: {key}",
                            "detail":   "Rotate secret and use AWS Secrets Manager or Parameter Store",
                            "_tool":    "aws-lambda-serverless",
                        })

                # Check resource-based policy for public invocation
                policy_out = _run(
                    f"{aws} lambda get-policy --function-name {fn_name} --output json 2>/dev/null",
                    timeout=15,
                )
                try:
                    policy_data = json.loads(policy_out)
                    policy_doc  = json.loads(policy_data.get("Policy", "{}"))
                    for stmt in policy_doc.get("Statement", []):
                        principal = stmt.get("Principal", "")
                        if principal == "*" or (isinstance(principal, dict) and principal.get("AWS") == "*"):
                            findings.append({
                                "severity": "CRITICAL",
                                "title":    f"Lambda '{fn_name}' allows public invocation (Principal: *)",
                                "detail":   "Anyone on the internet can invoke this Lambda function",
                                "_tool":    "aws-lambda-policy",
                            })
                except (json.JSONDecodeError, TypeError):
                    pass
        except (json.JSONDecodeError, TypeError):
            pass

        # GCP Cloud Functions — check for unauthenticated access
        cf_out = _run("gcloud functions list --format=json 2>/dev/null", timeout=30)
        try:
            cf_data = json.loads(cf_out)
            for fn in cf_data:
                fn_name = fn.get("name", "?").split("/")[-1]
                desc_out = _run(
                    f"gcloud functions describe {fn_name} --format=json 2>/dev/null",
                    timeout=15,
                )
                try:
                    desc = json.loads(desc_out)
                    # allUsers in IAM policy means unauthenticated
                    iam_out = _run(
                        f"gcloud functions get-iam-policy {fn_name} --format=json 2>/dev/null",
                        timeout=15,
                    )
                    iam_data = json.loads(iam_out)
                    for binding in iam_data.get("bindings", []):
                        if "allUsers" in binding.get("members", []):
                            findings.append({
                                "severity": "CRITICAL",
                                "title":    f"GCP Cloud Function '{fn_name}' allows unauthenticated invocation",
                                "detail":   "allUsers has invoker role — publicly accessible",
                                "_tool":    "gcloud-functions",
                            })
                except (json.JSONDecodeError, TypeError):
                    pass
        except (json.JSONDecodeError, TypeError):
            pass

        # CloudTrail — check logging status
        ct_out = _run(f"{aws} cloudtrail describe-trails --output json 2>/dev/null", timeout=20)
        try:
            ct_data = json.loads(ct_out)
            trails  = ct_data.get("trailList", [])
            if not trails:
                findings.append({
                    "severity": "HIGH",
                    "title":    "No CloudTrail trails configured",
                    "detail":   "API activity is not being logged — blind to compromise",
                    "_tool":    "aws-cloudtrail",
                })
            for trail in trails:
                trail_name = trail.get("Name", "?")
                status_out = _run(
                    f"{aws} cloudtrail get-trail-status --name {trail_name} --output json 2>/dev/null",
                    timeout=15,
                )
                try:
                    status = json.loads(status_out)
                    if not status.get("IsLogging", True):
                        findings.append({
                            "severity": "HIGH",
                            "title":    f"CloudTrail trail '{trail_name}' is NOT currently logging",
                            "detail":   "Enable logging to restore audit trail",
                            "_tool":    "aws-cloudtrail",
                        })
                    if not trail.get("IncludeManagementEvents", True):
                        findings.append({
                            "severity": "MEDIUM",
                            "title":    f"CloudTrail trail '{trail_name}' does not include management events",
                            "detail":   "Console and API management actions will not be captured",
                            "_tool":    "aws-cloudtrail",
                        })
                except (json.JSONDecodeError, TypeError):
                    pass
        except (json.JSONDecodeError, TypeError):
            pass

        # VPC Flow Logs
        flow_logs_out = _run(f"{aws} ec2 describe-flow-logs --output json 2>/dev/null", timeout=20)
        try:
            fl_data = json.loads(flow_logs_out)
            if not fl_data.get("FlowLogs"):
                findings.append({
                    "severity": "MEDIUM",
                    "title":    "No VPC Flow Logs configured",
                    "detail":   "Network traffic is not being logged — difficult to investigate incidents",
                    "_tool":    "aws-vpc-flow",
                })
        except (json.JSONDecodeError, TypeError):
            pass

        # S3 server access logging for known buckets
        s3_ls_out = _run(f"{aws} s3 ls --output json 2>/dev/null", timeout=30)
        bucket_names: list[str] = []
        for line in s3_ls_out.splitlines():
            parts = line.strip().split()
            if len(parts) >= 3:
                bucket_names.append(parts[-1])

        for bucket in bucket_names[:20]:  # cap to avoid rate limiting
            logging_out = _run(
                f"{aws} s3api get-bucket-logging --bucket {bucket} --output json 2>/dev/null",
                timeout=10,
            )
            try:
                log_data = json.loads(logging_out)
                if not log_data.get("LoggingEnabled"):
                    findings.append({
                        "severity": "LOW",
                        "title":    f"S3 bucket '{bucket}' does not have server access logging enabled",
                        "detail":   "Enable logging to track access to bucket objects",
                        "_tool":    "aws-s3-logging",
                    })
            except (json.JSONDecodeError, TypeError):
                pass

        # CloudWatch Alarms — check for root account usage alarm
        cw_out = _run(f"{aws} cloudwatch describe-alarms --output json 2>/dev/null", timeout=20)
        try:
            cw_data  = json.loads(cw_out)
            alarms   = cw_data.get("MetricAlarms", [])
            has_root = any(
                "root" in alarm.get("AlarmName", "").lower() or
                "root" in alarm.get("AlarmDescription", "").lower()
                for alarm in alarms
            )
            if not has_root:
                findings.append({
                    "severity": "MEDIUM",
                    "title":    "No CloudWatch alarm detected for root account usage",
                    "detail":   "Create an alarm on CloudTrail metric filter for root login events",
                    "_tool":    "aws-cloudwatch",
                })
        except (json.JSONDecodeError, TypeError):
            pass

        return findings

    # [11/11] Cross-account IAM privilege escalation
    def _step11_cross_account_iam(self, opts: dict) -> list[dict]:
        """
        Check for IAM privilege escalation paths, dangerous trust policies,
        users without MFA but with console access, unused access keys,
        missing SCPs, and roles without permission boundaries.
        """
        findings: list[dict] = []
        profile_flag = f"--profile {opts['aws_profile']}" if opts.get("aws_profile") else ""
        aws = f"aws {profile_flag}"

        # List customer-managed policies and check for wildcard actions
        policies_out = _run(f"{aws} iam list-policies --scope Local --output json 2>/dev/null", timeout=30)
        try:
            policies_data = json.loads(policies_out)
            for policy in policies_data.get("Policies", []):
                policy_arn     = policy.get("Arn", "?")
                policy_name    = policy.get("PolicyName", "?")
                version_id     = policy.get("DefaultVersionId", "v1")
                version_out    = _run(
                    f"{aws} iam get-policy-version --policy-arn {policy_arn} "
                    f"--version-id {version_id} --output json 2>/dev/null",
                    timeout=15,
                )
                try:
                    ver_data = json.loads(version_out)
                    doc = ver_data.get("PolicyVersion", {}).get("Document", {})
                    for stmt in doc.get("Statement", []):
                        effect  = stmt.get("Effect", "")
                        actions = stmt.get("Action", [])
                        if isinstance(actions, str):
                            actions = [actions]
                        if effect == "Allow" and any(a in ("*", "iam:*", "*:*") for a in actions):
                            findings.append({
                                "severity": "CRITICAL",
                                "title":    f"Customer-managed IAM policy '{policy_name}' has wildcard actions",
                                "detail":   f"ARN: {policy_arn}  Actions: {actions[:5]}",
                                "_tool":    "aws-iam-privesc",
                            })
                except (json.JSONDecodeError, TypeError):
                    pass
        except (json.JSONDecodeError, TypeError):
            pass

        # Assume-role trust policies — check for unexpected external principals
        roles_out = _run(f"{aws} iam list-roles --output json 2>/dev/null", timeout=30)
        try:
            roles_data = json.loads(roles_out)
            for role in roles_data.get("Roles", []):
                role_name = role.get("RoleName", "?")
                trust_doc = role.get("AssumeRolePolicyDocument", {})
                if isinstance(trust_doc, str):
                    try:
                        trust_doc = json.loads(trust_doc)
                    except (json.JSONDecodeError, TypeError):
                        continue
                for stmt in trust_doc.get("Statement", []):
                    principal = stmt.get("Principal", {})
                    aws_principal = principal if isinstance(principal, str) else principal.get("AWS", "")
                    if aws_principal == "*":
                        findings.append({
                            "severity": "CRITICAL",
                            "title":    f"IAM role '{role_name}' trust policy allows Principal: *",
                            "detail":   "Any AWS principal can assume this role — severe privilege escalation risk",
                            "_tool":    "aws-iam-trust",
                        })
                    elif isinstance(aws_principal, str) and re.match(r"arn:aws:iam::\d{12}:", aws_principal):
                        account_id_match = re.search(r":(\d{12}):", aws_principal)
                        if account_id_match:
                            findings.append({
                                "severity": "HIGH",
                                "title":    f"IAM role '{role_name}' trusts external account {account_id_match.group(1)}",
                                "detail":   f"Principal: {aws_principal} — verify this cross-account trust is intended",
                                "_tool":    "aws-iam-trust",
                            })
        except (json.JSONDecodeError, TypeError):
            pass

        # IAM credential report — console users without MFA + unused keys > 90 days
        import time
        _run(f"{aws} iam generate-credential-report 2>/dev/null", timeout=30)
        time.sleep(3)
        report_out = _run(f"{aws} iam get-credential-report --output json 2>/dev/null", timeout=15)
        try:
            import base64
            from datetime import datetime, timezone
            report_data = json.loads(report_out)
            csv_content = base64.b64decode(report_data.get("Content", "")).decode("utf-8", errors="replace")
            lines = csv_content.splitlines()
            if len(lines) > 1:
                headers = lines[0].split(",")
                now = datetime.now(timezone.utc)
                for row_line in lines[1:]:
                    row  = dict(zip(headers, row_line.split(",")))
                    user = row.get("user", "?")

                    # Console access + no MFA
                    if (row.get("password_enabled", "false").lower() == "true" and
                            row.get("mfa_active", "false").lower() == "false" and
                            user != "<root_account>"):
                        findings.append({
                            "severity": "HIGH",
                            "title":    f"IAM user '{user}' has console access but no MFA",
                            "detail":   "Enable MFA or disable console password",
                            "_tool":    "aws-iam-cred-report",
                        })

                    # Unused access keys > 90 days
                    for key_slot in ("access_key_1", "access_key_2"):
                        last_used = row.get(f"{key_slot}_last_used_date", "N/A")
                        active    = row.get(f"{key_slot}_active", "false").lower() == "true"
                        if active and last_used not in ("N/A", "no_information", ""):
                            try:
                                last_used_dt = datetime.fromisoformat(last_used.replace("Z", "+00:00"))
                                days_unused  = (now - last_used_dt).days
                                if days_unused > 90:
                                    findings.append({
                                        "severity": "MEDIUM",
                                        "title":    f"IAM user '{user}' has {key_slot} unused for {days_unused} days",
                                        "detail":   f"Last used: {last_used} — rotate or deactivate stale key",
                                        "_tool":    "aws-iam-cred-report",
                                    })
                            except (ValueError, TypeError):
                                pass
        except Exception:
            pass

        # Service control policies (SCPs) — no SCPs = no guardrails
        scp_out = _run(
            f"{aws} organizations list-policies --filter SERVICE_CONTROL_POLICY --output json 2>/dev/null",
            timeout=20,
        )
        try:
            scp_data = json.loads(scp_out)
            policies = scp_data.get("Policies", [])
            # Filter out AWS-managed FullAWSAccess policy
            custom_scps = [p for p in policies if not p.get("AwsManaged", False)]
            if not custom_scps:
                findings.append({
                    "severity": "MEDIUM",
                    "title":    "No custom Service Control Policies (SCPs) found in AWS Organizations",
                    "detail":   "SCPs provide guardrails preventing even admins from violating security baselines",
                    "_tool":    "aws-organizations",
                })
        except (json.JSONDecodeError, TypeError):
            pass

        # Permission boundaries — check admin roles without permission boundaries
        try:
            roles_data_local = json.loads(roles_out) if roles_out else {}
            for role in roles_data_local.get("Roles", []):
                role_name = role.get("RoleName", "?")
                boundary  = role.get("PermissionsBoundary", {})
                # Check if role has admin-like managed policy attached
                attached_out = _run(
                    f"{aws} iam list-attached-role-policies --role-name {role_name} --output json 2>/dev/null",
                    timeout=10,
                )
                try:
                    att_data = json.loads(attached_out)
                    for pol in att_data.get("AttachedPolicies", []):
                        if pol.get("PolicyArn", "") == "arn:aws:iam::aws:policy/AdministratorAccess":
                            if not boundary:
                                findings.append({
                                    "severity": "HIGH",
                                    "title":    f"Admin IAM role '{role_name}' has no permission boundary",
                                    "detail":   "Permission boundaries limit maximum permissions even for admin roles",
                                    "_tool":    "aws-iam-boundary",
                                })
                except (json.JSONDecodeError, TypeError):
                    pass
        except (json.JSONDecodeError, TypeError):
            pass

        return findings

    # ------------------------------------------------------------------
    # Consolidation
    # ------------------------------------------------------------------

    def _consolidate(self, recon: dict) -> list[dict]:
        findings: list[dict] = []

        for b in recon.get("public_buckets", []):
            if b.get("severity") in ("CRITICAL", "HIGH"):
                findings.append({
                    "severity": b["severity"],
                    "title":    f"Public cloud storage: {b.get('url')}",
                    "detail":   b.get("note", ""),
                })

        for f in recon.get("aws_findings", []):
            findings.append({
                "severity": f.get("severity", "HIGH"),
                "title":    f"[AWS] {f.get('title', '?')}",
                "detail":   f.get("detail", ""),
            })

        for f in recon.get("gcp_findings", []):
            findings.append({
                "severity": f.get("severity", "HIGH"),
                "title":    f"[GCP] {f.get('title', '?')}",
                "detail":   f.get("detail", ""),
            })

        for f in recon.get("azure_findings", []):
            findings.append({
                "severity": f.get("severity", "HIGH"),
                "title":    f"[Azure] {f.get('title', '?')}",
                "detail":   f.get("detail", ""),
            })

        for f in recon.get("metadata_exposed", []):
            findings.append({
                "severity": f.get("severity", "CRITICAL"),
                "title":    f"Cloud metadata service exposed: {f.get('url')}",
                "detail":   f.get("detail", ""),
            })

        for f in recon.get("nuclei_findings", []):
            sev  = f.get("info", {}).get("severity", "medium").upper()
            name = f.get("info", {}).get("name", f.get("template-id", "?"))
            host = f.get("host", "?")
            findings.append({
                "severity": sev,
                "title":    f"Nuclei: {name}",
                "detail":   host,
            })

        for f in recon.get("kubernetes_findings", []):
            findings.append({
                "severity": f.get("severity", "HIGH"),
                "title":    f"[K8s] {f.get('title', '?')}",
                "detail":   f.get("detail", ""),
            })

        for f in recon.get("registry_findings", []):
            findings.append({
                "severity": f.get("severity", "HIGH"),
                "title":    f"[Registry] {f.get('title', '?')}",
                "detail":   f.get("detail", ""),
            })

        for f in recon.get("cicd_findings", []):
            findings.append({
                "severity": f.get("severity", "HIGH"),
                "title":    f"[CI/CD] {f.get('title', '?')}",
                "detail":   f.get("detail", ""),
            })

        for f in recon.get("serverless_findings", []):
            findings.append({
                "severity": f.get("severity", "HIGH"),
                "title":    f"[Serverless] {f.get('title', '?')}",
                "detail":   f.get("detail", ""),
            })

        for f in recon.get("iam_advanced_findings", []):
            findings.append({
                "severity": f.get("severity", "HIGH"),
                "title":    f"[IAM] {f.get('title', '?')}",
                "detail":   f.get("detail", ""),
            })

        return findings
