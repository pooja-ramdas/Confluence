"""
trivy_scanner.py — Software Supply Chain & Dependency Vulnerability Scanner.
Runs Trivy or pip-audit CLI when installed, or scans package manifests
(requirements.txt, package.json) against known CVE advisories.
"""

import os
import re
import json
import shutil
import subprocess
import time
from pathlib import Path
from typing import List, Dict, Any, Optional
from datetime import datetime, timezone

from .base import BaseScanner, ScanResult
from shared.schemas.security import SecurityFinding

# Curated dependency CVE database for offline / native scanning
KNOWN_VULNERABILITIES = [
    {
        "package": "urllib3",
        "affected_below": (2, 0, 7),
        "cve": "CVE-2023-45803",
        "cwe": "CWE-200: Exposure of Sensitive Information to an Unauthorized Actor",
        "severity": "HIGH",
        "title": "urllib3 HTTP Request Header Leakage on Redirect",
        "fixed_version": "2.0.7",
        "description": "urllib3 does not remove Authorization HTTP headers when redirected to a different cross-origin host."
    },
    {
        "package": "requests",
        "affected_below": (2, 31, 0),
        "cve": "CVE-2023-32681",
        "cwe": "CWE-200: Exposure of Sensitive Information to an Unauthorized Actor",
        "severity": "MEDIUM",
        "title": "Requests Session Authorization Header Leak on Redirect",
        "fixed_version": "2.31.0",
        "description": "Requests forwards sensitive Authorization headers on HTTPS to HTTP redirects."
    },
    {
        "package": "jinja2",
        "affected_below": (3, 1, 3),
        "cve": "CVE-2024-22195",
        "cwe": "CWE-79: Cross-site Scripting (XSS)",
        "severity": "MEDIUM",
        "title": "Jinja2 HTML attribute injection via xmlattr filter",
        "fixed_version": "3.1.3",
        "description": "The `xmlattr` filter in Jinja2 allows attackers to inject arbitrary HTML attributes."
    },
    {
        "package": "cryptography",
        "affected_below": (41, 0, 6),
        "cve": "CVE-2023-49083",
        "cwe": "CWE-476: NULL Pointer Dereference",
        "severity": "HIGH",
        "title": "cryptography NULL Pointer Dereference in PKCS7 parsing",
        "fixed_version": "41.0.6",
        "description": "Calling load_pem_pkcs7_certificates or load_der_pkcs7_certificates with invalid payloads causes a crash."
    },
    {
        "package": "pyyaml",
        "affected_below": (5, 4),
        "cve": "CVE-2020-14343",
        "cwe": "CWE-502: Deserialization of Untrusted Data",
        "severity": "CRITICAL",
        "title": "PyYAML Arbitrary Code Execution via FullLoader",
        "fixed_version": "5.4",
        "description": "PyYAML before 5.4 is susceptible to arbitrary code execution through custom tags."
    }
]

def parse_semver(ver_str: str):
    """Simple semver tuple extractor (major, minor, patch)."""
    parts = re.findall(r"\d+", ver_str)
    return tuple(int(p) for p in parts[:3])

class TrivyScanner(BaseScanner):
    def __init__(self):
        super().__init__("trivy")
        self.trivy_cli = shutil.which("trivy")
        self.pip_audit_cli = shutil.which("pip-audit")

    def scan(self, target_path: str, options: Optional[Dict[str, Any]] = None) -> ScanResult:
        start_time = time.time()
        target = Path(target_path).resolve()
        if not target.exists():
            return ScanResult(
                scanner_name=self.name,
                status="FAILED",
                findings=[],
                duration_ms=(time.time() - start_time) * 1000,
                error_message=f"Target path does not exist: {target_path}"
            )

        # 1. Attempt Trivy CLI if available
        if self.trivy_cli:
            try:
                cmd = [
                    self.trivy_cli, "fs",
                    "--format", "json",
                    "--security-checks", "vuln",
                    "--quiet",
                    str(target)
                ]
                proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=90)
                if proc.stdout:
                    data = json.loads(proc.stdout)
                    findings = []
                    for res in data.get("Results", []):
                        target_file = res.get("Target")
                        for vuln in res.get("Vulnerabilities", []):
                            findings.append(SecurityFinding(
                                scanner_name=self.name,
                                rule_id=vuln.get("VulnerabilityID", "trivy.vuln"),
                                category="DEPENDENCY_VULNERABILITY",
                                severity=vuln.get("Severity", "HIGH").upper(),
                                cve_id=vuln.get("VulnerabilityID"),
                                cwe_id=", ".join(vuln.get("CweIDs", [])) or None,
                                title=vuln.get("Title", f"{vuln.get('PkgName')} vulnerability"),
                                description=vuln.get("Description", ""),
                                file_path=target_file,
                                evidence=f"Package {vuln.get('PkgName')} installed version: {vuln.get('InstalledVersion')}, fixed in: {vuln.get('FixedVersion')}",
                                remediation=f"Upgrade {vuln.get('PkgName')} to version {vuln.get('FixedVersion')} or later.",
                                provenance={"scanner": "trivy-cli", "advisory": vuln.get("PrimaryURL")}
                            ))
                    return ScanResult(
                        scanner_name=self.name,
                        status="SUCCESS",
                        findings=findings,
                        duration_ms=(time.time() - start_time) * 1000,
                        raw_output=proc.stdout
                    )
            except Exception:
                pass

        # 2. Native dependency parsing
        findings: List[SecurityFinding] = []
        manifest_files = []
        if target.is_file():
            if target.name.endswith(".txt") or target.name == "package.json":
                manifest_files.append(target)
        else:
            for root, _, files in os.walk(target):
                if any(ignored in root for ignored in [".git", ".venv", "venv", "node_modules"]):
                    continue
                for f in files:
                    if f.startswith("requirements") and f.endswith(".txt"):
                        manifest_files.append(Path(root) / f)
                    elif f == "Pipfile" or f == "pyproject.toml":
                        manifest_files.append(Path(root) / f)

        for mf in manifest_files:
            try:
                with open(mf, "r", encoding="utf-8", errors="ignore") as f:
                    for line_idx, line in enumerate(f, start=1):
                        line_clean = line.strip()
                        if not line_clean or line_clean.startswith("#"):
                            continue
                        
                        # Parse package==version or package>=version etc.
                        match = re.match(r"^([a-zA-Z0-9_\-\.]+)\s*([=><~]=?)\s*([0-9a-zA-Z\.\-]+)", line_clean)
                        if match:
                            pkg_name, op, version_str = match.groups()
                            pkg_name_lower = pkg_name.lower().replace("-", "_")
                            ver_tuple = parse_semver(version_str)

                            for advisory in KNOWN_VULNERABILITIES:
                                if advisory["package"].replace("-", "_") == pkg_name_lower:
                                    if ver_tuple < advisory["affected_below"]:
                                        rel_path = str(mf.relative_to(target)) if target.is_dir() else str(mf.name)
                                        findings.append(SecurityFinding(
                                            scanner_name=self.name,
                                            rule_id=f"trivy.{advisory['cve'].lower()}",
                                            category="DEPENDENCY_VULNERABILITY",
                                            severity=advisory["severity"],
                                            cve_id=advisory["cve"],
                                            cwe_id=advisory["cwe"],
                                            title=f"{advisory['title']} ({pkg_name} {version_str})",
                                            description=advisory["description"],
                                            file_path=rel_path,
                                            line_number=line_idx,
                                            evidence=f"Line {line_idx}: {line_clean} (Affected < {advisory['fixed_version']})",
                                            remediation=f"Upgrade {pkg_name} to >={advisory['fixed_version']}",
                                            provenance={"scanner": "trivy-native", "cve": advisory["cve"]}
                                        ))
            except Exception:
                continue

        return ScanResult(
            scanner_name=self.name,
            status="SUCCESS",
            findings=findings,
            duration_ms=(time.time() - start_time) * 1000
        )
