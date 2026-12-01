"""Trivy filesystem scanner. Missing or failed CLI results are never clean."""

import json
import shutil
import subprocess
import time
from pathlib import Path
from typing import List, Dict, Any, Optional
from datetime import datetime, timezone

from .base import BaseScanner, ScanResult
from shared.schemas.security import SecurityFinding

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

        if not self.trivy_cli:
            return ScanResult(
                scanner_name=self.name,
                status="MISSING_SCANNER",
                findings=[],
                duration_ms=(time.time() - start_time) * 1000,
                error_message="Trivy CLI is not installed; dependency scan was not performed."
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
            except Exception as exc:
                return ScanResult(
                    scanner_name=self.name,
                    status="FAILED",
                    findings=[],
                    duration_ms=(time.time() - start_time) * 1000,
                    error_message=str(exc)
                )

        return ScanResult(
            scanner_name=self.name,
            status="FAILED",
            findings=[],
            duration_ms=(time.time() - start_time) * 1000,
            error_message=proc.stderr.strip() or "Trivy returned no machine-readable JSON output."
        )
