"""
orchestrator.py — Multi-Scanner Orchestrator & Finding Deduplicator.
Coordinates SAST (Semgrep), Secret Detection (Gitleaks), Dependency Vulnerability (Trivy),
and C Compiler Warning scanners into a single unified audit result.
"""

from typing import List, Dict, Any, Optional
import time
from datetime import datetime, timezone

from .base import BaseScanner, ScanResult
from .semgrep_scanner import SemgrepScanner
from .gitleaks_scanner import GitleaksScanner
from .trivy_scanner import TrivyScanner
from .c_compiler_scanner import CCompilerScanner
from shared.schemas.security import SecurityFinding

class ScanOrchestrator:
    def __init__(self, scanners: Optional[List[BaseScanner]] = None):
        if scanners is not None:
            self.scanners = scanners
        else:
            self.scanners = [
                SemgrepScanner(),
                GitleaksScanner(),
                TrivyScanner(),
                CCompilerScanner()
            ]

    def run_all(self, target_path: str, options: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        start_time = time.time()
        results: List[ScanResult] = []
        raw_findings: List[SecurityFinding] = []
        scanner_statuses: Dict[str, str] = {}
        scanner_errors: Dict[str, str] = {}
        scanner_details: Dict[str, Dict[str, Any]] = {}

        for scanner in self.scanners:
            res = scanner.scan(target_path, options=options)
            results.append(res)
            scanner_statuses[scanner.name] = res.status
            scanner_details[scanner.name] = res.to_dict()
            if res.error_message:
                scanner_errors[scanner.name] = res.error_message
            if res.findings:
                raw_findings.extend(res.findings)

        # Deduplicate findings by deterministic fingerprint
        deduped_map: Dict[str, SecurityFinding] = {}
        for f in raw_findings:
            fp = f.fingerprint()
            if fp not in deduped_map:
                deduped_map[fp] = f
            else:
                # Merge provenance
                existing = deduped_map[fp]
                combined_prov = dict(existing.provenance)
                combined_prov[f"secondary_{f.scanner_name}"] = f.provenance
                existing.provenance = combined_prov

        deduped_findings = list(deduped_map.values())

        # Determine overall status
        statuses = list(scanner_statuses.values())
        if statuses and all(s == "SUCCESS" for s in statuses):
            overall_status = "SUCCESS"
        elif any(s in ("SUCCESS", "PARTIAL") for s in statuses):
            overall_status = "PARTIAL"
        else:
            overall_status = "FAILED"

        # Severity breakdown
        severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
        for f in deduped_findings:
            sev = f.severity.upper()
            if sev in severity_counts:
                severity_counts[sev] += 1
            else:
                severity_counts["INFO"] += 1

        total_duration_ms = (time.time() - start_time) * 1000

        return {
            "status": overall_status,
            "target_path": str(target_path),
            "scanners_executed": list(scanner_statuses.keys()),
            "scanner_statuses": scanner_statuses,
            "scanner_errors": scanner_errors,
            "scanner_details": scanner_details,
            "total_findings_raw": len(raw_findings),
            "total_findings_deduped": len(deduped_findings),
            "severity_counts": severity_counts,
            "findings": deduped_findings,
            "duration_ms": round(total_duration_ms, 2),
            "timestamp_utc": datetime.now(timezone.utc).isoformat()
        }
