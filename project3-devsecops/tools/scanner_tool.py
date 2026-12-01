"""
scanner_tool.py — Typed agent tool to run approved security scanners.
"""

from typing import Dict, Any, Optional
from pathlib import Path

from .security_validator import validate_safe_path
from scanners.orchestrator import ScanOrchestrator
from scanners.semgrep_scanner import SemgrepScanner
from scanners.gitleaks_scanner import GitleaksScanner
from scanners.trivy_scanner import TrivyScanner
from scanners.c_compiler_scanner import CCompilerScanner

class ScannerTool:
    def __init__(self, repo_root: str):
        self.repo_root = str(Path(repo_root).resolve())
        self.orchestrator = ScanOrchestrator()
        self._scanners = {
            "semgrep": SemgrepScanner(),
            "gitleaks": GitleaksScanner(),
            "trivy": TrivyScanner(),
            "c_compiler": CCompilerScanner(),
        }

    def run_all_scans(self, target_rel_path: str = ".") -> Dict[str, Any]:
        """Runs all configured security scanners against the target path."""
        safe_path = validate_safe_path(target_rel_path, self.repo_root)
        return self.orchestrator.run_all(str(safe_path))

    def run_single_scanner(self, scanner_name: str, target_rel_path: str = ".") -> Dict[str, Any]:
        """Runs a specific scanner against the target path."""
        safe_path = validate_safe_path(target_rel_path, self.repo_root)
        scanner = self._scanners.get(scanner_name.lower())
        if not scanner:
            return {
                "status": "FAILED",
                "error_message": f"Scanner '{scanner_name}' not recognized. Allowed: {list(self._scanners.keys())}",
                "findings": []
            }
        result = scanner.scan(str(safe_path))
        return {
            "status": result.status,
            "scanner_name": scanner.name,
            "findings": [f.dict() for f in result.findings],
            "duration_ms": result.duration_ms,
            "error_message": result.error_message
        }
