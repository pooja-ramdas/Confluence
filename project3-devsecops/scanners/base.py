"""
base.py — Abstract base class for all DevSecOps security scanners.
"""

from abc import ABC, abstractmethod
from typing import List, Dict, Any, Optional
from datetime import datetime, timezone
import time
from shared.schemas.security import SecurityFinding

class ScanResult:
    def __init__(
        self,
        scanner_name: str,
        status: str,  # "SUCCESS", "FAILED", "MISSING_SCANNER", "PARTIAL"
        findings: List[SecurityFinding],
        duration_ms: float = 0.0,
        error_message: Optional[str] = None,
        raw_output: Optional[str] = None,
        execution_mode: str = "cli"
    ):
        self.scanner_name = scanner_name
        self.status = status
        self.findings = findings
        self.duration_ms = duration_ms
        self.error_message = error_message
        self.raw_output = raw_output
        self.execution_mode = execution_mode
        self.timestamp_utc = datetime.now(timezone.utc).isoformat()

    @property
    def is_success(self) -> bool:
        return self.status == "SUCCESS"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "scanner_name": self.scanner_name,
            "status": self.status,
            "findings_count": len(self.findings),
            "duration_ms": round(self.duration_ms, 2),
            "error_message": self.error_message,
            "timestamp_utc": self.timestamp_utc,
            "execution_mode": self.execution_mode,
        }

class BaseScanner(ABC):
    def __init__(self, name: str):
        self.name = name

    @abstractmethod
    def scan(self, target_path: str, options: Optional[Dict[str, Any]] = None) -> ScanResult:
        """Runs the scanner on the specified directory or file."""
        pass
