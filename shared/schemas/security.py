"""
Versioned schemas for DevSecOps security findings.
"""

from typing import Optional, Dict, Any, List
from datetime import datetime, timezone
import uuid
from pydantic import BaseModel, Field

class SecurityFinding(BaseModel):
    schema_version: str = Field(default="2.0.0")
    finding_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    timestamp_utc: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    first_detected_utc: Optional[str] = None
    last_detected_utc: Optional[str] = None
    scanner_name: str
    rule_id: str
    repository: str = "Confluence"
    commit_sha: Optional[str] = None
    file_path: Optional[str] = None
    line_number: Optional[int] = None
    category: str = Field(default="CODE_VULNERABILITY", description="CODE_VULNERABILITY, SECRET_LEAK, DEPENDENCY_VULNERABILITY, COMPILER_WARNING")
    cve_id: Optional[str] = None
    cwe_id: Optional[str] = None
    severity: str = Field(description="INFO, LOW, MEDIUM, HIGH, CRITICAL")
    title: str
    description: str
    evidence: str = ""
    remediation: Optional[str] = None
    status: str = Field(default="OPEN", description="OPEN, TRIAGED, REMEDIATED, FALSE_POSITIVE, SUPPRESSED")
    confidence: float = Field(default=1.0, ge=0.0, le=1.0)
    provenance: Dict[str, Any] = Field(default_factory=dict)
    metadata: Dict[str, Any] = Field(default_factory=dict)

    def fingerprint(self) -> str:
        """Deterministic fingerprint for deduplication."""
        import hashlib
        key = f"{self.scanner_name}:{self.rule_id}:{self.file_path or ''}:{self.line_number or 0}:{self.cve_id or ''}"
        return hashlib.sha256(key.encode("utf-8")).hexdigest()[:16]
