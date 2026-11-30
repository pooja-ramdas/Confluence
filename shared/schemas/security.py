"""
Versioned schemas for DevSecOps security findings.
"""

from typing import Optional, Dict, Any
from datetime import datetime, timezone
import uuid
from pydantic import BaseModel, Field

class SecurityFinding(BaseModel):
    schema_version: str = Field(default="1.0.0")
    finding_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    timestamp_utc: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    scanner_name: str
    rule_id: str
    severity: str = Field(description="INFO, LOW, MEDIUM, HIGH, CRITICAL")
    title: str
    description: str
    file_path: Optional[str] = None
    line_number: Optional[int] = None
    remediation: Optional[str] = None
    metadata: Dict[str, Any] = Field(default_factory=dict)
