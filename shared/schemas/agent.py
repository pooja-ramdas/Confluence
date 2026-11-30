"""
Versioned schemas for autonomous agent actions and audit logs.
"""

from typing import Dict, Any, Optional
from datetime import datetime, timezone
import uuid
from pydantic import BaseModel, Field

class AgentAction(BaseModel):
    schema_version: str = Field(default="1.0.0")
    action_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    timestamp_utc: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    agent_id: str
    action_type: str = Field(description="ANALYSIS, REBUILD, REMEDIATE, SCAN, ALERT")
    target: str
    status: str = Field(description="PENDING, IN_PROGRESS, SUCCESS, FAILED")
    details: Dict[str, Any] = Field(default_factory=dict)
    provenance: str = Field(description="Triggering event ID or command provenance")
