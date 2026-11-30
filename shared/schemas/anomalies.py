"""
Versioned schemas for anomaly detections.
"""

from typing import List, Optional
from datetime import datetime, timezone
import uuid
from pydantic import BaseModel, Field

class AnomalyEvent(BaseModel):
    schema_version: str = Field(default="1.0.0")
    anomaly_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    session_id: str
    timestamp_utc: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    anomaly_type: str = Field(description="MEMORY_LEAK, DOUBLE_FREE, BOUNDS_VIOLATION, TIMEOUT, UNEXPECTED_EXIT")
    severity: str = Field(description="LOW, MEDIUM, HIGH, CRITICAL")
    score: float = Field(ge=0.0, le=1.0)
    description: str
    supporting_event_ids: List[str] = Field(default_factory=list)
    host_id: str = Field(default="localhost")
    environment: str = Field(default="linux_wsl2")
