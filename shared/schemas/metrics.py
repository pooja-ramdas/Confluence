"""
Versioned schemas for system and performance metric samples.
"""

from typing import Dict, Any, Optional
from datetime import datetime, timezone
import uuid
from pydantic import BaseModel, Field

class MetricSample(BaseModel):
    schema_version: str = Field(default="2.0.0")
    sample_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    session_id: Optional[str] = None
    timestamp_utc: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    metric_name: str
    value: float
    unit: str = ""
    source_scope: str = Field(default="LIVE", description="LIVE, CISCO_REPLAY, DEMO")
    metric_category: str = Field(default="SYSTEM", description="SYSTEM, PROCESS, NETWORK, DISK, APP")
    environment: str = Field(default="linux_wsl2")
    host_id: str = Field(default="localhost")
    labels: Dict[str, Any] = Field(default_factory=dict)
