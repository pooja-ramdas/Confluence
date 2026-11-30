"""
Versioned schemas for anomaly detections.
"""

from typing import List, Optional, Dict, Any
from datetime import datetime, timezone
import uuid
from pydantic import BaseModel, Field

class AnomalyEvent(BaseModel):
    schema_version: str = Field(default="2.0.0")
    anomaly_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    session_id: str
    timestamp_utc: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    anomaly_type: str = Field(description="MEMORY_LEAK, DOUBLE_FREE, BOUNDS_VIOLATION, TIMEOUT, UNEXPECTED_EXIT, THRESHOLD_BREACH, STATISTICAL_OUTLIER, MULTIVARIATE_ISOLATION_FOREST")
    metric_name: Optional[str] = None
    source_scope: str = Field(default="LIVE", description="LIVE, CISCO_REPLAY, DEMO")
    observed_value: Optional[float] = None
    expected_value: Optional[float] = None
    detection_method: str = Field(default="THRESHOLD", description="THRESHOLD, ZSCORE, MAD, ISOLATION_FOREST, DETERMINISTIC_RULE")
    severity: str = Field(description="LOW, MEDIUM, HIGH, CRITICAL")
    score: float = Field(ge=0.0, le=1.0)
    description: str
    supporting_event_ids: List[str] = Field(default_factory=list)
    supporting_sample_ids: List[str] = Field(default_factory=list)
    host_id: str = Field(default="localhost")
    environment: str = Field(default="linux_wsl2")
    labels: Dict[str, Any] = Field(default_factory=dict)
