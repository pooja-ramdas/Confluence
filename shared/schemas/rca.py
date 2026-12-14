"""
Versioned schemas for AI and deterministic Root Cause Analysis (RCA).
"""

from typing import List, Dict, Any, Optional
from datetime import datetime, timezone
import uuid
from pydantic import BaseModel, Field

class RCAEvidence(BaseModel):
    event_id: str
    event_type: str
    description: str
    timestamp_utc: str
    verified: bool = True

class AIInvestigation(BaseModel):
    schema_version: str = Field(default="1.0.0")
    investigation_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    session_id: str
    timestamp_utc: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    analysis_mode: str = Field(description="'rule_based_offline', 'openai', 'gemini', or 'groq'")
    model_name: Optional[str] = None
    incident_summary: str
    severity: str = Field(description="LOW, MEDIUM, HIGH, CRITICAL")
    suspected_root_causes: List[str]
    supporting_event_ids: List[str]
    evidence_items: List[RCAEvidence]
    affected_functions: List[str]
    alternative_explanations: List[str]
    recommended_remediations: List[str]
    uncertainty_and_limitations: str
    metadata: Dict[str, Any] = Field(default_factory=dict)
