"""
Versioned schemas for autonomous DevSecOps agent actions, runs, and audit logs.
"""

from typing import Dict, Any, Optional, List
from datetime import datetime, timezone
from enum import Enum
import uuid
from pydantic import BaseModel, Field

class AgentState(str, Enum):
    TRIGGER = "TRIGGER"
    SCAN = "SCAN"
    NORMALIZE = "NORMALIZE"
    TRIAGE = "TRIAGE"
    INVESTIGATE = "INVESTIGATE"
    PLAN = "PLAN"
    REMEDIATE = "REMEDIATE"
    VALIDATE = "VALIDATE"
    REVIEW_PR = "REVIEW_PR"
    AUDIT = "AUDIT"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"
    BUDGET_EXCEEDED = "BUDGET_EXCEEDED"
    CANCELLED = "CANCELLED"

class AgentMode(str, Enum):
    READ_ONLY = "READ_ONLY"
    APPROVAL_GATED = "APPROVAL_GATED"
    AUTONOMOUS_REMEDIATION = "AUTONOMOUS_REMEDIATION"

class StateTransition(BaseModel):
    from_state: str
    to_state: str
    timestamp_utc: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    reason: str = ""

class ToolCallAudit(BaseModel):
    call_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    tool_name: str
    arguments_redacted: Dict[str, Any]
    result_summary: str
    status: str = "SUCCESS"  # SUCCESS, ERROR, BLOCKED
    timestamp_utc: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    duration_ms: float = 0.0

class RemediationProposal(BaseModel):
    proposal_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    finding_id: str
    target_file: str
    diff_patch: str
    explanation: str
    status: str = Field(default="PENDING_APPROVAL", description="PENDING_APPROVAL, APPROVED, REJECTED, APPLIED, VALIDATED, ROLLED_BACK")
    risk_level: str = "MEDIUM"  # LOW, MEDIUM, HIGH
    requires_approval: bool = True
    approval_timestamp_utc: Optional[str] = None
    approver: Optional[str] = None
    created_at_utc: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

class AgentRun(BaseModel):
    schema_version: str = Field(default="2.0.0")
    run_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    repository: str = "Confluence"
    commit_sha: Optional[str] = None
    mode: AgentMode = AgentMode.APPROVAL_GATED
    current_state: AgentState = AgentState.TRIGGER
    state_history: List[StateTransition] = Field(default_factory=list)
    tool_calls: List[ToolCallAudit] = Field(default_factory=list)
    proposals: List[RemediationProposal] = Field(default_factory=list)
    findings_count: int = 0
    resolved_count: int = 0
    started_at_utc: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    completed_at_utc: Optional[str] = None
    error_message: Optional[str] = None
    token_usage: int = 0
    max_token_budget: int = 50000
    tool_call_count: int = 0
    max_tool_calls: int = 25
    pr_url: Optional[str] = None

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
