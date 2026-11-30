"""
Versioned schemas for trace events and sessions.
"""

from typing import Dict, Any, Optional, List
from datetime import datetime, timezone
import uuid
from pydantic import BaseModel, Field

class TraceEventPayload(BaseModel):
    function: Optional[str] = None
    file: Optional[str] = None
    line: Optional[int] = None
    call_depth: Optional[int] = None
    duration_us: Optional[int] = None
    timeout_threshold_ms: Optional[int] = None
    timeout_exceeded: Optional[bool] = None
    pointer: Optional[str] = None
    size: Optional[int] = None
    lifetime_us: Optional[int] = None
    level: Optional[int] = None
    error_code: Optional[int] = None
    message: Optional[str] = None
    variable: Optional[str] = None
    type: Optional[str] = None
    value: Optional[str] = None
    access_index: Optional[int] = None
    bound_size: Optional[int] = None
    action: Optional[str] = None
    unmatched_leaks: Optional[int] = None
    extra: Optional[Dict[str, Any]] = None

class TraceEvent(BaseModel):
    schema_version: str = Field(default="1.0.0", description="Schema specification version")
    event_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    session_id: str
    sequence_number: int
    timestamp_utc: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    timestamp_us: int
    monotonic_ns: int
    pid: int
    tid: int
    environment: str = Field(default="linux_wsl2", description="Origin: linux_wsl2 or windows_host")
    host_id: str = Field(default="localhost")
    event_type: str = Field(description="SESSION_START, FUNCTION_ENTER, FUNCTION_EXIT, MEMORY_ALLOC, MEMORY_FREE, DOUBLE_FREE_ATTEMPT, INVALID_FREE_ATTEMPT, MEMORY_LEAK, BOUNDS_VIOLATION, TIMEOUT_WARNING, LOG, SESSION_END")
    payload: TraceEventPayload

class CallTreeNode(BaseModel):
    function: str
    file: str
    line: int
    call_depth: int
    entry_timestamp_us: int
    duration_us: int = 0
    timeout_threshold_ms: int = 0
    timeout_exceeded: bool = False
    children: List["CallTreeNode"] = Field(default_factory=list)
    errors: List[Dict[str, Any]] = Field(default_factory=list)
    memory_events: List[Dict[str, Any]] = Field(default_factory=list)

class TraceSession(BaseModel):
    session_id: str
    host_id: str
    environment: str
    start_time_utc: str
    end_time_utc: Optional[str] = None
    total_events: int = 0
    leak_count: int = 0
    status: str = "COMPLETED"
