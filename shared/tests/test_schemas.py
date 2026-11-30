import pytest
from datetime import datetime, timezone
from shared.schemas.trace import TraceEvent, TraceEventPayload, TraceSession, CallTreeNode
from shared.schemas.rca import AIInvestigation, RCAEvidence
from shared.schemas.metrics import MetricSample
from shared.schemas.anomalies import AnomalyEvent
from shared.schemas.security import SecurityFinding
from shared.schemas.agent import AgentAction

def test_trace_event_schema():
    payload = TraceEventPayload(function="compute_hash", line=42, duration_us=120)
    ev = TraceEvent(
        session_id="test-session-123",
        sequence_number=1,
        timestamp_us=1700000000000000,
        monotonic_ns=5000000,
        pid=1234,
        tid=1234,
        event_type="FUNCTION_EXIT",
        payload=payload
    )
    assert ev.schema_version == "1.0.0"
    assert ev.session_id == "test-session-123"
    assert ev.payload.function == "compute_hash"
    assert ev.payload.duration_us == 120

def test_ai_investigation_schema():
    evidence = [
        RCAEvidence(
            event_id="ev-001",
            event_type="MEMORY_LEAK",
            description="Leaked 512 bytes",
            timestamp_utc=datetime.now(timezone.utc).isoformat(),
            verified=True
        )
    ]
    inv = AIInvestigation(
        session_id="session-test",
        analysis_mode="rule_based_offline",
        incident_summary="Detected memory leak in worker thread.",
        severity="HIGH",
        suspected_root_causes=["Unmatched allocation in process_item()"],
        supporting_event_ids=["ev-001"],
        evidence_items=evidence,
        affected_functions=["process_item"],
        alternative_explanations=[],
        recommended_remediations=["Add CT_FREE(buf) before return"],
        uncertainty_and_limitations="Evaluated statically."
    )
    assert inv.severity == "HIGH"
    assert len(inv.evidence_items) == 1
    assert inv.supporting_event_ids[0] == "ev-001"

def test_metric_and_anomaly_schemas():
    m = MetricSample(metric_name="cpu_usage_pct", value=87.5, unit="%")
    assert m.value == 87.5

    a = AnomalyEvent(
        session_id="sess-01",
        anomaly_type="TIMEOUT",
        severity="HIGH",
        score=0.95,
        description="Execution exceeded threshold"
    )
    assert a.score == 0.95
