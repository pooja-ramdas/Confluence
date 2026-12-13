import asyncio
import pytest
from fastapi.testclient import TestClient
from shared.api.app import app, db, stream_live_metrics
from shared.api.config import settings
from reports.generator import ReportGenerator

client = TestClient(app)
ADMIN = {"Authorization": f"Bearer {settings.admin_auth_token}"}

def test_health_and_readiness():
    r1 = client.get("/health")
    assert r1.status_code == 200
    assert r1.json()["status"] == "healthy"

    r2 = client.get("/ready")
    assert r2.status_code == 200
    assert r2.json()["status"] == "ready"

    provider = client.get("/health/ai-provider")
    assert provider.status_code == 200
    assert provider.json()["provider"] in ("offline", "openai", "gemini")
    assert provider.json()["connectivity_checked"] is False
    assert "api_key" not in provider.json()

    platform = client.get("/api/v1/platform/status")
    assert platform.status_code == 200
    assert platform.json()["status"] in ("healthy", "degraded")
    assert platform.json()["database"] in ("connected", "unavailable")
    assert platform.json()["ai"]["provider"] in ("offline", "openai", "gemini")
    assert "api_key" not in platform.json()

def test_ingest_auth_enforcement():
    event_payload = [{
        "schema_version": "1.0.0",
        "event_id": "test-ev-auth-1",
        "session_id": "auth-session-1",
        "sequence_number": 1,
        "timestamp_us": 1700000000000000,
        "monotonic_ns": 100000,
        "pid": 500,
        "tid": 500,
        "event_type": "LOG",
        "payload": {"message": "Test auth"}
    }]

    # 1. Unauthenticated request should fail with 401
    res_unauth = client.post("/api/v1/traces/ingest", json=event_payload)
    assert res_unauth.status_code == 401

    # 2. Authenticated request with Bearer token should succeed
    headers = {"Authorization": f"Bearer {settings.api_auth_token}"}
    res_auth = client.post("/api/v1/traces/ingest", json=event_payload, headers=headers)
    assert res_auth.status_code == 200
    assert res_auth.json()["status"] == "success"
    assert res_auth.json()["ingested_count"] == 1

def test_trace_retrieval_and_rca_workflow():
    session_id = "workflow-session-101"
    headers = {"X-API-Key": settings.api_auth_token}

    events = [
        {
            "schema_version": "1.0.0",
            "event_id": "wf-ev-1",
            "session_id": session_id,
            "sequence_number": 1,
            "timestamp_utc": "2026-11-30T12:00:00Z",
            "timestamp_us": 1700000000000000,
            "monotonic_ns": 1000,
            "pid": 1000,
            "tid": 1000,
            "event_type": "FUNCTION_ENTER",
            "payload": {"function": "root_worker", "file": "worker.c", "line": 10, "call_depth": 0}
        },
        {
            "schema_version": "1.0.0",
            "event_id": "wf-ev-2",
            "session_id": session_id,
            "sequence_number": 2,
            "timestamp_utc": "2026-11-30T12:00:01Z",
            "timestamp_us": 1700000001000000,
            "monotonic_ns": 2000,
            "pid": 1000,
            "tid": 1000,
            "event_type": "MEMORY_ALLOC",
            "payload": {"pointer": "0x12345678", "size": 1024, "file": "worker.c", "line": 15}
        },
        {
            "schema_version": "1.0.0",
            "event_id": "wf-ev-3",
            "session_id": session_id,
            "sequence_number": 3,
            "timestamp_utc": "2026-11-30T12:00:02Z",
            "timestamp_us": 1700000002000000,
            "monotonic_ns": 3000,
            "pid": 1000,
            "tid": 1000,
            "event_type": "MEMORY_LEAK",
            "payload": {"pointer": "0x12345678", "size": 1024, "file": "worker.c", "line": 15, "error_code": 2001}
        },
        {
            "schema_version": "1.0.0",
            "event_id": "wf-ev-4",
            "session_id": session_id,
            "sequence_number": 4,
            "timestamp_utc": "2026-11-30T12:00:03Z",
            "timestamp_us": 1700000003000000,
            "monotonic_ns": 4000,
            "pid": 1000,
            "tid": 1000,
            "event_type": "FUNCTION_EXIT",
            "payload": {"function": "root_worker", "duration_us": 3000000}
        }
    ]

    # Ingest
    ingest_res = client.post("/api/v1/traces/ingest", json=events, headers=headers)
    assert ingest_res.status_code == 200

    # List sessions
    sessions_res = client.get("/api/v1/traces/sessions?limit=500", headers=headers)
    assert sessions_res.status_code == 200
    assert any(s["session_id"] == session_id for s in sessions_res.json())

    # Get events
    events_res = client.get(f"/api/v1/traces/sessions/{session_id}/events", headers=headers)
    assert events_res.status_code == 200
    assert len(events_res.json()) == 4

    # Call tree
    tree_res = client.get(f"/api/v1/traces/sessions/{session_id}/call-tree", headers=headers)
    assert tree_res.status_code == 200
    trees = tree_res.json()
    assert len(trees) == 1
    assert trees[0]["function"] == "root_worker"

    # Memory stats
    mem_res = client.get(f"/api/v1/traces/sessions/{session_id}/memory-stats", headers=headers)
    assert mem_res.status_code == 200
    assert mem_res.json()["unmatched_leak_count"] >= 1

    # Analyze RCA
    rca_res = client.post(f"/api/v1/rca/analyze?session_id={session_id}&force_offline=true", headers=ADMIN)
    assert rca_res.status_code == 200
    rca_data = rca_res.json()
    assert rca_data["severity"] in ("HIGH", "CRITICAL")
    assert "wf-ev-3" in rca_data["supporting_event_ids"]

    # Consolidated report
    report_res = client.get(f"/api/v1/reports/{session_id}", headers=headers)
    assert report_res.status_code == 200
    rep = report_res.json()
    assert rep["event_count"] == 4
    assert rep["rca_investigation"]["investigation_id"] == rca_data["investigation_id"]

    html_res = client.get(f"/api/v1/reports/{session_id}/html", headers=headers)
    assert html_res.status_code == 200
    assert "text/html" in html_res.headers["content-type"]
    assert "CallTrace-C" in html_res.text
    pdf_res = client.get(f"/api/v1/reports/{session_id}/pdf", headers=headers)
    if ReportGenerator.has_pdf_renderer():
        assert pdf_res.status_code == 200
        assert pdf_res.headers["content-type"] == "application/pdf"
        assert pdf_res.content.startswith(b"%PDF-")
    else:
        assert pdf_res.status_code == 503

def test_rca_requires_admin_auth():
    response = client.post("/api/v1/rca/analyze?session_id=missing&force_offline=true")
    assert response.status_code == 401

def test_consolidated_report_get_does_not_persist_generated_rca():
    import uuid
    session_id = "read-only-report-" + str(uuid.uuid4())
    db.save_events_batch([{
        "event_id": "report-event-" + str(uuid.uuid4()),
        "session_id": session_id,
        "sequence_number": 1,
        "timestamp_us": 1700000000000000,
        "monotonic_ns": 1,
        "pid": 123,
        "tid": 123,
        "event_type": "FUNCTION_ENTER",
        "payload": {"function": "report_root", "file": "example.c", "line": 1, "call_depth": 0},
    }])
    assert db.get_latest_investigation_by_session(session_id) is None
    response = client.get("/api/v1/reports/" + session_id, headers={"X-API-Key": settings.api_auth_token})
    assert response.status_code == 200
    assert response.json()["rca_investigation"]
    assert db.get_latest_investigation_by_session(session_id) is None


def test_public_reads_expose_marked_demos_only():
    private_trace = "private-access-check"
    public_trace = "public-demo-trace-access-check"
    db.save_events_batch([
        {"event_id": "private-access-event", "session_id": private_trace, "sequence_number": 1,
         "timestamp_us": 1, "monotonic_ns": 1, "pid": 1, "tid": 1, "event_type": "LOG",
         "environment": "linux", "host_id": "private-host", "payload": {"message": "private"}},
        {"event_id": "public-access-event", "session_id": public_trace, "sequence_number": 1,
         "timestamp_us": 1, "monotonic_ns": 1, "pid": 1, "tid": 1, "event_type": "LOG",
         "environment": "PUBLIC DEMO / test", "host_id": "public-demo-node", "payload": {"message": "safe"}},
    ])
    visible = client.get("/api/v1/traces/sessions").json()
    assert public_trace in {item["session_id"] for item in visible}
    assert private_trace not in {item["session_id"] for item in visible}
    assert client.get(f"/api/v1/traces/sessions/{private_trace}/events").status_code == 404
    assert client.get(f"/api/v1/traces/sessions/{public_trace}/events").status_code == 200

    db.register_netwatch_session({"session_id": "private-netwatch-check", "source_scope": "LIVE", "config": {}})
    db.register_netwatch_session({"session_id": "public-netwatch-check", "source_scope": "DEMO", "config": {"public_demo": True}})
    visible_network = client.get("/api/v2/sessions").json()
    assert "public-netwatch-check" in {item["session_id"] for item in visible_network}
    assert "private-netwatch-check" not in {item["session_id"] for item in visible_network}
    assert client.get("/api/v2/sessions/private-netwatch-check/timeseries").status_code == 404
    assert client.get("/api/v2/sessions/public-netwatch-check/timeseries").status_code == 200
@pytest.mark.asyncio
async def test_live_sse_reads_off_loop_and_advances_cursor(monkeypatch):
    sample = {"sample_id": "sse-1", "timestamp_utc": "2026-01-01T00:00:01Z", "value": 1}
    calls = []

    def read_samples(**kwargs):
        calls.append(kwargs)
        return [sample] if len(calls) == 1 else []

    async def no_wait(_seconds):
        return None

    class DisconnectAfterOneEmptyPoll:
        def __init__(self):
            self.checks = 0

        async def is_disconnected(self):
            self.checks += 1
            return self.checks > 2

    monkeypatch.setattr(db, "get_metric_samples", read_samples)
    monkeypatch.setattr(asyncio, "sleep", no_wait)
    db.register_netwatch_session({"session_id": "sse-test", "source_scope": "LIVE", "config": {}})
    response = await stream_live_metrics(DisconnectAfterOneEmptyPoll(), "sse-test", True)
    iterator = response.body_iterator
    frame = await iterator.__anext__()
    assert "sse-1" in (frame.decode("utf-8") if isinstance(frame, bytes) else frame)
    with pytest.raises(StopAsyncIteration):
        await iterator.__anext__()
    assert len(calls) == 2
    assert calls[1]["after_timestamp"] == sample["timestamp_utc"]
    assert calls[1]["after_sample_id"] == sample["sample_id"]
