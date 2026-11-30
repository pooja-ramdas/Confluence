"""
FastAPI Backend Application for Confluence Telemetry Ingestion and AI RCA.
"""

from typing import List, Dict, Any, Optional
from datetime import datetime, timezone
import json
import asyncio
import sys
from pathlib import Path
from fastapi import FastAPI, Depends, HTTPException, Query, Body, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, HTMLResponse, Response, StreamingResponse

# Add project2-netwatch to sys.path for direct imports
_repo_root = Path(__file__).resolve().parent.parent.parent
_p2_path = _repo_root / "project2-netwatch"
if str(_p2_path) not in sys.path:
    sys.path.insert(0, str(_p2_path))

from shared.api.config import settings
from shared.api.auth import verify_ingest_auth
from shared.database.db import DatabaseManager
from shared.schemas.trace import TraceEvent, TraceSession, CallTreeNode
from shared.schemas.rca import AIInvestigation
from shared.schemas.metrics import MetricSample
from shared.schemas.anomalies import AnomalyEvent
from shared.ai.parser import TraceParser
from shared.ai.analyzer import DeterministicAnalyzer
from shared.ai.llm_adapter import LLMAdapter

from anomaly_detection.engine import AnomalyEngine
from reports.generator import ReportGenerator

app = FastAPI(
    title=settings.app_name,
    version="1.0.0",
    description="Unified API for CallTrace telemetry ingestion, call-tree reconstruction, memory profiling, and AI Root Cause Analysis."
)

# CORS middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

db = DatabaseManager(settings.get_db_file_path())
llm_adapter = LLMAdapter()
anomaly_engine = AnomalyEngine()
active_replay_sessions: Dict[str, Any] = {}

@app.get("/health", tags=["Health"])
def health_check():
    return {
        "status": "healthy",
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "environment": settings.app_env
    }

@app.get("/ready", tags=["Health"])
def readiness_check():
    try:
        with db.get_connection() as conn:
            cur = conn.cursor()
            cur.execute("SELECT 1;")
            val = cur.fetchone()[0]
            if val != 1:
                raise Exception("Database returned non-1")
        return {
            "status": "ready",
            "database": "connected",
            "timestamp_utc": datetime.now(timezone.utc).isoformat()
        }
    except Exception as e:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=f"Database not ready: {e}")

@app.post("/api/v1/traces/ingest", tags=["Telemetry Ingestion"])
def ingest_traces(
    events: List[TraceEvent] = Body(...),
    authenticated: bool = Depends(verify_ingest_auth)
):
    """
    Ingests a batch of JSONL trace events. Validates schema and persists to SQLite.
    """
    if not events:
        return {"status": "ok", "ingested_count": 0}

    event_dicts = [ev.model_dump() for ev in events]
    db.save_events_batch(event_dicts)

    return {
        "status": "success",
        "ingested_count": len(events),
        "session_ids": list({ev.session_id for ev in events})
    }

@app.get("/api/v1/traces/sessions", response_model=List[TraceSession], tags=["Sessions"])
def list_sessions(limit: int = Query(50, ge=1, le=500)):
    """
    Lists recorded trace sessions ordered by start time.
    """
    sessions = db.list_sessions(limit=limit)
    return [TraceSession.model_validate(s) for s in sessions]

@app.get("/api/v1/traces/sessions/{session_id}", tags=["Sessions"])
def get_session_details(session_id: str):
    sess = db.get_session(session_id)
    if not sess:
        raise HTTPException(status_code=404, detail="Trace session not found.")
    return sess

@app.get("/api/v1/traces/sessions/{session_id}/events", response_model=List[TraceEvent], tags=["Events"])
def get_session_events(session_id: str, limit: int = Query(2000, ge=1, le=10000)):
    """
    Retrieves all trace events for a given session.
    """
    raw_events = db.get_events_by_session(session_id, limit=limit)
    if not raw_events:
        raise HTTPException(status_code=404, detail="No trace events found for specified session.")
    return [TraceEvent.model_validate(r) for r in raw_events]

@app.get("/api/v1/traces/sessions/{session_id}/call-tree", response_model=List[CallTreeNode], tags=["Diagnostics"])
def get_session_call_tree(session_id: str):
    """
    Reconstructs the hierarchical call tree for the specified session.
    """
    raw_events = db.get_events_by_session(session_id, limit=10000)
    if not raw_events:
        raise HTTPException(status_code=404, detail="Session events not found.")
    events = [TraceEvent.model_validate(r) for r in raw_events]
    return TraceParser.reconstruct_call_trees(events)

@app.get("/api/v1/traces/sessions/{session_id}/memory-stats", tags=["Diagnostics"])
def get_session_memory_stats(session_id: str):
    """
    Computes detailed memory lifecycle metrics, active allocations, and leaks for a session.
    """
    raw_events = db.get_events_by_session(session_id, limit=10000)
    if not raw_events:
        raise HTTPException(status_code=404, detail="Session events not found.")
    events = [TraceEvent.model_validate(r) for r in raw_events]
    return TraceParser.extract_memory_lifecycles(events)

@app.post("/api/v1/rca/analyze", response_model=AIInvestigation, tags=["Root Cause Analysis"])
def analyze_session_rca(
    session_id: str = Query(...),
    force_offline: bool = Query(False)
):
    """
    Triggers deterministic analysis followed by LLM-backed RCA (or offline mode).
    Validates evidence and persists the investigation.
    """
    raw_events = db.get_events_by_session(session_id, limit=10000)
    if not raw_events:
        raise HTTPException(status_code=404, detail=f"No trace events found for session {session_id}.")

    events = [TraceEvent.model_validate(r) for r in raw_events]

    if force_offline:
        investigation = DeterministicAnalyzer.generate_offline_rca(session_id, events)
    else:
        investigation = llm_adapter.analyze(session_id, events)

    db.save_investigation(investigation.model_dump())
    return investigation

@app.get("/api/v1/rca/{investigation_id}", response_model=AIInvestigation, tags=["Root Cause Analysis"])
def get_rca_investigation(investigation_id: str):
    """
    Retrieves a previously computed root cause analysis report.
    """
    inv = db.get_investigation(investigation_id)
    if not inv:
        raise HTTPException(status_code=404, detail="Investigation report not found.")
    return AIInvestigation.model_validate(inv)

@app.get("/api/v1/reports/{session_id}", tags=["Reports"])
def get_consolidated_report(session_id: str):
    """
    Consolidated diagnostic report containing session metadata, memory lifecycle stats,
    reconstructed call tree, and the latest RCA investigation.
    """
    sess = db.get_session(session_id)
    if not sess:
        raise HTTPException(status_code=404, detail="Session not found.")

    raw_events = db.get_events_by_session(session_id, limit=10000)
    events = [TraceEvent.model_validate(r) for r in raw_events]

    call_tree = TraceParser.reconstruct_call_trees(events)
    mem_stats = TraceParser.extract_memory_lifecycles(events)
    rca = db.get_latest_investigation_by_session(session_id)

    if not rca:
        # Generate offline RCA on-the-fly
        rca_obj = DeterministicAnalyzer.generate_offline_rca(session_id, events)
        db.save_investigation(rca_obj.model_dump())
        rca = rca_obj.model_dump()

    return {
        "session": sess,
        "event_count": len(events),
        "memory_summary": {
            "total_allocated": mem_stats["total_allocated_count"],
            "total_freed": mem_stats["total_freed_count"],
            "unmatched_leaks": mem_stats["unmatched_leak_count"],
            "double_frees": len(mem_stats["double_frees"]),
            "invalid_frees": len(mem_stats["invalid_frees"])
        },
        "call_tree_roots": len(call_tree),
        "rca_investigation": rca
    }

# ══════════════════════════════════════════════════════════════════════════════
# V2 API: NETWATCH METRICS, SESSIONS, ANOMALIES, REPLAY, AND REPORTS
# ══════════════════════════════════════════════════════════════════════════════

@app.post("/api/v2/metrics/ingest", tags=["NetWatch Telemetry Ingestion"])
def ingest_metrics_batch(
    samples: List[MetricSample] = Body(...),
    authenticated: bool = Depends(verify_ingest_auth)
):
    """
    Ingests a batch of MetricSample records, runs them through the AnomalyEngine,
    persists both samples and any detected anomalies, and returns counts.
    """
    if not samples:
        return {"status": "ok", "ingested_count": 0, "anomalies_detected": 0}

    sample_dicts = [s.model_dump() for s in samples]
    db.save_metric_samples_batch(sample_dicts)

    # Run anomaly detection
    detected = anomaly_engine.process_batch(sample_dicts)
    if detected:
        db.save_anomaly_events(detected)

    return {
        "status": "success",
        "ingested_count": len(samples),
        "anomalies_detected": len(detected),
        "session_ids": list({s.session_id for s in samples if s.session_id})
    }

@app.post("/api/v2/sessions/register", tags=["NetWatch Sessions"])
def register_collector_session(
    session_data: Dict[str, Any] = Body(...),
    authenticated: bool = Depends(verify_ingest_auth)
):
    """
    Registers a new NetWatch collection or replay session.
    """
    sid = db.register_netwatch_session(session_data)
    return {"status": "registered", "session_id": sid}

@app.get("/api/v2/sessions", tags=["NetWatch Sessions"])
def list_netwatch_sessions(
    source_scope: Optional[str] = Query(None, description="Filter by LIVE, CISCO_REPLAY, DEMO"),
    limit: int = Query(50, ge=1, le=500)
):
    """
    Lists registered NetWatch telemetry and replay sessions.
    """
    return db.list_netwatch_sessions(source_scope=source_scope, limit=limit)

@app.get("/api/v2/sessions/{session_id}/timeseries", tags=["NetWatch Telemetry"])
def get_session_timeseries(
    session_id: str,
    metric_name: Optional[str] = Query(None),
    limit: int = Query(500, ge=1, le=5000),
    offset: int = Query(0, ge=0),
    downsample_step: int = Query(1, ge=1, le=50)
):
    """
    Retrieves time-series metric samples for a session with optional pagination and downsampling.
    """
    samples = db.get_metric_samples(
        session_id=session_id,
        metric_name=metric_name,
        limit=limit,
        offset=offset,
        downsample_step=downsample_step
    )
    return {"session_id": session_id, "count": len(samples), "samples": samples}

@app.get("/api/v2/sessions/{session_id}/snapshot", tags=["NetWatch Telemetry"])
def get_session_snapshot(session_id: str):
    """
    Returns the latest recorded value for each metric in the session.
    """
    return db.get_latest_metrics_snapshot(session_id)

@app.get("/api/v2/anomalies", tags=["NetWatch Anomalies"])
def list_anomalies(
    session_id: Optional[str] = Query(None),
    severity: Optional[str] = Query(None),
    limit: int = Query(100, ge=1, le=1000),
    offset: int = Query(0, ge=0)
):
    """
    Lists detected anomaly events with optional severity and session filtering.
    """
    anomalies = db.get_anomalies(session_id=session_id, severity=severity, limit=limit, offset=offset)
    return {"count": len(anomalies), "anomalies": anomalies}

@app.get("/api/v2/anomalies/{anomaly_id}", tags=["NetWatch Anomalies"])
def get_anomaly_detail(anomaly_id: str):
    """
    Retrieves detailed diagnosis and supporting samples for a specific anomaly event.
    """
    a = db.get_anomaly_by_id(anomaly_id)
    if not a:
        raise HTTPException(status_code=404, detail="Anomaly event not found.")
    return a

@app.post("/api/v2/replay/start", tags=["Historical Replay"])
def start_replay_session(
    scenario: str = Query("bgp_clear", description="bgp_clear or port_flap"),
    speed: float = Query(10.0, ge=0.1, le=1000.0),
    session_id: Optional[str] = Query(None),
    authenticated: bool = Depends(verify_ingest_auth)
):
    """
    Initializes a background historical replay session.
    """
    sid = session_id or f"replay-{scenario}-{int(datetime.now(timezone.utc).timestamp())}"
    active_replay_sessions[sid] = {
        "scenario": scenario,
        "speed": speed,
        "status": "RUNNING",
        "started_at": datetime.now(timezone.utc).isoformat()
    }
    db.register_netwatch_session({
        "session_id": sid,
        "host_id": "cisco-telemetry",
        "environment": "cisco_testbed",
        "source_scope": "CISCO_REPLAY",
        "status": "ACTIVE",
        "config": {"scenario": scenario, "speed": speed}
    })
    return {"status": "started", "session_id": sid, "scenario": scenario, "speed": speed}

@app.post("/api/v2/replay/{session_id}/pause", tags=["Historical Replay"])
def pause_replay_session(session_id: str, authenticated: bool = Depends(verify_ingest_auth)):
    if session_id not in active_replay_sessions:
        raise HTTPException(status_code=404, detail="Replay session not found.")
    active_replay_sessions[session_id]["status"] = "PAUSED"
    return {"status": "paused", "session_id": session_id}

@app.post("/api/v2/replay/{session_id}/resume", tags=["Historical Replay"])
def resume_replay_session(session_id: str, authenticated: bool = Depends(verify_ingest_auth)):
    if session_id not in active_replay_sessions:
        raise HTTPException(status_code=404, detail="Replay session not found.")
    active_replay_sessions[session_id]["status"] = "RUNNING"
    return {"status": "resumed", "session_id": session_id}

@app.get("/api/v2/rca/network/{session_id}", response_model=AIInvestigation, tags=["AI Network RCA"])
def get_network_rca(session_id: str):
    """
    Produces evidence-grounded AI Root Cause Investigation for network/system telemetry session.
    """
    anomalies = db.get_anomalies(session_id=session_id, limit=200)
    samples = db.get_metric_samples(session_id=session_id, limit=500)
    inv = DeterministicAnalyzer.analyze_network_investigation(
        session_id=session_id,
        anomalies=anomalies,
        metrics_summary={"sample_count": len(samples)}
    )
    db.save_investigation(inv.model_dump())
    return inv

@app.get("/api/v2/reports/{session_id}/html", response_class=HTMLResponse, tags=["Reports"])
def download_html_report(session_id: str):
    """
    Renders an interactive HTML report with embedded timeseries charts, anomaly timeline, and RCA.
    """
    samples = db.get_metric_samples(session_id=session_id, limit=200)
    anomalies = db.get_anomalies(session_id=session_id, limit=50)
    inv = db.get_latest_investigation_by_session(session_id)
    if not inv and anomalies:
        inv_obj = DeterministicAnalyzer.analyze_network_investigation(session_id, anomalies)
        inv = inv_obj.model_dump()

    sev = inv.get("severity", "LOW") if inv else "LOW"
    summary = inv.get("incident_summary", "Telemetry inspection completed.") if inv else "No active anomalies."

    html = ReportGenerator.generate_html_report(
        session_id=session_id,
        report_type="NetWatch",
        summary=summary,
        severity=sev,
        scope="linux_wsl2",
        samples=samples,
        anomalies=anomalies,
        investigation=inv
    )
    return HTMLResponse(content=html)

@app.get("/api/v2/reports/{session_id}/pdf", tags=["Reports"])
def download_pdf_report(session_id: str):
    """
    Generates and returns a printable PDF telemetry report.
    """
    samples = db.get_metric_samples(session_id=session_id, limit=200)
    anomalies = db.get_anomalies(session_id=session_id, limit=50)
    inv = db.get_latest_investigation_by_session(session_id)
    if not inv and anomalies:
        inv_obj = DeterministicAnalyzer.analyze_network_investigation(session_id, anomalies)
        inv = inv_obj.model_dump()

    sev = inv.get("severity", "LOW") if inv else "LOW"
    summary = inv.get("incident_summary", "Telemetry inspection completed.") if inv else "No active anomalies."

    pdf_path = Path(f"/tmp/report_{session_id}.pdf")
    ReportGenerator.generate_pdf_report(
        session_id=session_id,
        output_path=pdf_path,
        report_type="NetWatch",
        summary=summary,
        severity=sev,
        scope="linux_wsl2",
        samples=samples,
        anomalies=anomalies,
        investigation=inv
    )

    with open(pdf_path, "rb") as f:
        pdf_bytes = f.read()

    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f"attachment; filename=report_{session_id}.pdf"}
    )

@app.get("/api/v2/live/stream", tags=["Live Telemetry Streaming"])
async def stream_live_metrics(session_id: Optional[str] = Query(None)):
    """
    Server-Sent Events (SSE) stream for real-time telemetry updates.
    """
    async def event_generator():
        last_check = datetime.now(timezone.utc).isoformat()
        while True:
            await asyncio.sleep(1.0)
            samples = db.get_metric_samples(session_id=session_id, limit=20)
            if samples:
                payload = json.dumps(samples)
                yield f"data: {payload}\n\n"
    return StreamingResponse(event_generator(), media_type="text/event-stream")

