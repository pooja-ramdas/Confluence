"""
FastAPI Backend Application for Confluence Telemetry Ingestion and AI RCA.
"""

from typing import List, Dict, Any, Optional
from datetime import datetime, timezone
import json
import asyncio
import sys
import tempfile
import os
import uuid
from pathlib import Path
from fastapi import FastAPI, BackgroundTasks, Depends, HTTPException, Query, Body, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, HTMLResponse, Response, StreamingResponse

# Add project2-netwatch and project3-devsecops to sys.path for direct imports
_repo_root = Path(__file__).resolve().parent.parent.parent
_p2_path = _repo_root / "project2-netwatch"
_p3_path = _repo_root / "project3-devsecops"
if str(_p2_path) not in sys.path:
    sys.path.insert(0, str(_p2_path))
if str(_p3_path) not in sys.path:
    sys.path.insert(0, str(_p3_path))

from shared.api.config import settings
from shared.api.auth import has_ingest_access, verify_admin_auth, verify_ingest_auth
from shared.database.db import DatabaseManager
from shared.schemas.trace import TraceEvent, TraceSession, CallTreeNode
from shared.schemas.rca import AIInvestigation
from shared.schemas.metrics import MetricSample
from shared.schemas.anomalies import AnomalyEvent
from shared.schemas.security import SecurityFinding
from shared.schemas.agent import AgentRun, AgentMode
from shared.ai.parser import TraceParser
from shared.ai.analyzer import DeterministicAnalyzer
from shared.ai.llm_adapter import LLMAdapter, sanitize_untrusted_log
from agent.proposal_executor import apply_approved_proposal, ProposalExecutionError

from anomaly_detection.engine import AnomalyEngine
from reports.generator import ReportGenerator
from tools.security_validator import SecurityValidationError, validate_safe_path
from replay_engine import ReplayController

app = FastAPI(
    title=settings.app_name,
    version="1.0.0",
    description="Unified API for CallTrace telemetry ingestion, call-tree reconstruction, memory profiling, and AI Root Cause Analysis.",
    docs_url="/api/docs",
    redoc_url="/api/redoc",
    openapi_url="/api/openapi.json",
)

# CORS middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=[origin.strip() for origin in os.getenv(
        "CONFLUENCE_CORS_ORIGINS",
        "http://localhost:5173,http://127.0.0.1:5173,http://localhost:8080,http://127.0.0.1:8080",
    ).split(",") if origin.strip()],
    allow_credentials=False,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type", "X-API-Key"],
)

if settings.app_env == "production" and not settings.database_url.startswith("libsql://"):
    raise RuntimeError("Production requires a persistent libSQL DATABASE_URL; local SQLite is not durable on hosted ephemeral filesystems.")
db = DatabaseManager(settings.get_db_file_path(), auth_token=settings.turso_auth_token)
llm_adapter = LLMAdapter()
anomaly_engine = AnomalyEngine()
active_replay_sessions: Dict[str, Any] = {}


def _require_public_trace_or_operator(session_id: str, operator: bool):
    session = db.get_session(session_id)
    if not session or (not operator and not str(session.get("environment", "")).startswith("PUBLIC DEMO /")):
        raise HTTPException(status_code=404, detail="Trace session not found.")
    return session


def _require_public_netwatch_or_operator(session_id: str, operator: bool):
    session = db.get_netwatch_session(session_id)
    is_demo = session and session.get("config", {}).get("public_demo") is True
    if not operator and (not session or not is_demo):
        raise HTTPException(status_code=404, detail="NetWatch session not found.")
    return session

@app.on_event("startup")
def mark_interrupted_replays():
    # Dataset iterators are process-local; a restart must not leave stale ACTIVE sessions.
    db.mark_interrupted_replays_failed()

@app.get("/health", tags=["Health"])
def health_check():
    return {
        "status": "healthy",
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "environment": settings.app_env
    }

@app.get("/health/ai-provider", tags=["Health"])
def ai_provider_status():
    """Expose provider configuration status without returning credentials or claiming connectivity."""
    provider = llm_adapter.provider
    configured = bool(
        (provider == "openai" and llm_adapter.openai_key)
        or (provider == "gemini" and llm_adapter.gemini_key)
    )
    return {
        "provider": provider,
        "status": "offline" if provider == "offline" else "configured" if configured else "credentials_missing",
        "model": llm_adapter.openai_model if provider == "openai" else llm_adapter.gemini_model if provider == "gemini" else None,
        "connectivity_checked": False,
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

@app.get("/api/v1/platform/status", tags=["Health"])
def platform_status():
    """Public operational status for the dashboard; contains no credentials or private records."""
    try:
        with db.get_connection() as conn:
            cur = conn.cursor()
            cur.execute("SELECT 1;")
            if cur.fetchone()[0] != 1:
                raise RuntimeError("Database probe returned an unexpected result")
    except Exception:
        return {
            "status": "degraded",
            "database": "unavailable",
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
            "environment": settings.app_env,
            "ai": _ai_provider_status(),
        }
    return {
        "status": "healthy",
        "database": "connected",
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "environment": settings.app_env,
        "ai": _ai_provider_status(),
    }

def _ai_provider_status():
    provider = llm_adapter.provider
    configured = bool(
        (provider == "openai" and llm_adapter.openai_key)
        or (provider == "gemini" and llm_adapter.gemini_key)
    )
    return {
        "provider": provider,
        "status": "offline" if provider == "offline" else "configured" if configured else "credentials_missing",
        "model": llm_adapter.openai_model if provider == "openai" else llm_adapter.gemini_model if provider == "gemini" else None,
        "connectivity_checked": False,
    }

@app.post("/api/v1/traces/ingest", tags=["Telemetry Ingestion"])
def ingest_traces(
    events: List[TraceEvent] = Body(..., max_length=2000),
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
def list_sessions(limit: int = Query(50, ge=1, le=500), operator: bool = Depends(has_ingest_access)):
    """
    Lists recorded trace sessions ordered by start time.
    """
    sessions = db.list_sessions(limit=limit)
    if not operator:
        sessions = [s for s in sessions if str(s.get("environment", "")).startswith("PUBLIC DEMO /")]
    return [TraceSession.model_validate(s) for s in sessions]

@app.get("/api/v1/traces/sessions/{session_id}", tags=["Sessions"])
def get_session_details(session_id: str, operator: bool = Depends(has_ingest_access)):
    sess = _require_public_trace_or_operator(session_id, operator)
    if not sess:
        raise HTTPException(status_code=404, detail="Trace session not found.")
    return sess

@app.get("/api/v1/traces/sessions/{session_id}/events", response_model=List[TraceEvent], tags=["Events"])
def get_session_events(session_id: str, limit: int = Query(2000, ge=1, le=10000), operator: bool = Depends(has_ingest_access)):
    """
    Retrieves all trace events for a given session.
    """
    _require_public_trace_or_operator(session_id, operator)
    raw_events = db.get_events_by_session(session_id, limit=limit)
    if not raw_events:
        raise HTTPException(status_code=404, detail="No trace events found for specified session.")
    return [TraceEvent.model_validate(r) for r in raw_events]

@app.get("/api/v1/traces/sessions/{session_id}/call-tree", response_model=List[CallTreeNode], tags=["Diagnostics"])
def get_session_call_tree(session_id: str, operator: bool = Depends(has_ingest_access)):
    """
    Reconstructs the hierarchical call tree for the specified session.
    """
    _require_public_trace_or_operator(session_id, operator)
    raw_events = db.get_events_by_session(session_id, limit=10000)
    if not raw_events:
        raise HTTPException(status_code=404, detail="Session events not found.")
    events = [TraceEvent.model_validate(r) for r in raw_events]
    return TraceParser.reconstruct_call_trees(events)

@app.get("/api/v1/traces/sessions/{session_id}/memory-stats", tags=["Diagnostics"])
def get_session_memory_stats(session_id: str, operator: bool = Depends(has_ingest_access)):
    """
    Computes detailed memory lifecycle metrics, active allocations, and leaks for a session.
    """
    _require_public_trace_or_operator(session_id, operator)
    raw_events = db.get_events_by_session(session_id, limit=10000)
    if not raw_events:
        raise HTTPException(status_code=404, detail="Session events not found.")
    events = [TraceEvent.model_validate(r) for r in raw_events]
    return TraceParser.extract_memory_lifecycles(events)

@app.post("/api/v1/rca/analyze", response_model=AIInvestigation, tags=["Root Cause Analysis"])
def analyze_session_rca(
    session_id: str = Query(...),
    force_offline: bool = Query(False),
    _authorized: bool = Depends(verify_admin_auth),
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
def get_rca_investigation(investigation_id: str, operator: bool = Depends(has_ingest_access)):
    """
    Retrieves a previously computed root cause analysis report.
    """
    inv = db.get_investigation(investigation_id)
    if not inv:
        raise HTTPException(status_code=404, detail="Investigation report not found.")
    _require_public_trace_or_operator(inv.get("session_id", ""), operator)
    return AIInvestigation.model_validate(inv)

@app.get("/api/v1/reports/{session_id}", tags=["Reports"])
def get_consolidated_report(session_id: str, operator: bool = Depends(has_ingest_access)):
    """
    Consolidated diagnostic report containing session metadata, memory lifecycle stats,
    reconstructed call tree, and the latest RCA investigation.
    """
    sess = _require_public_trace_or_operator(session_id, operator)
    if not sess:
        raise HTTPException(status_code=404, detail="Session not found.")

    raw_events = db.get_events_by_session(session_id, limit=10000)
    events = [TraceEvent.model_validate(r) for r in raw_events]

    call_tree = TraceParser.reconstruct_call_trees(events)
    mem_stats = TraceParser.extract_memory_lifecycles(events)
    rca = db.get_latest_investigation_by_session(session_id)

    if not rca:
        # Report retrieval is read-only; do not persist a generated investigation.
        rca_obj = DeterministicAnalyzer.generate_offline_rca(session_id, events)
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

@app.get("/api/v1/reports/{session_id}/html", response_class=HTMLResponse, tags=["Reports"])
def download_trace_html_report(session_id: str, operator: bool = Depends(has_ingest_access)):
    """Renders an HTML trace report from stored events and the existing offline RCA."""
    report = get_consolidated_report(session_id, operator)
    raw_events = db.get_events_by_session(session_id, limit=10000)
    events = [TraceEvent.model_validate(item) for item in raw_events]
    flattened = []

    def visit(nodes):
        for node in nodes:
            flattened.append({
                "name": node.function, "calls": 1, "total_ms": node.duration_us / 1000,
                "avg_ms": node.duration_us / 1000,
                "bytes": sum(int(memory.get("payload", {}).get("size") or 0) for memory in node.memory_events),
            })
            visit(node.children)

    call_tree = TraceParser.reconstruct_call_trees(events)
    visit(call_tree)
    flagged = []
    for event in events:
        if event.event_type not in {"MEMORY_LEAK", "DOUBLE_FREE_ATTEMPT", "INVALID_FREE_ATTEMPT", "BOUNDS_VIOLATION", "TIMEOUT_WARNING"}:
            continue
        flagged.append({
            "timestamp_utc": event.timestamp_utc,
            "anomaly_type": event.event_type,
            "severity": "HIGH" if event.event_type != "TIMEOUT_WARNING" else "MEDIUM",
            "observed_value": event.payload.size,
            "expected_value": event.payload.bound_size,
            "detection_method": "CALLTRACE_EVENT",
            "description": event.payload.message or f"{event.event_type} recorded at {event.payload.file or 'unknown'}:{event.payload.line or 0}",
        })
    investigation = report["rca_investigation"]
    html = ReportGenerator.generate_html_report(
        session_id=session_id, report_type="CallTrace-C",
        summary=investigation.get("incident_summary", "Stored trace session"),
        severity=investigation.get("severity", "LOW"), scope=report["session"].get("environment", "unknown"),
        anomalies=flagged, call_tree=flattened, investigation=investigation,
    )
    safe_id = "".join(char for char in session_id if char.isalnum() or char in "._-")[:100] or "trace"
    return HTMLResponse(content=html, headers={"Content-Disposition": f'attachment; filename="calltrace-{safe_id}.html"'})

@app.get("/api/v1/reports/{session_id}/pdf", tags=["Reports"])
def download_trace_pdf_report(session_id: str, operator: bool = Depends(has_ingest_access)):
    """Generates a real PDF report from stored trace events; returns 503 without a PDF renderer."""
    if not ReportGenerator.has_pdf_renderer():
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail="PDF report renderer is unavailable")
    report = get_consolidated_report(session_id, operator)
    raw_events = db.get_events_by_session(session_id, limit=10000)
    events = [TraceEvent.model_validate(item) for item in raw_events]
    flagged = [{
        "timestamp_utc": event.timestamp_utc, "anomaly_type": event.event_type,
        "severity": "HIGH" if event.event_type != "TIMEOUT_WARNING" else "MEDIUM",
        "observed_value": event.payload.size, "expected_value": event.payload.bound_size,
        "detection_method": "CALLTRACE_EVENT", "description": event.payload.message or event.event_type,
    } for event in events if event.event_type in {"MEMORY_LEAK", "DOUBLE_FREE_ATTEMPT", "INVALID_FREE_ATTEMPT", "BOUNDS_VIOLATION", "TIMEOUT_WARNING"}]
    investigation = report["rca_investigation"]
    with tempfile.TemporaryDirectory(prefix="confluence-report-") as temp_dir:
        output_path = Path(temp_dir) / "calltrace-report.pdf"
        ReportGenerator.generate_pdf_report(
            session_id=session_id, output_path=output_path, report_type="CallTrace-C",
            summary=investigation.get("incident_summary", "Stored trace session"),
            severity=investigation.get("severity", "LOW"), scope=report["session"].get("environment", "unknown"),
            anomalies=flagged, investigation=investigation,
        )
        pdf_bytes = output_path.read_bytes()
    safe_id = "".join(char for char in session_id if char.isalnum() or char in "._-")[:100] or "trace"
    return Response(content=pdf_bytes, media_type="application/pdf", headers={"Content-Disposition": f'attachment; filename="calltrace-{safe_id}.pdf"'})

# ══════════════════════════════════════════════════════════════════════════════
# V2 API: NETWATCH METRICS, SESSIONS, ANOMALIES, REPLAY, AND REPORTS
# ══════════════════════════════════════════════════════════════════════════════

@app.post("/api/v2/metrics/ingest", tags=["NetWatch Telemetry Ingestion"])
def ingest_metrics_batch(
    samples: List[MetricSample] = Body(..., max_length=2000),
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
    limit: int = Query(50, ge=1, le=500),
    operator: bool = Depends(has_ingest_access),
):
    """
    Lists registered NetWatch telemetry and replay sessions.
    """
    sessions = db.list_netwatch_sessions(source_scope=source_scope, limit=limit if operator else 500)
    if not operator:
        sessions = [s for s in sessions if s["session_id"].startswith("public-") or s.get("config", {}).get("public_demo") is True]
    return sessions[:limit]

@app.get("/api/v2/sessions/{session_id}/timeseries", tags=["NetWatch Telemetry"])
def get_session_timeseries(
    session_id: str,
    metric_name: Optional[str] = Query(None),
    limit: int = Query(500, ge=1, le=5000),
    offset: int = Query(0, ge=0),
    downsample_step: int = Query(1, ge=1, le=50),
    operator: bool = Depends(has_ingest_access),
):
    """
    Retrieves time-series metric samples for a session with optional pagination and downsampling.
    """
    _require_public_netwatch_or_operator(session_id, operator)
    samples = db.get_metric_samples(
        session_id=session_id,
        metric_name=metric_name,
        limit=limit,
        offset=offset,
        downsample_step=downsample_step
    )
    return {"session_id": session_id, "count": len(samples), "samples": samples}

@app.get("/api/v2/sessions/{session_id}/snapshot", tags=["NetWatch Telemetry"])
def get_session_snapshot(session_id: str, operator: bool = Depends(has_ingest_access)):
    """
    Returns the latest recorded value for each metric in the session.
    """
    _require_public_netwatch_or_operator(session_id, operator)
    return db.get_latest_metrics_snapshot(session_id)


@app.get("/api/v2/sessions/{session_id}/investigation", response_model=AIInvestigation, tags=["AI Network RCA"])
def get_stored_network_investigation(session_id: str, operator: bool = Depends(has_ingest_access)):
    _require_public_netwatch_or_operator(session_id, operator)
    investigation = db.get_latest_investigation_by_session(session_id)
    if not investigation:
        raise HTTPException(status_code=404, detail="No stored investigation for this session.")
    return AIInvestigation.model_validate(investigation)

@app.get("/api/v2/anomalies", tags=["NetWatch Anomalies"])
def list_anomalies(
    session_id: Optional[str] = Query(None),
    severity: Optional[str] = Query(None),
    limit: int = Query(100, ge=1, le=1000),
    offset: int = Query(0, ge=0),
    operator: bool = Depends(has_ingest_access),
):
    """
    Lists detected anomaly events with optional severity and session filtering.
    """
    if session_id:
        _require_public_netwatch_or_operator(session_id, operator)
    anomalies = db.get_anomalies(
        session_id=session_id,
        severity=severity,
        limit=limit,
        offset=offset,
        public_only=not operator,
    )
    return {"count": len(anomalies), "anomalies": anomalies}

@app.get("/api/v2/anomalies/{anomaly_id}", tags=["NetWatch Anomalies"])
def get_anomaly_detail(anomaly_id: str, operator: bool = Depends(has_ingest_access)):
    """
    Retrieves detailed diagnosis and supporting samples for a specific anomaly event.
    """
    a = db.get_anomaly_by_id(anomaly_id)
    if not a:
        raise HTTPException(status_code=404, detail="Anomaly event not found.")
    _require_public_netwatch_or_operator(a.get("session_id", ""), operator)
    return a

def _run_cisco_replay(session_id: str, csv_path: Path, ground_truth_path: Optional[Path]):
    from datasets.cisco_parser import stream_cisco_csv
    replay = active_replay_sessions[session_id]
    try:
        samples = stream_cisco_csv(csv_path, session_id=session_id, ground_truth_path=ground_truth_path)
        count = replay["controller"].replay_samples(samples)
        if count == 0:
            raise RuntimeError("The selected Cisco telemetry file contained no supported samples")
        db.update_netwatch_session_status(session_id, "COMPLETED")
        replay["status"] = "COMPLETED"
    except Exception as exc:
        db.update_netwatch_session_status(session_id, "FAILED")
        replay["status"] = "FAILED"
        replay["error"] = str(exc)[:300]

@app.post("/api/v2/replay/start", status_code=status.HTTP_202_ACCEPTED, tags=["Historical Replay"])
def start_replay_session(
    background_tasks: BackgroundTasks,
    scenario: str = Query("bgp_clear", description="bgp_clear or port_flap"),
    speed: float = Query(10.0, ge=0.1, le=1000.0),
    session_id: Optional[str] = Query(None),
    _authorized: bool = Depends(verify_admin_auth)
):
    if scenario not in {"bgp_clear", "port_flap"}:
        raise HTTPException(status_code=422, detail="scenario must be bgp_clear or port_flap")
    configured_path = settings.cisco_bgp_clear_csv if scenario == "bgp_clear" else settings.cisco_port_flap_csv
    if not configured_path:
        raise HTTPException(status_code=503, detail="Cisco replay data is not configured; provide the licensed dataset CSV through the matching CISCO_*_CSV setting.")
    csv_path = Path(configured_path).resolve()
    if not csv_path.is_file():
        raise HTTPException(status_code=503, detail="Configured Cisco replay CSV is unavailable on this service.")
    sid = session_id or f"replay-{scenario}-{uuid.uuid4()}"
    if db.get_netwatch_session(sid):
        raise HTTPException(status_code=409, detail="Replay session ID already exists")
    data_dir = Path(os.getenv("CISCO_DATASET_DIR", str(_p2_path / "datasets" / "raw"))).resolve()
    truth_name = "bgpclear_ground_truth.txt" if scenario == "bgp_clear" else "portflap_casedata.txt"
    controller = ReplayController(
        session_id=sid,
        speed_multiplier=speed,
        backend_url="http://127.0.0.1:{}/api/v2/metrics/ingest".format(os.getenv("PORT", settings.api_port)),
        auth_token=settings.api_auth_token,
    )
    active_replay_sessions[sid] = {"scenario": scenario, "speed": speed, "status": "ACTIVE", "controller": controller}
    db.register_netwatch_session({
        "session_id": sid,
        "host_id": "cisco-telemetry",
        "environment": "cisco_testbed",
        "source_scope": "CISCO_REPLAY",
        "status": "ACTIVE",
        "config": {"scenario": scenario, "speed": speed}
    })
    truth_path = data_dir / truth_name
    background_tasks.add_task(_run_cisco_replay, sid, csv_path, truth_path if truth_path.is_file() else None)
    return {"status": "started", "session_id": sid, "scenario": scenario, "speed": speed}

@app.post("/api/v2/replay/{session_id}/pause", tags=["Historical Replay"])
def pause_replay_session(session_id: str, _authorized: bool = Depends(verify_admin_auth)):
    replay = active_replay_sessions.get(session_id)
    if not replay or replay["status"] != "ACTIVE":
        raise HTTPException(status_code=404, detail="Replay session not found.")
    replay["controller"].pause()
    replay["status"] = "PAUSED"
    db.update_netwatch_session_status(session_id, "PAUSED")
    return {"status": "paused", "session_id": session_id}

@app.post("/api/v2/replay/{session_id}/resume", tags=["Historical Replay"])
def resume_replay_session(session_id: str, _authorized: bool = Depends(verify_admin_auth)):
    replay = active_replay_sessions.get(session_id)
    if not replay or replay["status"] != "PAUSED":
        raise HTTPException(status_code=404, detail="Replay session not found.")
    replay["controller"].resume()
    replay["status"] = "ACTIVE"
    db.update_netwatch_session_status(session_id, "ACTIVE")
    return {"status": "resumed", "session_id": session_id}

@app.get("/api/v2/rca/network/{session_id}", response_model=AIInvestigation, tags=["AI Network RCA"])
def get_network_rca(session_id: str, _authorized: bool = Depends(verify_admin_auth)):
    """
    Produces evidence-grounded AI Root Cause Investigation for network/system telemetry session.
    """
    anomalies = db.get_anomalies(session_id=session_id, limit=200)
    samples = db.get_metric_samples(session_id=session_id, limit=500)
    grouped = {}
    for sample in samples:
        name = sanitize_untrusted_log(str(sample.get("metric_name", "unknown")))[:80]
        values = grouped.setdefault(name, [])
        if len(values) < 100:
            values.append(float(sample.get("value", 0)))
    metric_summary = {
        "sample_count": len(samples),
        "metrics": {
            name: {"count": len(values), "min": min(values), "max": max(values),
                  "mean": round(sum(values) / len(values), 4)}
            for name, values in grouped.items() if values
        },
    }
    inv = llm_adapter.analyze_network(session_id, anomalies, metric_summary)
    db.save_investigation(inv.model_dump())
    return inv

@app.get("/api/v2/reports/{session_id}/html", response_class=HTMLResponse, tags=["Reports"])
def download_html_report(session_id: str, operator: bool = Depends(has_ingest_access)):
    """
    Renders an interactive HTML report with embedded timeseries charts, anomaly timeline, and RCA.
    """
    _require_public_netwatch_or_operator(session_id, operator)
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
    safe_id = "".join(char for char in session_id if char.isalnum() or char in "._-")[:100] or "session"
    return HTMLResponse(content=html, headers={"Content-Disposition": f'attachment; filename="netwatch-{safe_id}.html"'})

@app.get("/api/v2/reports/{session_id}/pdf", tags=["Reports"])
def download_pdf_report(session_id: str, operator: bool = Depends(has_ingest_access)):
    """
    Generates and returns a printable PDF telemetry report.
    """
    _require_public_netwatch_or_operator(session_id, operator)
    samples = db.get_metric_samples(session_id=session_id, limit=200)
    anomalies = db.get_anomalies(session_id=session_id, limit=50)
    inv = db.get_latest_investigation_by_session(session_id)
    if not inv and anomalies:
        inv_obj = DeterministicAnalyzer.analyze_network_investigation(session_id, anomalies)
        inv = inv_obj.model_dump()

    sev = inv.get("severity", "LOW") if inv else "LOW"
    summary = inv.get("incident_summary", "Telemetry inspection completed.") if inv else "No active anomalies."

    if not ReportGenerator.has_pdf_renderer():
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail="PDF report renderer is unavailable")
    safe_id = "".join(char for char in session_id if char.isalnum() or char in "._-")[:100] or "session"
    with tempfile.TemporaryDirectory(prefix="confluence-report-") as temp_dir:
        pdf_path = Path(temp_dir) / "report.pdf"
        ReportGenerator.generate_pdf_report(
            session_id=session_id, output_path=pdf_path, report_type="NetWatch", summary=summary,
            severity=sev, scope="linux_wsl2", samples=samples, anomalies=anomalies, investigation=inv,
        )
        pdf_bytes = pdf_path.read_bytes()

    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="netwatch-{safe_id}.pdf"'}
    )

@app.get("/api/v2/live/stream", tags=["Live Telemetry Streaming"])
async def stream_live_metrics(
    request: Request,
    session_id: Optional[str] = Query(None),
    operator: bool = Depends(has_ingest_access),
):
    """
    Server-Sent Events (SSE) stream for real-time telemetry updates.
    """
    if session_id:
        _require_public_netwatch_or_operator(session_id, operator)
    elif not operator:
        raise HTTPException(status_code=401, detail="A session ID or operator credentials are required.")

    async def event_generator():
        last_timestamp = datetime.now(timezone.utc).isoformat()
        last_sample_id = ""
        loop = asyncio.get_running_loop()
        last_heartbeat = loop.time()
        while True:
            if await request.is_disconnected():
                break
            await asyncio.sleep(1.0)
            samples = await loop.run_in_executor(
                None,
                lambda: db.get_metric_samples(
                    session_id=session_id,
                    limit=200,
                    after_timestamp=last_timestamp,
                    after_sample_id=last_sample_id,
                ),
            )
            if samples:
                latest = max(samples, key=lambda sample: (sample["timestamp_utc"], sample["sample_id"]))
                last_timestamp, last_sample_id = latest["timestamp_utc"], latest["sample_id"]
                payload = json.dumps(samples)
                yield f"data: {payload}\n\n"
                last_heartbeat = loop.time()
            elif loop.time() - last_heartbeat >= 15:
                yield ": keep-alive\n\n"
                last_heartbeat = loop.time()
    return StreamingResponse(event_generator(), media_type="text/event-stream")


# ==========================================
# Task 3: V3 DevSecOps & SecureOps Agent APIs
# ==========================================

from agent.engine import SecureOpsAgentEngine
from scanners.orchestrator import ScanOrchestrator

@app.get("/api/v3/security/overview", tags=["Security Overview"])
def get_security_overview():
    """
    Returns an aggregated overview of security posture, findings count by severity,
    open vs resolved counts, and scanner breakdown.
    """
    all_findings = db.get_security_findings(limit=5000)
    by_severity = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    by_category = {}
    by_status = {"OPEN": 0, "TRIAGED": 0, "REMEDIATED": 0, "FALSE_POSITIVE": 0, "SUPPRESSED": 0}
    by_scanner = {}

    for f in all_findings:
        sev = f.get("severity", "INFO").upper()
        if sev in by_severity:
            by_severity[sev] += 1
        cat = f.get("category", "OTHER")
        by_category[cat] = by_category.get(cat, 0) + 1
        st = f.get("status", "OPEN").upper()
        if st in by_status:
            by_status[st] += 1
        else:
            by_status[st] = 1
        scn = f.get("scanner_name", "unknown")
        by_scanner[scn] = by_scanner.get(scn, 0) + 1

    return {
        "status": "success",
        "total_findings": len(all_findings),
        "by_severity": by_severity,
        "by_status": by_status,
        "by_category": by_category,
        "by_scanner": by_scanner,
        "timestamp_utc": datetime.now(timezone.utc).isoformat()
    }

@app.get("/api/v3/security/findings", tags=["Security Findings"])
def get_security_findings(
    severity: Optional[str] = Query(None),
    status: Optional[str] = Query(None),
    scanner: Optional[str] = Query(None),
    category: Optional[str] = Query(None),
    limit: int = Query(100, le=1000),
    offset: int = Query(0, ge=0),
    _authorized: bool = Depends(verify_admin_auth)
):
    """Lists security findings with optional severity, status, scanner, and category filters."""
    findings = db.get_security_findings(
        severity=severity,
        status=status,
        scanner_name=scanner,
        category=category,
        limit=limit,
        offset=offset
    )
    return findings

@app.get("/api/v3/security/findings/{finding_id}", tags=["Security Findings"])
def get_security_finding_by_id(finding_id: str, _authorized: bool = Depends(verify_admin_auth)):
    """Retrieves finding details and evidence by finding ID."""
    finding = db.get_security_finding_by_id(finding_id)
    if not finding:
        raise HTTPException(status_code=404, detail=f"Security finding '{finding_id}' not found.")
    return finding

@app.post("/api/v3/agent/run", status_code=status.HTTP_202_ACCEPTED, tags=["SecureOps Agent"])
def trigger_agent_run(background_tasks: BackgroundTasks, payload: Dict[str, Any] = Body(...), _authorized: bool = Depends(verify_admin_auth)):
    """
    Triggers an autonomous DevSecOps agent run.
    Accepts target_path (default '.') and mode ('READ_ONLY', 'APPROVAL_GATED', 'AUTONOMOUS_REMEDIATION').
    """
    target_path = payload.get("target_path", ".")
    if not isinstance(target_path, str) or not target_path or len(target_path) > 500:
        raise HTTPException(status_code=422, detail="target_path must be a non-empty repository-relative path of at most 500 characters")
    mode_str = payload.get("mode", "APPROVAL_GATED").upper()
    try:
        mode = AgentMode(mode_str)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail="Unsupported agent mode") from exc

    try:
        resolved_target = validate_safe_path(target_path, str(_repo_root))
    except SecurityValidationError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    if not resolved_target.exists():
        raise HTTPException(status_code=422, detail="Target path does not exist in the authorized repository")

    engine = SecureOpsAgentEngine(
        repo_root=str(_repo_root),
        db=db,
        mode=mode
    )
    run_id = str(uuid.uuid4())
    started = datetime.now(timezone.utc).isoformat()
    db.create_agent_run({
        "run_id": run_id,
        "repository": Path(_repo_root).name,
        "mode": mode.value,
        "current_state": "TRIGGER",
        "started_at_utc": started,
    })
    background_tasks.add_task(engine.run, target_path, "api_request", run_id)
    return {"run_id": run_id, "mode": mode.value, "current_state": "TRIGGER", "status": "queued"}

@app.get("/api/v3/agent/runs", tags=["SecureOps Agent"])
def list_agent_runs(limit: int = Query(50, le=200), _authorized: bool = Depends(verify_admin_auth)):
    """Lists recent SecureOps agent executions and statuses."""
    return db.list_agent_runs(limit=limit)

@app.get("/api/v3/agent/runs/{run_id}", tags=["SecureOps Agent"])
def get_agent_run(run_id: str, _authorized: bool = Depends(verify_admin_auth)):
    """Retrieves execution details for a specific agent run."""
    run = db.get_agent_run(run_id)
    if not run:
        raise HTTPException(status_code=404, detail=f"Agent run '{run_id}' not found.")
    return run

@app.get("/api/v3/agent/runs/{run_id}/timeline", tags=["SecureOps Agent"])
def get_agent_run_timeline(run_id: str, _authorized: bool = Depends(verify_admin_auth)):
    """Returns chronological tool call audit logs for a specific run."""
    return db.get_run_timeline(run_id)

@app.get("/api/v3/agent/proposals", tags=["Remediation Proposals"])
def list_remediation_proposals(run_id: Optional[str] = Query(None), status: Optional[str] = Query(None), _authorized: bool = Depends(verify_admin_auth)):
    """Lists remediation proposals awaiting or having received review."""
    return db.get_remediation_proposals(run_id=run_id, status=status)

@app.post("/api/v3/agent/proposals/{proposal_id}/approve", tags=["Remediation Proposals"])
def approve_proposal(proposal_id: str, payload: Dict[str, Any] = Body(default={}), _authorized: bool = Depends(verify_admin_auth)):
    """Approves a remediation proposal."""
    approver = payload.get("approver", "secops-reviewer")
    db.update_proposal_status(proposal_id, "APPROVED", approver=approver)
    return {"status": "success", "proposal_id": proposal_id, "decision": "APPROVED", "approver": approver}

@app.post("/api/v3/agent/proposals/{proposal_id}/reject", tags=["Remediation Proposals"])
def reject_proposal(proposal_id: str, payload: Dict[str, Any] = Body(default={}), _authorized: bool = Depends(verify_admin_auth)):
    """Rejects a remediation proposal."""
    approver = payload.get("approver", "secops-reviewer")
    db.update_proposal_status(proposal_id, "REJECTED", approver=approver)
    return {"status": "success", "proposal_id": proposal_id, "decision": "REJECTED", "approver": approver}

@app.post("/api/v3/agent/proposals/{proposal_id}/apply", tags=["Remediation Proposals"])
def apply_proposal(proposal_id: str, _authorized: bool = Depends(verify_admin_auth)):
    """Applies an approved proposal in an isolated worktree and validates before committing."""
    try:
        return apply_approved_proposal(str(_repo_root), db, proposal_id)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except ProposalExecutionError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

@app.get("/api/v3/security/report", tags=["Security Report"])
def get_security_report(_authorized: bool = Depends(verify_admin_auth)):
    """Generates a comprehensive Markdown security audit report."""
    overview = get_security_overview()
    findings = db.get_security_findings(limit=100)
    proposals = db.get_remediation_proposals(limit=20)

    report_lines = [
        "# Confluence SecureOps Audit Report",
        f"**Generated**: {datetime.now(timezone.utc).isoformat()}",
        f"**Total Findings**: {overview['total_findings']}",
        "",
        "## Severity Breakdown",
        f"- Critical: {overview['by_severity']['CRITICAL']}",
        f"- High: {overview['by_severity']['HIGH']}",
        f"- Medium: {overview['by_severity']['MEDIUM']}",
        f"- Low: {overview['by_severity']['LOW']}",
        f"- Info: {overview['by_severity']['INFO']}",
        "",
        "## Top Detected Security Findings"
    ]
    for f in findings[:10]:
        report_lines.append(f"- **[{f.get('severity')}]** {f.get('title')} (`{f.get('file_path')}:{f.get('line_number')}`)")
        report_lines.append(f"  *Evidence*: {f.get('evidence', '')[:120]}")

    report_lines.append("")
    report_lines.append("## Remediation Proposals")
    for p in proposals[:5]:
        report_lines.append(f"- Proposal `{p.get('proposal_id')[:8]}`: {p.get('target_file')} [{p.get('status')}]")

    return Response(content="\n".join(report_lines), media_type="text/markdown")


