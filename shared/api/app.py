"""
FastAPI Backend Application for Confluence Telemetry Ingestion and AI RCA.
"""

from typing import List, Dict, Any, Optional
from datetime import datetime, timezone
from fastapi import FastAPI, Depends, HTTPException, Query, Body, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from shared.api.config import settings
from shared.api.auth import verify_ingest_auth
from shared.database.db import DatabaseManager
from shared.schemas.trace import TraceEvent, TraceSession, CallTreeNode
from shared.schemas.rca import AIInvestigation
from shared.ai.parser import TraceParser
from shared.ai.analyzer import DeterministicAnalyzer
from shared.ai.llm_adapter import LLMAdapter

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
