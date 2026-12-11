"""
test_api_v3.py — Integration tests for FastAPI v3 DevSecOps & SecureOps Agent endpoints.
"""

import pytest
import uuid
from fastapi.testclient import TestClient
from shared.api.app import app
from shared.api.config import settings

client = TestClient(app, headers={"X-API-Key": settings.admin_auth_token})

def test_v3_sensitive_routes_require_authentication():
    unauthenticated = TestClient(app)
    assert unauthenticated.get("/api/v3/security/findings").status_code == 401
    assert unauthenticated.post("/api/v3/agent/run", json={"target_path": "."}).status_code == 401

def test_v3_authentication_fails_closed_when_unconfigured(monkeypatch):
    monkeypatch.setattr(settings, "admin_auth_token", "")
    response = client.get("/api/v3/security/findings")
    assert response.status_code == 503

def test_v3_rejects_shared_ingestion_and_admin_credentials(monkeypatch):
    monkeypatch.setattr(settings, "admin_auth_token", settings.api_auth_token)
    response = client.get("/api/v3/security/findings")
    assert response.status_code == 503

def test_ingestion_token_cannot_read_or_control_secureops():
    collector = TestClient(app, headers={"X-API-Key": settings.api_auth_token})
    assert collector.get("/api/v3/security/findings").status_code == 401
    assert collector.post("/api/v3/agent/run", json={"target_path": ".", "mode": "READ_ONLY"}).status_code == 401
    assert client.get("/api/v3/security/findings?limit=1").status_code == 200

def test_v3_security_overview():
    resp = client.get("/api/v3/security/overview")
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "success"
    assert "by_severity" in data
    assert "CRITICAL" in data["by_severity"]
    assert "by_status" in data

def test_v3_security_findings_query():
    resp = client.get("/api/v3/security/findings?limit=10")
    assert resp.status_code == 200
    findings = resp.json()
    assert isinstance(findings, list)

def test_v3_agent_run_trigger_and_listing():
    payload = {
        "target_path": "demo/security_fixtures",
        "mode": "READ_ONLY"
    }
    resp = client.post("/api/v3/agent/run", json=payload)
    assert resp.status_code == 202
    run_data = resp.json()
    assert "run_id" in run_data
    assert run_data["status"] == "queued"
    run_id = run_data["run_id"]
    assert run_data["mode"] == "READ_ONLY"

    # Fetch agent runs list
    list_resp = client.get("/api/v3/agent/runs")
    assert list_resp.status_code == 200
    runs = list_resp.json()
    assert any(r["run_id"] == run_id for r in runs)

    # Fetch timeline
    timeline_resp = client.get(f"/api/v3/agent/runs/{run_id}/timeline")
    assert timeline_resp.status_code == 200
    assert isinstance(timeline_resp.json(), list)

def test_v3_agent_run_rejects_out_of_repository_target():
    response = client.post("/api/v3/agent/run", json={"target_path": "../../Windows/System32", "mode": "READ_ONLY"})
    assert response.status_code == 422

def test_v3_proposal_approval_and_rejection():
    # Insert dummy proposal to test approval API
    from shared.database.db import DatabaseManager
    db = DatabaseManager(settings.get_db_file_path())
    dummy_prop = {
        "proposal_id": str(uuid.uuid4()),
        "run_id": f"run-{uuid.uuid4()}",
        "finding_id": str(uuid.uuid4()),
        "target_file": "demo/security_fixtures/insecure_app.c",
        "diff_patch": "--- dummy diff",
        "explanation": "Safe replacement",
        "status": "PENDING_APPROVAL"
    }
    pid = db.create_remediation_proposal(dummy_prop)
    assert client.post(f"/api/v3/agent/proposals/{pid}/apply").status_code == 409

    # Approve
    appr_resp = client.post(f"/api/v3/agent/proposals/{pid}/approve", json={"approver": "secops-lead"})
    assert appr_resp.status_code == 200
    assert appr_resp.json()["decision"] == "APPROVED"

    # Reject
    rej_resp = client.post(f"/api/v3/agent/proposals/{pid}/reject", json={"approver": "secops-lead"})
    assert rej_resp.status_code == 200
    assert rej_resp.json()["decision"] == "REJECTED"

def test_v3_security_report_export():
    resp = client.get("/api/v3/security/report")
    assert resp.status_code == 200
    assert "Confluence SecureOps Audit Report" in resp.text
