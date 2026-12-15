import pytest
import uuid
from fastapi.testclient import TestClient
from shared.api.app import app
from shared.api.config import settings
from reports.generator import ReportGenerator

client = TestClient(app)
AUTH = {"Authorization": f"Bearer {settings.api_auth_token}"}
ADMIN = {"Authorization": f"Bearer {settings.admin_auth_token}"}

def test_v2_sessions_registration_and_listing():
    sid = f"v2-sess-{uuid.uuid4()}"
    reg_data = {
        "session_id": sid,
        "host_id": "test-box",
        "environment": "linux_wsl2",
        "source_scope": "LIVE",
        "pid": 1234,
        "interface": "eth0",
        "config": {"interval": 1.0}
    }
    resp = client.post("/api/v2/sessions/register", json=reg_data, headers=AUTH)
    assert resp.status_code == 200
    assert resp.json()["status"] == "registered"

    list_resp = client.get("/api/v2/sessions", headers=AUTH)
    assert list_resp.status_code == 200
    sessions = list_resp.json()
    assert any(s["session_id"] == sid for s in sessions)

def test_v2_metrics_ingest_and_timeseries():
    sid = f"v2-metric-{uuid.uuid4()}"
    samples = [
        {
            "schema_version": "2.0.0",
            "session_id": sid,
            "timestamp_utc": "2026-11-30T22:00:00Z",
            "metric_name": "system.cpu.utilization_pct",
            "value": 25.5,
            "unit": "percent",
            "source_scope": "LIVE",
            "metric_category": "SYSTEM",
            "environment": "linux_wsl2",
            "host_id": "test-box",
            "labels": {}
        },
        {
            "schema_version": "2.0.0",
            "session_id": sid,
            "timestamp_utc": "2026-11-30T22:00:01Z",
            "metric_name": "system.cpu.utilization_pct",
            "value": 98.0,  # will trigger threshold breach
            "unit": "percent",
            "source_scope": "LIVE",
            "metric_category": "SYSTEM",
            "environment": "linux_wsl2",
            "host_id": "test-box",
            "labels": {}
        }
    ]
    ingest_resp = client.post("/api/v2/metrics/ingest", json=samples, headers=AUTH)
    assert ingest_resp.status_code == 200
    assert ingest_resp.json()["ingested_count"] == 2
    assert ingest_resp.json()["anomalies_detected"] >= 1

    # Timeseries retrieval
    ts_resp = client.get(f"/api/v2/sessions/{sid}/timeseries", headers=AUTH)
    assert ts_resp.status_code == 200
    data = ts_resp.json()
    assert data["count"] == 2

    # Snapshot retrieval
    snap_resp = client.get(f"/api/v2/sessions/{sid}/snapshot", headers=AUTH)
    assert snap_resp.status_code == 200
    assert "system.cpu.utilization_pct" in snap_resp.json()

def test_v2_metrics_ingest_rejects_oversized_batches():
    payload = [{"metric_name": "system.cpu.utilization_pct", "value": 1.0}] * 2001
    response = client.post("/api/v2/metrics/ingest", json=payload, headers=AUTH)
    assert response.status_code == 422

def test_v2_anomalies_and_network_rca():
    sid = f"v2-anom-{uuid.uuid4()}"
    hid = f"test-box-rca-{uuid.uuid4()}"
    samples = [
        {
            "schema_version": "2.0.0",
            "session_id": sid,
            "timestamp_utc": "2026-11-30T22:00:01Z",
            "metric_name": "system.cpu.utilization_pct",
            "value": 99.0,
            "unit": "percent",
            "source_scope": "LIVE",
            "metric_category": "SYSTEM",
            "environment": "linux_wsl2",
            "host_id": hid,
            "labels": {}
        }
    ]
    res = client.post("/api/v2/metrics/ingest", json=samples, headers=AUTH)
    assert res.json()["anomalies_detected"] >= 1

    anom_resp = client.get(f"/api/v2/anomalies?session_id={sid}", headers=AUTH)
    assert anom_resp.status_code == 200
    anomalies = anom_resp.json()["anomalies"]
    assert len(anomalies) >= 1

    # Network RCA
    assert client.get(f"/api/v2/rca/network/{sid}").status_code == 401
    rca_resp = client.get(f"/api/v2/rca/network/{sid}", headers=ADMIN)
    assert rca_resp.status_code == 200
    rca = rca_resp.json()
    assert rca["severity"] in ("HIGH", "CRITICAL")
    assert len(rca["recommended_remediations"]) > 0

def test_public_anomaly_listing_filters_private_sessions_in_query():
    public_id = f"public-anomaly-{uuid.uuid4()}"
    private_id = f"private-anomaly-{uuid.uuid4()}"
    for session_id, public_demo in ((public_id, True), (private_id, False)):
        response = client.post("/api/v2/sessions/register", json={
            "session_id": session_id, "host_id": "ci-host", "environment": "linux",
            "source_scope": "DEMO", "pid": 1, "interface": "eth0",
            "config": {"public_demo": public_demo},
        }, headers=AUTH)
        assert response.status_code == 200
        sample = [{
            "schema_version": "2.0.0", "session_id": session_id,
            "timestamp_utc": "2026-12-01T00:00:00Z", "metric_name": "system.cpu.utilization_pct",
            "value": 99.0, "unit": "percent", "source_scope": "DEMO",
            "metric_category": "SYSTEM", "environment": "linux", "host_id": "ci-host", "labels": {},
        }]
        assert client.post("/api/v2/metrics/ingest", json=sample, headers=AUTH).status_code == 200

    response = client.get("/api/v2/anomalies?limit=500")
    assert response.status_code == 200
    session_ids = {item["session_id"] for item in response.json()["anomalies"]}
    assert public_id in session_ids
    assert private_id not in session_ids

def test_v2_reports_html_and_pdf():
    sid = f"v2-rep-{uuid.uuid4()}"
    samples = [
        {
            "schema_version": "2.0.0",
            "session_id": sid,
            "timestamp_utc": "2026-11-30T22:00:01Z",
            "metric_name": "system.cpu.utilization_pct",
            "value": 80.0,
            "unit": "percent",
            "source_scope": "LIVE",
            "metric_category": "SYSTEM",
            "environment": "linux_wsl2",
            "host_id": "test-box",
            "labels": {}
        }
    ]
    client.post("/api/v2/metrics/ingest", json=samples, headers=AUTH)

    html_resp = client.get(f"/api/v2/reports/{sid}/html", headers=AUTH)
    assert html_resp.status_code == 200
    assert "text/html" in html_resp.headers["content-type"]
    assert html_resp.headers["content-disposition"] == f'attachment; filename="netwatch-{sid}.html"'
    assert "Confluence Telemetry Report" in html_resp.text

    pdf_resp = client.get(f"/api/v2/reports/{sid}/pdf", headers=AUTH)
    if ReportGenerator.has_pdf_renderer():
        assert pdf_resp.status_code == 200
        assert "application/pdf" in pdf_resp.headers["content-type"]
        assert pdf_resp.content.startswith(b"%PDF-")
        assert len(pdf_resp.content) > 1000
    else:
        assert pdf_resp.status_code == 503

def test_v2_replay_requires_a_real_configured_dataset(monkeypatch):
    monkeypatch.setattr(settings, "cisco_bgp_clear_csv", None)
    start_resp = client.post("/api/v2/replay/start?scenario=bgp_clear&speed=50.0", headers=ADMIN)
    assert start_resp.status_code == 503
    assert "dataset CSV" in start_resp.json()["detail"]

def test_v2_replay_requires_admin_credentials():
    response = client.post("/api/v2/replay/start?scenario=bgp_clear")
    assert response.status_code == 401
