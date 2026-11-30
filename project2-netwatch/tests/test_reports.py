import pytest
from pathlib import Path
from reports.generator import ReportGenerator

def test_report_generation_html_and_pdf(tmp_path):
    samples = [
        {"metric_name": "system.cpu.utilization_pct", "value": 15.0, "timestamp_utc": "2026-11-30T22:00:00Z"},
        {"metric_name": "system.cpu.utilization_pct", "value": 95.0, "timestamp_utc": "2026-11-30T22:00:01Z"},
        {"metric_name": "network.rx_bytes_per_s", "value": 50000.0, "timestamp_utc": "2026-11-30T22:00:00Z"},
        {"metric_name": "network.rx_bytes_per_s", "value": 15000000.0, "timestamp_utc": "2026-11-30T22:00:01Z"},
    ]
    anomalies = [
        {
            "anomaly_id": "anom-1",
            "timestamp_utc": "2026-11-30T22:00:01Z",
            "metric_name": "system.cpu.utilization_pct",
            "severity": "CRITICAL",
            "observed_value": 95.0,
            "expected_value": 90.0,
            "detection_method": "THRESHOLD",
            "description": "CPU exceeded threshold"
        }
    ]
    investigation = {
        "incident_summary": "High CPU utilization spike detected",
        "severity": "CRITICAL",
        "suspected_root_causes": ["Intensive computational workload"],
        "recommended_remediations": ["Profile threads and review punt queues"],
        "uncertainty_and_limitations": "Deterministic /proc evaluation only"
    }

    # 1. HTML generation
    html = ReportGenerator.generate_html_report(
        session_id="test-report-sess",
        report_type="NetWatch",
        summary="Test Executive Summary",
        severity="CRITICAL",
        samples=samples,
        anomalies=anomalies,
        investigation=investigation
    )
    assert "<title>Confluence Telemetry Report" in html
    assert "data:image/png;base64," in html
    assert "Intensive computational workload" in html

    # 2. PDF generation
    pdf_out = tmp_path / "test_report.pdf"
    res_path = ReportGenerator.generate_pdf_report(
        session_id="test-report-sess",
        output_path=pdf_out,
        report_type="NetWatch",
        summary="Test Executive Summary",
        severity="CRITICAL",
        samples=samples,
        anomalies=anomalies,
        investigation=investigation
    )
    assert res_path.exists()
    assert res_path.stat().st_size > 1000
