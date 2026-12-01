"""
test_scanners.py — Unit tests for DevSecOps security scanners and orchestrator.
"""

import pytest
from pathlib import Path
from scanners.semgrep_scanner import SemgrepScanner
from scanners.gitleaks_scanner import GitleaksScanner
from scanners.trivy_scanner import TrivyScanner
from scanners.c_compiler_scanner import CCompilerScanner
from scanners.orchestrator import ScanOrchestrator

FIXTURES_DIR = Path(__file__).resolve().parent.parent.parent / "demo" / "security_fixtures"

def test_semgrep_scanner_detects_unsafe_c_constructs():
    scanner = SemgrepScanner()
    c_fixture = FIXTURES_DIR / "insecure_app.c"
    res = scanner.scan(str(c_fixture))
    
    assert res.is_success
    assert len(res.findings) >= 1
    # Check that strcpy buffer overflow was flagged
    rules = [f.rule_id for f in res.findings]
    assert any("strcpy" in r for r in rules)
    
    for f in res.findings:
        assert f.scanner_name == "semgrep"
        assert f.severity in ("CRITICAL", "HIGH", "MEDIUM")
        assert f.fingerprint()

def test_gitleaks_scanner_detects_and_redacts_secrets():
    scanner = GitleaksScanner()
    secret_fixture = FIXTURES_DIR / "leaked_config.py"
    res = scanner.scan(str(secret_fixture))

    assert res.is_success
    assert len(res.findings) >= 2
    # Verify that secret in evidence is redacted with asterisks
    for f in res.findings:
        assert f.scanner_name == "gitleaks"
        assert f.category == "SECRET_LEAK"
        assert "*" in f.evidence
        # Ensure full plain AWS key is not leaked unredacted
        assert "AKIAIOSFODNN7EXAMPLE" not in f.evidence

def test_trivy_scanner_detects_outdated_dependencies():
    scanner = TrivyScanner()
    req_fixture = FIXTURES_DIR / "requirements_vulnerable.txt"
    res = scanner.scan(str(req_fixture))
    if scanner.trivy_cli:
        assert res.is_success
        assert all(f.cve_id for f in res.findings)
    else:
        assert res.status == "MISSING_SCANNER"
        assert not res.findings

def test_c_compiler_scanner_flags_warnings():
    scanner = CCompilerScanner()
    c_fixture = FIXTURES_DIR / "insecure_app.c"
    res = scanner.scan(str(c_fixture))

    assert res.is_success
    assert len(res.findings) >= 1
    assert any(f.category == "COMPILER_WARNING" for f in res.findings)

def test_orchestrator_deduplication_and_aggregation():
    orchestrator = ScanOrchestrator()
    res = orchestrator.run_all(str(FIXTURES_DIR))

    assert res["status"] in ("SUCCESS", "PARTIAL")
    assert res["total_findings_deduped"] > 0
    assert res["total_findings_deduped"] <= res["total_findings_raw"]
    assert "CRITICAL" in res["severity_counts"]
    assert "HIGH" in res["severity_counts"]

def test_scanner_handles_nonexistent_path_explicitly():
    scanner = SemgrepScanner()
    res = scanner.scan("/nonexistent/invalid/path/confluence_test")
    assert not res.is_success
    assert res.status == "FAILED"
    assert "does not exist" in res.error_message
