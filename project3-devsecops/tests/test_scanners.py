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
from scanners.base import BaseScanner, ScanResult

FIXTURES_DIR = Path(__file__).resolve().parent.parent.parent / "demo" / "security_fixtures"

class _StatusScanner(BaseScanner):
    def __init__(self, name, status):
        super().__init__(name)
        self.status = status

    def scan(self, target_path, options=None):
        return ScanResult(self.name, self.status, [])

def test_semgrep_scanner_detects_unsafe_c_constructs():
    scanner = SemgrepScanner()
    c_fixture = FIXTURES_DIR / "insecure_app.c"
    res = scanner.scan(str(c_fixture))
    
    assert res.status in ("SUCCESS", "PARTIAL")
    assert res.execution_mode == ("cli" if scanner.cli_path else "native_fallback")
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

    assert res.status in ("SUCCESS", "PARTIAL")
    assert res.execution_mode == ("cli" if scanner.cli_path else "native_fallback")
    assert len(res.findings) >= 2
    # Verify that secret in evidence is redacted with asterisks
    for f in res.findings:
        assert f.scanner_name == "gitleaks"
        assert f.category == "SECRET_LEAK"
        assert "*" in f.evidence
        # Ensure full plain AWS key is not leaked unredacted
        assert ("AKIA1234567890" + "ABCDEF") not in f.evidence

def test_trivy_scanner_detects_outdated_dependencies():
    scanner = TrivyScanner()
    req_fixture = FIXTURES_DIR / "requirements.txt"
    res = scanner.scan(str(req_fixture))
    if scanner.trivy_cli:
        assert res.is_success
        assert res.execution_mode == "cli"
        assert len(res.findings) >= 1
        assert all(f.cve_id for f in res.findings)
    else:
        assert res.status == "MISSING_SCANNER"
        assert not res.findings

def test_c_compiler_scanner_flags_warnings():
    scanner = CCompilerScanner()
    c_fixture = FIXTURES_DIR / "insecure_app.c"
    res = scanner.scan(str(c_fixture))

    assert res.status in ("SUCCESS", "PARTIAL")
    assert res.execution_mode in ("compiler_cli", "native_fallback")
    assert len(res.findings) >= 1
    assert any(f.category == "COMPILER_WARNING" for f in res.findings)
    assert any("unbounded-buffer" in f.rule_id for f in res.findings)

def test_orchestrator_deduplication_and_aggregation():
    orchestrator = ScanOrchestrator()
    res = orchestrator.run_all(str(FIXTURES_DIR))

    assert res["status"] in ("SUCCESS", "PARTIAL")
    assert res["total_findings_deduped"] > 0
    assert res["total_findings_deduped"] <= res["total_findings_raw"]
    assert "CRITICAL" in res["severity_counts"]
    assert "HIGH" in res["severity_counts"]
    by_scanner = {name: details["findings_count"] for name, details in res["scanner_details"].items()}
    if TrivyScanner().trivy_cli:
        assert by_scanner["trivy"] > 0
    if SemgrepScanner().cli_path:
        assert by_scanner["semgrep"] > 0

def test_orchestrator_never_calls_partial_scans_clean():
    res = ScanOrchestrator([
        _StatusScanner("partial", "PARTIAL"),
        _StatusScanner("missing", "MISSING_SCANNER"),
    ]).run_all(str(FIXTURES_DIR))
    assert res["status"] == "PARTIAL"

    res = ScanOrchestrator([
        _StatusScanner("failed", "FAILED"),
        _StatusScanner("missing", "MISSING_SCANNER"),
    ]).run_all(str(FIXTURES_DIR))
    assert res["status"] == "FAILED"

def test_scanner_handles_nonexistent_path_explicitly():
    scanner = SemgrepScanner()
    res = scanner.scan("/nonexistent/invalid/path/confluence_test")
    assert not res.is_success
    assert res.status == "FAILED"
    assert "does not exist" in res.error_message

def test_native_semgrep_ast_ignores_rule_text_and_detects_actual_calls(tmp_path):
    scanner = SemgrepScanner()
    scanner.cli_path = None
    source = tmp_path / "semgrep_native_fixture.py"
    source.write_text('PATTERN = r"eval\\("\nvalue = eval(user_input)\n', encoding="utf-8")
    result = scanner.scan(str(source))
    assert result.execution_mode == "native_fallback"
    assert len(result.findings) == 1
    assert result.findings[0].rule_id == "python.security.insecure-eval"
    assert result.findings[0].line_number == 2
