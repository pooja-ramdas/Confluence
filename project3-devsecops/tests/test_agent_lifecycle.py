"""
test_agent_lifecycle.py — Tests for the autonomous DevSecOps agent state machine, policies, and lifecycle.
"""

import pytest
import uuid
from pathlib import Path
from shared.database.db import DatabaseManager
from shared.schemas.agent import AgentState, AgentMode
from agent.state_machine import AgentStateMachine
from agent.engine import SecureOpsAgentEngine
from policies.security_policy import SecurityPolicy

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
TEST_DB_PATH = REPO_ROOT / "demo" / "test_lifecycle.db"

def test_state_machine_legal_and_illegal_transitions():
    sm = AgentStateMachine(AgentState.TRIGGER)
    assert sm.current_state == AgentState.TRIGGER

    # Legal transition
    assert sm.transition_to(AgentState.SCAN, "Running scanners")
    assert sm.current_state == AgentState.SCAN
    assert sm.transition_to(AgentState.NORMALIZE, "Normalizing results")
    assert sm.current_state == AgentState.NORMALIZE

    # Illegal transition: NORMALIZE cannot jump directly to VALIDATE
    with pytest.raises(ValueError, match="Illegal state transition"):
        sm.transition_to(AgentState.VALIDATE, "Invalid jump")

def test_security_policy_triage_scoring_and_approval():
    policy = SecurityPolicy(mode=AgentMode.APPROVAL_GATED)
    from shared.schemas.security import SecurityFinding

    f_critical = SecurityFinding(
        scanner_name="gitleaks",
        rule_id="aws-leak",
        category="SECRET_LEAK",
        severity="CRITICAL",
        title="AWS Key Leaked",
        description="Leaked key"
    )
    assert policy.requires_human_approval(f_critical)
    score_critical = policy.calculate_triage_score(f_critical)
    assert score_critical >= 80.0

    f_low = SecurityFinding(
        scanner_name="compiler",
        rule_id="unused-var",
        category="COMPILER_WARNING",
        severity="LOW",
        title="Unused variable",
        description="Unused"
    )
    score_low = policy.calculate_triage_score(f_low)
    assert score_critical > score_low

def test_engine_read_only_mode():
    db = DatabaseManager(TEST_DB_PATH)
    engine = SecureOpsAgentEngine(
        repo_root=str(REPO_ROOT),
        db=db,
        mode=AgentMode.READ_ONLY
    )
    run_res = engine.run(target_rel_path="demo/security_fixtures", trigger_event="test_readonly")
    assert run_res.mode == AgentMode.READ_ONLY
    assert run_res.current_state == AgentState.FAILED  # Trivy is absent; partial results are never called clean.
    assert "incomplete" in run_res.error_message
    assert run_res.findings_count > 0
    assert run_res.current_state == AgentState.FAILED  # No remediation after an incomplete scan.
    # In READ_ONLY mode, no proposals should be applied
    assert all(p.status != "APPLIED" for p in run_res.proposals)


def test_clean_scan_completes_after_auditing_and_records_repository_sha(monkeypatch, tmp_path):
    from shared.database.db import Database

    db = Database(str(tmp_path / "clean-run.db"))
    engine = SecureOpsAgentEngine(str(REPO_ROOT), db=db, mode=AgentMode.READ_ONLY)
    scanner_names = ("semgrep", "gitleaks", "trivy", "c_compiler")
    monkeypatch.setattr(engine.orchestrator, "run_all", lambda *_args, **_kwargs: {
        "status": "SUCCESS",
        "scanner_errors": {},
        "scanner_details": {
            name: {"findings_count": 0, "execution_mode": "test", "status": "SUCCESS", "duration_ms": 1}
            for name in scanner_names
        },
        "findings": [],
    })

    result = engine.run()

    assert result.current_state == AgentState.COMPLETED
    assert [transition.to_state for transition in result.state_history][-3:] == ["TRIAGE", "AUDIT", "COMPLETED"]
    assert result.repository == REPO_ROOT.name
    assert len(result.commit_sha) in (40, 64)

def test_engine_approval_gated_mode_and_proposals():
    db = DatabaseManager(TEST_DB_PATH)
    engine = SecureOpsAgentEngine(
        repo_root=str(REPO_ROOT),
        db=db,
        mode=AgentMode.APPROVAL_GATED,
        max_tool_calls=15
    )
    run_res = engine.run(target_rel_path="demo/security_fixtures", trigger_event="test_approval_gated")
    assert run_res.mode == AgentMode.APPROVAL_GATED
    assert run_res.findings_count > 0
    assert len(run_res.state_history) >= 3
    assert len(run_res.tool_calls) > 0

def test_security_llm_invalid_output_uses_explicit_fallback(monkeypatch):
    from shared.ai.llm_adapter import LLMAdapter
    adapter = LLMAdapter()
    adapter.provider = "openai"
    adapter.openai_key = "unit-test-only"
    monkeypatch.setattr(adapter, "_call_openai", lambda *_: {"likely_cause": "unsupported", "evidence_refs": []})
    result = adapter.investigate_security_finding({
        "scanner_name": "semgrep", "rule_id": "c.rule", "file_path": "src/app.c", "line_number": 7,
        "title": "Unsafe copy", "description": "Bounded test finding", "evidence": "strcpy(dst, src)",
    }, "line 7: strcpy(dst, src)")
    assert result["mode"] == "rule_based_fallback"
    assert result["evidence_refs"][0]["file"] == "src/app.c"

def test_remediation_generator_uses_scanner_fixed_version_and_imports_os(tmp_path):
    from agent.remediation_generator import RemediationGenerator
    from shared.schemas.security import SecurityFinding
    requirements = tmp_path / "requirements.txt"
    requirements.write_text("jinja2==3.0.0\njinja2==3.0.0\n", encoding="utf-8")
    dependency = SecurityFinding(
        scanner_name="trivy", rule_id="CVE-2024-0000", category="DEPENDENCY_VULNERABILITY",
        severity="HIGH", title="Vulnerable dependency", description="Test fixture", file_path="requirements.txt",
        line_number=2, remediation="Upgrade jinja2 to version 3.1.2 or later.", cve_id="CVE-2024-0000",
    )
    generated = RemediationGenerator(str(tmp_path)).generate_patch(dependency)
    assert generated and "-jinja2==3.0.0\n+jinja2>=3.1.2" in generated[0]
    secret_file = tmp_path / "settings.py"
    synthetic_value = "not-a-real-secret-" + "value"
    secret_file.write_text('API_KEY = "{}"\n'.format(synthetic_value), encoding="utf-8")
    secret = SecurityFinding(
        scanner_name="gitleaks", rule_id="generic.secret", category="SECRET_LEAK", severity="HIGH",
        title="Synthetic credential", description="Test fixture", file_path="settings.py", line_number=1,
    )
    secret_patch = RemediationGenerator(str(tmp_path)).generate_patch(secret)
    assert secret_patch and "+import os" in secret_patch[0] and "os.getenv(\"API_KEY\"" in secret_patch[0]
