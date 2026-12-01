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
