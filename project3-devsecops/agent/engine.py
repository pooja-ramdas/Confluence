"""
engine.py — Autonomous DevSecOps Agent Engine.
Executes the bounded tool-using investigation and remediation lifecycle:
TRIGGER -> SCAN -> NORMALIZE -> TRIAGE -> INVESTIGATE -> PLAN -> REMEDIATE -> VALIDATE -> REVIEW_PR -> AUDIT -> COMPLETED
"""

import os
import uuid
import time
from pathlib import Path
from typing import Dict, Any, List, Optional
from datetime import datetime, timezone

from shared.schemas.agent import (
    AgentRun, AgentState, AgentMode, ToolCallAudit, RemediationProposal
)
from shared.schemas.security import SecurityFinding
from shared.database.db import Database
from scanners.orchestrator import ScanOrchestrator
from tools.file_tool import FileTool
from tools.worktree_tool import WorktreeTool
from tools.test_tool import TestTool
from tools.pr_tool import PRTool
from tools.security_validator import validate_safe_path
from policies.security_policy import SecurityPolicy
from .state_machine import AgentStateMachine
from .remediation_generator import RemediationGenerator

class SecureOpsAgentEngine:
    def __init__(
        self,
        repo_root: str,
        db: Optional[Database] = None,
        mode: AgentMode = AgentMode.APPROVAL_GATED,
        max_tool_calls: int = 25,
        max_token_budget: int = 50000
    ):
        self.repo_root = str(Path(repo_root).resolve())
        self.db = db or Database()
        self.mode = mode
        self.max_tool_calls = max_tool_calls
        self.max_token_budget = max_token_budget
        
        self.policy = SecurityPolicy(mode=mode)
        self.orchestrator = ScanOrchestrator()
        self.file_tool = FileTool(self.repo_root)
        self.worktree_tool = WorktreeTool(self.repo_root)
        self.test_tool = TestTool(self.repo_root)
        self.pr_tool = PRTool(self.repo_root)
        self.remediation_gen = RemediationGenerator(self.repo_root)

    def run(self, target_rel_path: str = ".", trigger_event: str = "manual_invocation") -> AgentRun:
        """Executes the full agent lifecycle against the repository."""
        state_machine = AgentStateMachine(AgentState.TRIGGER)
        run_id = str(uuid.uuid4())
        tool_call_audits: List[ToolCallAudit] = []
        proposals: List[RemediationProposal] = []
        tool_call_count = 0
        token_usage = 0
        start_time_utc = datetime.now(timezone.utc).isoformat()

        # Initialize AgentRun schema
        agent_run = AgentRun(
            run_id=run_id,
            repository="Confluence",
            mode=self.mode,
            current_state=state_machine.current_state,
            state_history=[],
            tool_calls=[],
            proposals=[],
            started_at_utc=start_time_utc
        )
        try:
            self.db.create_agent_run(agent_run.dict())
        except Exception:
            pass

        def record_tool_call(tool_name: str, args: Dict[str, Any], result_summary: str, duration_ms: float, status: str = "SUCCESS"):
            nonlocal tool_call_count
            tool_call_count += 1
            audit = ToolCallAudit(
                tool_name=tool_name,
                arguments_redacted=args,
                result_summary=result_summary[:500],
                status=status,
                duration_ms=round(duration_ms, 2)
            )
            tool_call_audits.append(audit)
            try:
                self.db.save_tool_call_audit(run_id, audit.dict())
            except Exception:
                pass

        try:
            # 1. TRIGGER -> SCAN
            state_machine.transition_to(AgentState.SCAN, f"Triggered by {trigger_event}")
            self._update_run_state(run_id, state_machine, tool_call_count, token_usage)

            t0 = time.time()
            scan_target = str(validate_safe_path(target_rel_path, self.repo_root))
            scan_root = Path(scan_target)
            scan_prefix = scan_root.relative_to(Path(self.repo_root))
            if scan_root.is_file():
                scan_prefix = scan_prefix.parent
            scan_res = self.orchestrator.run_all(scan_target)
            t_scan = (time.time() - t0) * 1000
            record_tool_call(
                "run_all_scans",
                {"target_path": target_rel_path},
                f"Completed scans. Found {scan_res['total_findings_deduped']} issues across {len(scan_res['scanners_executed'])} scanners.",
                t_scan,
                status="SUCCESS" if scan_res["status"] != "FAILED" else "ERROR"
            )

            # 2. SCAN -> NORMALIZE
            state_machine.transition_to(AgentState.NORMALIZE, "Normalizing findings into common schema")
            self._update_run_state(run_id, state_machine, tool_call_count, token_usage)
            deduped_findings: List[SecurityFinding] = scan_res["findings"]

            # Scanner locations are relative to the scan target; store repository-relative
            # paths so investigation and patch generation resolve the same file.
            for finding in deduped_findings:
                if finding.file_path:
                    finding_path = Path(finding.file_path)
                    if finding_path.is_absolute():
                        finding_path = finding_path.resolve().relative_to(Path(self.repo_root))
                    finding.file_path = (scan_prefix / finding_path).as_posix()
            
            # Persist findings to database
            for f in deduped_findings:
                try:
                    self.db.save_security_finding(f.dict())
                except Exception:
                    pass

            agent_run.findings_count = len(deduped_findings)

            if scan_res["status"] != "SUCCESS":
                state_machine.transition_to(
                    AgentState.FAILED,
                    f"Security scan incomplete: {scan_res['status']} ({scan_res.get('scanner_errors', {})})"
                )
                agent_run.error_message = "Security scan incomplete; findings were retained but no remediation was attempted."
                agent_run.current_state = state_machine.current_state
                agent_run.state_history = state_machine.history
                agent_run.tool_calls = tool_call_audits
                agent_run.findings_count = len(deduped_findings)
                agent_run.tool_call_count = tool_call_count
                agent_run.completed_at_utc = datetime.now(timezone.utc).isoformat()
                self._update_run_state(run_id, state_machine, tool_call_count, token_usage, completed=True)
                return agent_run

            # If no findings detected, conclude successfully
            if not deduped_findings:
                state_machine.transition_to(AgentState.COMPLETED, "Scan clean. No security findings detected.")
                agent_run.completed_at_utc = datetime.now(timezone.utc).isoformat()
                self._update_run_state(run_id, state_machine, tool_call_count, token_usage)
                return agent_run

            # 3. NORMALIZE -> TRIAGE
            state_machine.transition_to(AgentState.TRIAGE, "Prioritizing findings by exploitability & severity")
            self._update_run_state(run_id, state_machine, tool_call_count, token_usage)
            
            # Sort findings by calculated triage score descending
            sorted_findings = sorted(
                deduped_findings,
                key=lambda item: self.policy.calculate_triage_score(item),
                reverse=True
            )

            # 4. TRIAGE -> INVESTIGATE
            state_machine.transition_to(AgentState.INVESTIGATE, "Investigating high-priority findings")
            self._update_run_state(run_id, state_machine, tool_call_count, token_usage)

            # In READ_ONLY mode, investigate and jump to AUDIT
            if self.mode == AgentMode.READ_ONLY:
                for finding in sorted_findings[:5]:
                    if tool_call_count >= self.max_tool_calls:
                        break
                    t0 = time.time()
                    if finding.file_path:
                        try:
                            _ = self.file_tool.read_file(finding.file_path, start_line=max(1, (finding.line_number or 1) - 5), line_count=15)
                            record_tool_call("read_file", {"file": finding.file_path}, "Investigated context lines", (time.time() - t0) * 1000)
                        except Exception:
                            pass
                state_machine.transition_to(AgentState.AUDIT, "Read-only mode investigation complete")
                state_machine.transition_to(AgentState.COMPLETED, "Audit completed in read-only mode")
                agent_run.current_state = state_machine.current_state
                agent_run.state_history = state_machine.history
                agent_run.tool_calls = tool_call_audits
                agent_run.tool_call_count = tool_call_count
                agent_run.completed_at_utc = datetime.now(timezone.utc).isoformat()
                self._update_run_state(run_id, state_machine, tool_call_count, token_usage, completed=True)
                return agent_run

            # 5. INVESTIGATE -> PLAN
            state_machine.transition_to(AgentState.PLAN, "Formulating minimal non-breaking remediation patches")
            self._update_run_state(run_id, state_machine, tool_call_count, token_usage)

            planned_actions = []
            for finding in sorted_findings:
                patch_result = self.remediation_gen.generate_patch(finding)
                if patch_result:
                    diff_patch, explanation = patch_result
                    prop = RemediationProposal(
                        finding_id=finding.finding_id,
                        target_file=finding.file_path or "unknown",
                        diff_patch=diff_patch,
                        explanation=explanation,
                        status="PENDING_APPROVAL" if self.mode == AgentMode.APPROVAL_GATED else "APPLIED",
                        risk_level="HIGH" if finding.severity in ("CRITICAL", "HIGH") else "MEDIUM",
                        requires_approval=self.policy.requires_human_approval(finding)
                    )
                    proposals.append(prop)
                    try:
                        p_dict = prop.dict()
                        p_dict["run_id"] = run_id
                        self.db.create_remediation_proposal(p_dict)
                    except Exception:
                        pass
                    planned_actions.append((finding, prop))

            # 6. PLAN -> REMEDIATE
            if self.mode == AgentMode.APPROVAL_GATED:
                # Approval records the decision; a separate authorized execution
                # path is required before any patch is applied.
                state_machine.transition_to(AgentState.AUDIT, "Proposals await explicit approval; no changes applied")
                self._update_run_state(run_id, state_machine, tool_call_count, token_usage)
                state_machine.transition_to(AgentState.COMPLETED, "Approval-gated investigation completed")
                agent_run.current_state = state_machine.current_state
                agent_run.state_history = state_machine.history
                agent_run.tool_calls = tool_call_audits
                agent_run.proposals = proposals
                agent_run.tool_call_count = tool_call_count
                agent_run.completed_at_utc = datetime.now(timezone.utc).isoformat()
                self._update_run_state(run_id, state_machine, tool_call_count, token_usage, completed=True)
                return agent_run

            # Autonomous mode still respects deterministic high-risk approval policy.
            planned_actions = [(finding, prop) for finding, prop in planned_actions if not prop.requires_approval]
            state_machine.transition_to(AgentState.REMEDIATE, f"Testing remediations in isolated worktrees ({len(planned_actions)} proposed)")
            self._update_run_state(run_id, state_machine, tool_call_count, token_usage)

            resolved_count = 0
            pr_url_created = None

            for finding, prop in planned_actions:
                if tool_call_count >= self.max_tool_calls:
                    state_machine.transition_to(AgentState.BUDGET_EXCEEDED, "Maximum tool call limit reached")
                    break

                # Create isolated worktree
                branch_name = f"remediation-{finding.finding_id[:8]}"
                t0 = time.time()
                try:
                    worktree_dir = self.worktree_tool.create_worktree(branch_name)
                    record_tool_call("create_worktree", {"branch": branch_name}, f"Created worktree at {worktree_dir}", (time.time() - t0) * 1000)
                except Exception as e:
                    record_tool_call("create_worktree", {"branch": branch_name}, str(e), (time.time() - t0) * 1000, status="ERROR")
                    continue

                # Apply patch to worktree
                t0 = time.time()
                patch_applied = self.worktree_tool.apply_patch(worktree_dir, prop.diff_patch)
                record_tool_call("apply_patch", {"target": prop.target_file}, f"Patch applied: {patch_applied}", (time.time() - t0) * 1000)

                # 7. REMEDIATE -> VALIDATE
                if patch_applied:
                    state_machine.transition_to(AgentState.VALIDATE, f"Validating patch for finding {finding.finding_id[:8]}")
                    self._update_run_state(run_id, state_machine, tool_call_count, token_usage)

                    # Rescan worktree
                    t0 = time.time()
                    rescan_res = self.test_tool.verify_remediation_rescan(worktree_dir)
                    record_tool_call("verify_remediation_rescan", {"worktree": worktree_dir}, f"Rescan completed with {rescan_res['total_findings_deduped']} findings", (time.time() - t0) * 1000)

                    # Check if target finding is resolved
                    remaining_fps = {f.fingerprint() for f in rescan_res["findings"]}
                    target_resolved = finding.fingerprint() not in remaining_fps

                    if target_resolved:
                        resolved_count += 1
                        prop.status = "VALIDATED"
                        try:
                            self.db.update_proposal_status(prop.proposal_id, "VALIDATED")
                            self.db.update_finding_status(finding.finding_id, "REMEDIATED")
                        except Exception:
                            pass

                        # 8. VALIDATE -> REVIEW_PR
                        state_machine.transition_to(AgentState.REVIEW_PR, f"Preparing PR payload for {branch_name}")
                        self._update_run_state(run_id, state_machine, tool_call_count, token_usage)

                        t0 = time.time()
                        pr_meta = self.pr_tool.prepare_remediation_branch(finding, worktree_dir)
                        record_tool_call("prepare_remediation_branch", {"branch": pr_meta["branch_name"]}, f"Prepared local branch {pr_meta['branch_name']}; PR creation was not performed", (time.time() - t0) * 1000)
                    else:
                        # Validation failed: roll back patch immediately
                        prop.status = "ROLLED_BACK"
                        self.worktree_tool.rollback(worktree_dir)
                        record_tool_call("rollback_patch", {"worktree": worktree_dir}, "Validation failed: rolled back patch", 10.0, status="BLOCKED")
                else:
                    prop.status = "FAILED"

                # Clean up isolated worktree
                self.worktree_tool.cleanup(worktree_dir)

            # 9. REVIEW_PR -> AUDIT
            if not state_machine.is_terminal:
                state_machine.transition_to(AgentState.AUDIT, "Finalizing agent audit trail")
                self._update_run_state(run_id, state_machine, tool_call_count, token_usage)

            # 10. AUDIT -> COMPLETED
            if not state_machine.is_terminal:
                state_machine.transition_to(AgentState.COMPLETED, f"Agent run finished. {resolved_count}/{len(planned_actions)} issues remediated.")

        except Exception as e:
            state_machine.transition_to(AgentState.FAILED, f"Agent failure: {str(e)}")
            agent_run.error_message = str(e)

        agent_run.current_state = state_machine.current_state
        agent_run.state_history = state_machine.history
        agent_run.tool_calls = tool_call_audits
        agent_run.proposals = proposals
        agent_run.resolved_count = resolved_count if 'resolved_count' in locals() else 0
        agent_run.tool_call_count = tool_call_count
        agent_run.token_usage = token_usage
        agent_run.completed_at_utc = datetime.now(timezone.utc).isoformat()

        self._update_run_state(run_id, state_machine, tool_call_count, token_usage, completed=True)
        return agent_run

    def _update_run_state(
        self,
        run_id: str,
        state_machine: AgentStateMachine,
        tool_call_count: int,
        token_usage: int,
        completed: bool = False
    ):
        try:
            updates = {
                "current_state": state_machine.current_state.value,
                "state_history": [t.dict() for t in state_machine.history],
                "tool_call_count": tool_call_count,
                "token_usage": token_usage
            }
            if completed:
                updates["completed_at_utc"] = datetime.now(timezone.utc).isoformat()
            self.db.update_agent_run(run_id, updates)
        except Exception:
            pass
