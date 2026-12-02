"""Apply one explicitly approved proposal in an isolated, validated Git worktree."""
from pathlib import Path

from shared.schemas.security import SecurityFinding
from scanners.orchestrator import ScanOrchestrator
from tools.security_validator import validate_safe_path
from tools.worktree_tool import WorktreeTool
from tools.test_tool import TestTool
from tools.pr_tool import PRTool


class ProposalExecutionError(RuntimeError):
    pass


def apply_approved_proposal(repo_root, db, proposal_id):
    proposals = db.get_remediation_proposals(status="APPROVED", limit=1000)
    proposal = next((p for p in proposals if p["proposal_id"] == proposal_id), None)
    if not proposal:
        existing = db.get_remediation_proposals(limit=1000)
        if any(p["proposal_id"] == proposal_id for p in existing):
            raise PermissionError("Proposal must be explicitly approved before application")
        raise LookupError("Proposal not found")
    if not db.claim_approved_proposal(proposal_id):
        raise PermissionError("Proposal is no longer in the approved state")
    target = validate_safe_path(proposal["target_file"], repo_root)
    finding_data = db.get_security_finding_by_id(proposal["finding_id"])
    if not finding_data:
        raise LookupError("Proposal finding is no longer available")
    finding = SecurityFinding(**finding_data)
    target_relative = str(target.relative_to(Path(repo_root).resolve()))
    baseline = ScanOrchestrator().run_all(str(target))
    if baseline["status"] != "SUCCESS":
        db.update_proposal_status(proposal_id, "ROLLED_BACK")
        raise ProposalExecutionError("Baseline target scan incomplete: {}".format(baseline["scanner_statuses"]))
    target_prefix = Path(target_relative).parent
    for item in baseline["findings"]:
        item.file_path = (target_prefix / (item.file_path or "")).as_posix()
    db.save_tool_call_audit(proposal["run_id"], {
        "tool_name": "baseline_scan_changed_file", "arguments_redacted": {"file": target_relative},
        "result_summary": "Complete baseline scan: {} findings".format(len(baseline["findings"])),
        "status": "SUCCESS",
    })
    worktrees = WorktreeTool(repo_root)
    branch = "remediation/" + proposal_id.replace("-", "")[:12]
    worktree = None
    try:
        worktree = worktrees.create_worktree(branch)
        db.save_tool_call_audit(proposal["run_id"], {
            "tool_name": "create_isolated_worktree", "arguments_redacted": {"branch": branch},
            "result_summary": "Created isolated remediation worktree", "status": "SUCCESS",
        })
        validate_safe_path(str(target.relative_to(Path(repo_root).resolve())), worktree)
        if not worktrees.apply_patch(worktree, proposal["diff_patch"]):
            raise ProposalExecutionError("Approved patch did not apply cleanly")
        relative_target = str(target.relative_to(Path(repo_root).resolve()))
        if target.suffix == ".c":
            command = "gcc -fsyntax-only -Wall -Wextra -Wformat=2 -Wformat-security " + relative_target
        elif target.suffix == ".py":
            command = "python -m py_compile " + relative_target
        elif target.name in ("requirements.txt", "pyproject.toml", "package.json"):
            command = "python -m pip install --dry-run --no-deps -r " + relative_target if target.name == "requirements.txt" else "python -m pytest -q"
        else:
            command = "python -m pytest -q"
        tests = TestTool(repo_root).execute_test(worktree, command, timeout=180)
        db.save_tool_call_audit(proposal["run_id"], {
            "tool_name": "validate_remediation_test", "arguments_redacted": {"command": command},
            "result_summary": "Targeted test {} (exit {})".format("passed" if tests["success"] else "failed", tests.get("returncode")),
            "status": "SUCCESS" if tests["success"] else "ERROR",
        })
        if not tests["success"]:
            raise ProposalExecutionError("Validation tests failed: {}".format(tests.get("stderr", tests.get("error", "unknown failure"))[-800:]))
        options = {"exclude_dirs": [".cache", "demo/security_fixtures", ".git", "build", "node_modules", ".venv", "security-reports"]}
        scan_target = Path(worktree) / relative_target
        scan = ScanOrchestrator().run_all(str(scan_target), options=options)
        if scan["status"] != "SUCCESS":
            raise ProposalExecutionError("Validation scan incomplete: {}".format(scan["scanner_statuses"]))
        prefix = Path(relative_target).parent
        for item in scan["findings"]:
            item.file_path = (prefix / (item.file_path or "")).as_posix()
        db.save_tool_call_audit(proposal["run_id"], {
            "tool_name": "rescan_changed_file", "arguments_redacted": {"file": relative_target},
            "result_summary": "Complete rescan: {} findings".format(scan["total_findings_deduped"]),
            "status": "SUCCESS",
        })
        fingerprints = {item.fingerprint() for item in scan["findings"]}
        if finding.fingerprint() in fingerprints:
            raise ProposalExecutionError("Target finding remains after remediation")
        before = db.get_security_findings(limit=5000)
        prior_high = {
            SecurityFinding(**item).fingerprint() for item in before
            if item.get("severity") in ("HIGH", "CRITICAL")
        }
        introduced = [item for item in scan["findings"] if item.severity in ("HIGH", "CRITICAL") and item.fingerprint() not in prior_high]
        if introduced:
            summary = ["{}:{}:{}".format(item.scanner_name, item.rule_id, item.file_path) for item in introduced]
            raise ProposalExecutionError("Validation introduced high-severity findings: {}".format(", ".join(summary)))
        commit = PRTool(repo_root).prepare_remediation_branch(finding, worktree)
        db.update_proposal_status(proposal_id, "VALIDATED")
        db.update_finding_status(finding.finding_id, "REMEDIATED")
        db.save_tool_call_audit(proposal["run_id"], {
            "tool_name": "apply_approved_proposal", "arguments_redacted": {"proposal_id": proposal_id},
            "result_summary": "Validated local branch {}; commit {}. No merge performed.".format(commit["branch_name"], commit["commit_sha"]),
            "status": "SUCCESS",
        })
        return {"status": "VALIDATED", "branch": commit["branch_name"], "commit_sha": commit["commit_sha"],
                "pull_request_url": None, "auto_merged": False,
                "findings_before": len(baseline["findings"]), "findings_after": len(scan["findings"])}
    except Exception as exc:
        if worktree:
            worktrees.rollback(worktree)
        db.update_proposal_status(proposal_id, "ROLLED_BACK")
        db.save_tool_call_audit(proposal["run_id"], {
            "tool_name": "apply_approved_proposal", "arguments_redacted": {"proposal_id": proposal_id},
            "result_summary": "Proposal validation failed ({}); worktree rolled back.".format(type(exc).__name__),
            "status": "BLOCKED",
        })
        raise
    finally:
        if worktree:
            worktrees.cleanup(worktree)
