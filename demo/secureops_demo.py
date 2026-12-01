"""
secureops_demo.py — End-to-End demonstration of Confluence SecureOps Autonomous Agent.
Executes security scanning, triage, patch synthesis, isolated worktree remediation,
and PR bundle generation against controlled security fixtures.
"""

import sys
import os
import json
from pathlib import Path

# Ensure workspace root and packages are on sys.path
REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))
sys.path.insert(0, str(REPO_ROOT / "project3-devsecops"))

from shared.database.db import DatabaseManager
from shared.schemas.agent import AgentMode
from scanners.orchestrator import ScanOrchestrator
from agent.engine import SecureOpsAgentEngine

def print_header(title: str):
    print("\n" + "=" * 70)
    print(f"  [SecureOps] {title}")
    print("=" * 70)

def run_demo():
    print_header("Confluence SecureOps Autonomous Agent Demo")
    fixtures_dir = REPO_ROOT / "demo" / "security_fixtures"
    rel_fixtures = "demo/security_fixtures"

    print(f"[*] Target Directory: {fixtures_dir}")
    print(f"[*] Repository Root:   {REPO_ROOT}")

    # Step 1: Execute Multi-Scanner Orchestrator
    print_header("Step 1: Multi-Scanner Audit (Semgrep, Gitleaks, Trivy, C Compiler)")
    orchestrator = ScanOrchestrator()
    scan_result = orchestrator.run_all(str(fixtures_dir))

    print(f"[+] Scan Status:             {scan_result['status']}")
    for scanner_name, scanner_status in scan_result["scanner_statuses"].items():
        error = scan_result.get("scanner_errors", {}).get(scanner_name)
        print(f"    - {scanner_name}: {scanner_status}" + (f" ({error})" if error else ""))
    print(f"[+] Total Raw Findings:      {scan_result['total_findings_raw']}")
    print(f"[+] Deduplicated Findings:   {scan_result['total_findings_deduped']}")
    print(f"[+] Execution Duration:      {scan_result['duration_ms']} ms")
    print("\nSeverity Breakdown:")
    for sev, count in scan_result["severity_counts"].items():
        print(f"    - {sev:8s}: {count}")

    print("\nDetected Security Findings:")
    for idx, finding in enumerate(scan_result["findings"], 1):
        print(f"  {idx}. [{finding.severity}] {finding.title}")
        print(f"     Scanner:  {finding.scanner_name} (Rule: {finding.rule_id})")
        print(f"     Location: {finding.file_path}:{finding.line_number or 'N/A'}")
        print(f"     Evidence: {finding.evidence[:90]}...")
        print(f"     Remedy:   {finding.remediation}")
        print()

    # Step 2: Autonomous Agent Remediation Lifecycle
    print_header("Step 2: Autonomous Agent Remediation in Isolated Worktree")
    db = DatabaseManager(REPO_ROOT / "demo" / "secureops_demo.db")
    engine = SecureOpsAgentEngine(
        repo_root=str(REPO_ROOT),
        db=db,
        mode=AgentMode.APPROVAL_GATED
    )

    print("[*] Launching SecureOpsAgentEngine in APPROVAL_GATED mode...")
    run_output = engine.run(target_rel_path=rel_fixtures, trigger_event="demo_execution")

    print(f"[+] Agent Run ID:         {run_output.run_id}")
    print(f"[+] Final State:          {run_output.current_state}")
    print(f"[+] Findings Triaged:     {run_output.findings_count}")
    print(f"[+] Remediations Planned: {len(run_output.proposals)}")
    print(f"[+] Issues Resolved:      {run_output.resolved_count}")
    print(f"[+] Total Tool Calls:     {run_output.tool_call_count}")

    print("\nLifecycle State Transitions:")
    for t in run_output.state_history:
        print(f"    {t.from_state:12s} -> {t.to_state:12s} | {t.reason}")

    print_header("Step 3: Generated Remediation Proposals & Diff Patches")
    for idx, prop in enumerate(run_output.proposals, 1):
        print(f"Proposal {idx}: Target: {prop.target_file} (Status: {prop.status})")
        print(f"Explanation: {prop.explanation}")
        print("Unified Diff Patch:")
        print("-" * 50)
        print(prop.diff_patch.strip() if prop.diff_patch else "(No diff)")
        print("-" * 50)
        print()

    print_header("Step 4: Pull Request Metadata & Governance Policy")
    if run_output.pr_url:
        print(f"[+] Prepared Branch & PR URL: {run_output.pr_url}")
    print("[+] Governance Status: Auto-merge to main BLOCKED by policy. Human approval required.")

    if run_output.current_state.value == "COMPLETED":
        print_header("SecureOps Demo Completed")
    else:
        print_header("SecureOps Demo Incomplete — Scanner availability blocked remediation")

if __name__ == "__main__":
    run_demo()
