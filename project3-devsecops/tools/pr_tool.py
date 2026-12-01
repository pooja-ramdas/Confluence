"""
pr_tool.py — Pull Request generation and branch preparation for verified remediations.
Prepares branch remediation/<finding-id> and PR payload without auto-merging.
"""

import subprocess
from pathlib import Path
from typing import Dict, Any, List, Optional
from shared.schemas.security import SecurityFinding

class PRTool:
    def __init__(self, repo_root: str):
        self.repo_root = str(Path(repo_root).resolve())

    def prepare_remediation_branch(
        self,
        finding: SecurityFinding,
        worktree_path: str,
        commit_message: Optional[str] = None
    ) -> Dict[str, Any]:
        """
        Commits changes in the worktree to a remediation branch: remediation/<finding_id[:8]>
        and generates comprehensive PR metadata.
        """
        branch_name = f"remediation/{finding.finding_id[:8]}"
        wt = Path(worktree_path).resolve()

        if not commit_message:
            commit_message = f"fix(security): remediate {finding.rule_id} in {finding.file_path}\n\nAutomated fix for {finding.title} ({finding.cve_id or finding.cwe_id or 'Security Issue'})."

        # Commit changes in worktree
        try:
            subprocess.run(["git", "add", "."], cwd=str(wt), check=True)
            res = subprocess.run(
                ["git", "commit", "-m", commit_message],
                cwd=str(wt), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
            )
            if res.returncode != 0:
                raise RuntimeError(res.stderr.strip() or "git commit failed")
            commit_sha = ""
            rev_proc = subprocess.run(
                ["git", "rev-parse", "HEAD"],
                cwd=str(wt), stdout=subprocess.PIPE, text=True
            )
            if rev_proc.returncode == 0:
                commit_sha = rev_proc.stdout.strip()
            if not commit_sha:
                raise RuntimeError("Could not read remediation commit SHA")
        except Exception as e:
            raise RuntimeError(f"Could not prepare remediation commit: {e}") from e

        # Generate PR description markdown
        pr_title = f"[SecureOps] Fix: {finding.title} in {finding.file_path}"
        pr_body = f"""## 🛡️ Autonomous SecureOps Remediation

### Finding Details
- **Finding ID**: `{finding.finding_id}`
- **Scanner**: `{finding.scanner_name}`
- **Rule**: `{finding.rule_id}`
- **Severity**: **{finding.severity}**
- **CWE / CVE**: {finding.cwe_id or finding.cve_id or 'N/A'}
- **Target File**: `{finding.file_path}` (Line: {finding.line_number or 'N/A'})

### Vulnerability Summary
{finding.description}

### Remediation Applied
{finding.remediation}

### Validation Results
- [ ] Syntax & linting
- [ ] Automated tests
- [ ] Security rescan

> *Notice: This pull request was prepared by Confluence SecureOps Agent. Autonomous merge to main is disallowed by policy; human review and approval is required.*
"""

        return {
            "branch_name": branch_name,
            "commit_sha": commit_sha,
            "pr_title": pr_title,
            "pr_body": pr_body,
            "auto_merged": False,
            "requires_review": True
        }
