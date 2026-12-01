"""
test_tool.py — Test execution and remediation verification in isolated worktrees.
"""

import subprocess
import time
from pathlib import Path
from typing import Dict, Any, Optional

from .security_validator import validate_safe_command
from scanners.orchestrator import ScanOrchestrator

class TestTool:
    __test__ = False

    def __init__(self, repo_root: str):
        self.repo_root = str(Path(repo_root).resolve())

    def execute_test(self, worktree_path: str, command: str, timeout: int = 60) -> Dict[str, Any]:
        """
        Executes an allowlisted test command inside the isolated worktree.
        """
        wt = Path(worktree_path).resolve()
        if not wt.exists():
            return {
                "success": False,
                "returncode": -1,
                "error": f"Worktree path does not exist: {worktree_path}"
            }

        safe_cmd = validate_safe_command(command)
        start_time = time.time()
        try:
            proc = subprocess.run(
                safe_cmd.split(),
                cwd=str(wt),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=timeout
            )
            elapsed_ms = (time.time() - start_time) * 1000
            return {
                "success": proc.returncode == 0,
                "returncode": proc.returncode,
                "stdout": proc.stdout[-2000:],  # Tail 2000 chars
                "stderr": proc.stderr[-2000:],
                "duration_ms": round(elapsed_ms, 2)
            }
        except subprocess.TimeoutExpired:
            return {
                "success": False,
                "returncode": -1,
                "error": f"Test command timed out after {timeout} seconds",
                "duration_ms": round((time.time() - start_time) * 1000, 2)
            }
        except Exception as e:
            return {
                "success": False,
                "returncode": -1,
                "error": str(e),
                "duration_ms": round((time.time() - start_time) * 1000, 2)
            }

    def verify_remediation_rescan(self, worktree_path: str) -> Dict[str, Any]:
        """
        Rescans the worktree with all security scanners to verify that
        the target vulnerability has been resolved and no new issues were introduced.
        """
        orchestrator = ScanOrchestrator()
        result = orchestrator.run_all(worktree_path)
        return result
