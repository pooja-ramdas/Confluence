"""
worktree_tool.py — Isolated git worktree management for safe remediation and testing.
"""

import os
import shutil
import subprocess
import tempfile
import re
from pathlib import Path
from typing import Optional, Dict, Any

class WorktreeTool:
    def __init__(self, repo_root: str):
        self.repo_root = str(Path(repo_root).resolve())

    def create_worktree(self, branch_name: str, base_ref: str = "HEAD") -> str:
        """
        Creates an isolated git worktree for testing patches.
        Refuses to continue if Git cannot create an isolated worktree.
        """
        if not re.fullmatch(r"[A-Za-z0-9._/-]{1,100}", branch_name) or ".." in branch_name:
            raise ValueError("Invalid remediation branch name")
        worktree_base = Path(self.repo_root) / ".secureops-worktrees"
        worktree_base.mkdir(parents=True, exist_ok=True)
        worktree_dir = tempfile.mkdtemp(prefix="run-", dir=str(worktree_base))
        check = subprocess.run(["git", "branch", "--list", branch_name], cwd=self.repo_root,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=10)
        cmd = (["git", "worktree", "add", "--force", worktree_dir, branch_name]
               if check.returncode == 0 and check.stdout.strip()
               else ["git", "worktree", "add", "-b", branch_name, worktree_dir, base_ref])
        result = subprocess.run(cmd, cwd=self.repo_root, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, text=True, timeout=30)
        if result.returncode:
            shutil.rmtree(worktree_dir, ignore_errors=True)
            raise RuntimeError(f"Git worktree creation failed: {result.stderr.strip()}")
        return worktree_dir

    def apply_patch(self, worktree_path: str, patch_content: str) -> bool:
        """
        Applies a unified diff patch to the isolated worktree using git apply,
        or direct line replacement if unified diff is applied.
        """
        wt = Path(worktree_path).resolve()
        if not wt.exists():
            return False

        patch_file = wt / "remediation.patch"
        with open(patch_file, "w", encoding="utf-8") as f:
            f.write(patch_content)

        try:
            # Try git apply
            res = subprocess.run(
                ["git", "apply", "--ignore-whitespace", str(patch_file)],
                cwd=str(wt), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
            )
            try:
                os.unlink(patch_file)
            except OSError:
                pass
            return res.returncode == 0
        except Exception:
            try:
                os.unlink(patch_file)
            except OSError:
                pass
            return False

    def rollback(self, worktree_path: str) -> bool:
        """Rolls back all changes in the worktree."""
        wt = Path(worktree_path).resolve()
        if not wt.exists():
            return False
        try:
            res = subprocess.run(
                ["git", "reset", "--hard", "HEAD"],
                cwd=str(wt), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
            )
            subprocess.run(["git", "clean", "-fd"], cwd=str(wt), stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            return res.returncode == 0
        except Exception:
            return False

    def cleanup(self, worktree_path: str) -> None:
        """Cleans up and removes the isolated worktree."""
        wt = Path(worktree_path).resolve()
        base = (Path(self.repo_root) / ".secureops-worktrees").resolve()
        try:
            wt.relative_to(base)
        except ValueError:
            raise ValueError("Refusing to clean a path outside the SecureOps worktree directory")
        try:
            subprocess.run(
                ["git", "worktree", "remove", "--force", str(wt)],
                cwd=self.repo_root, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
            )
        except Exception:
            pass
        if wt.exists():
            shutil.rmtree(wt, ignore_errors=True)
