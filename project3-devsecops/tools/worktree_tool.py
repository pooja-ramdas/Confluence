"""
worktree_tool.py — Isolated git worktree management for safe remediation and testing.
"""

import os
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Optional, Dict, Any

class WorktreeTool:
    def __init__(self, repo_root: str):
        self.repo_root = str(Path(repo_root).resolve())

    def create_worktree(self, branch_name: str, base_ref: str = "HEAD") -> str:
        """
        Creates an isolated git worktree for testing patches.
        Falls back to a temporary clone or copy if git worktree fails.
        """
        worktree_dir = tempfile.mkdtemp(prefix=f"confluence-worktree-{branch_name}-")
        
        # Try native git worktree
        try:
            # Check if branch exists
            check_b = subprocess.run(
                ["git", "branch", "--list", branch_name],
                cwd=self.repo_root, stdout=subprocess.PIPE, text=True
            )
            if check_b.stdout.strip():
                # Branch already exists, use it
                cmd = ["git", "worktree", "add", "--force", worktree_dir, branch_name]
            else:
                cmd = ["git", "worktree", "add", "-b", branch_name, worktree_dir, base_ref]
            
            res = subprocess.run(cmd, cwd=self.repo_root, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            if res.returncode == 0:
                return worktree_dir
        except Exception:
            pass

        # Fallback: Copy repository files to worktree_dir (excluding .git/objects if large)
        try:
            shutil.rmtree(worktree_dir, ignore_errors=True)
            # Create a shallow directory copy of source files
            def ignore_func(dir_path, names):
                ignored = {".git", ".venv", "venv", "node_modules", "build", "dist"}
                return [n for n in names if n in ignored]

            shutil.copytree(self.repo_root, worktree_dir, ignore=ignore_func)
            return worktree_dir
        except Exception as e:
            raise RuntimeError(f"Failed to create isolated worktree: {e}")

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
        try:
            subprocess.run(
                ["git", "worktree", "remove", "--force", str(wt)],
                cwd=self.repo_root, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
            )
        except Exception:
            pass
        if wt.exists():
            shutil.rmtree(wt, ignore_errors=True)
