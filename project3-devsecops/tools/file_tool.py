"""
file_tool.py — Allowlisted repository inspection and bounded modification tools.
"""

import os
import subprocess
from pathlib import Path
from typing import Dict, Any, Optional, List

from .security_validator import validate_safe_path, SecurityValidationError

class FileTool:
    def __init__(self, repo_root: str):
        self.repo_root = str(Path(repo_root).resolve())

    def read_file(self, relative_path: str, start_line: int = 1, line_count: int = 200) -> str:
        """Safely reads a line range from a repository file."""
        safe_path = validate_safe_path(relative_path, self.repo_root)
        if not safe_path.exists() or not safe_path.is_file():
            raise FileNotFoundError(f"File not found: {relative_path}")

        lines = []
        with open(safe_path, "r", encoding="utf-8", errors="replace") as f:
            for idx, line in enumerate(f, start=1):
                if idx >= start_line and idx < start_line + line_count:
                    lines.append(f"{idx:4d} | {line}")
                elif idx >= start_line + line_count:
                    break
        return "".join(lines)

    def write_file(self, relative_path: str, content: str) -> None:
        """Safely writes content to a file inside the repository."""
        safe_path = validate_safe_path(relative_path, self.repo_root)
        safe_path.parent.mkdir(parents=True, exist_ok=True)
        with open(safe_path, "w", encoding="utf-8") as f:
            f.write(content)

    def get_git_diff(self, file_path: Optional[str] = None) -> str:
        """Inspects git diff in the repository."""
        cmd = ["git", "diff"]
        if file_path:
            safe_path = validate_safe_path(file_path, self.repo_root)
            cmd.append(str(safe_path.relative_to(self.repo_root)))

        proc = subprocess.run(cmd, cwd=self.repo_root, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        return proc.stdout

    def lookup_manifests(self) -> Dict[str, str]:
        """Finds package manifests and build files across the repository."""
        manifests = {}
        for root, _, files in os.walk(self.repo_root):
            if any(p in root for p in [".git", ".venv", "venv", "node_modules", "build"]):
                continue
            for f in files:
                if f in ("requirements.txt", "pyproject.toml", "CMakeLists.txt", "package.json"):
                    full_p = Path(root) / f
                    rel_p = str(full_p.relative_to(self.repo_root))
                    try:
                        with open(full_p, "r", encoding="utf-8", errors="ignore") as fh:
                            manifests[rel_p] = fh.read(4096)  # Read header / first 4KB
                    except Exception:
                        pass
        return manifests
