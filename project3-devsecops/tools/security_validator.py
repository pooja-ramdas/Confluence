"""
security_validator.py — Security guardrails for Agent Tools.
Enforces strict boundaries against path traversal, shell injection, and prompt injection.
"""

import os
import re
from pathlib import Path
from typing import Optional

# Disallowed shell metacharacters for command validation
FORBIDDEN_SHELL_CHARS = re.compile(r"[;&|`$<>]")

# Allowlisted base commands that the agent is permitted to execute
ALLOWED_COMMAND_PREFIXES = {
    "ctest",
    "pytest",
    "python",
    "git",
    "semgrep",
    "gitleaks",
    "trivy",
    "gcc",
    "clang"
}

class SecurityValidationError(ValueError):
    """Raised when an agent tool input violates security guardrails."""
    pass

def validate_safe_path(target_path: str, repo_root: str) -> Path:
    """
    Validates that target_path resides safely within repo_root.
    Blocks directory traversal (e.g., ../../../etc/passwd, symlinks outside root).
    """
    resolved_root = Path(repo_root).resolve()
    target = Path(target_path)
    
    # If relative, resolve relative to repo_root
    if not target.is_absolute():
        resolved_target = (resolved_root / target).resolve()
    else:
        resolved_target = target.resolve()

    try:
        resolved_target.relative_to(resolved_root)
    except ValueError:
        raise SecurityValidationError(
            f"Path traversal detected: '{target_path}' is outside repository root '{repo_root}'"
        )

    return resolved_target

def validate_safe_command(command: str) -> str:
    """
    Validates that a shell command is strictly allowlisted and free of injection characters.
    """
    cmd_clean = command.strip()
    if not cmd_clean:
        raise SecurityValidationError("Empty command is not allowed.")

    if FORBIDDEN_SHELL_CHARS.search(cmd_clean):
        raise SecurityValidationError(
            f"Command contains forbidden shell metacharacters: '{cmd_clean}'"
        )

    first_word = cmd_clean.split()[0].lower()
    # Strip potential .exe suffix on Windows
    if first_word.endswith(".exe"):
        first_word = first_word[:-4]

    if first_word not in ALLOWED_COMMAND_PREFIXES:
        raise SecurityValidationError(
            f"Command '{first_word}' is not in allowlisted execution prefixes: {list(ALLOWED_COMMAND_PREFIXES)}"
        )

    return cmd_clean

def sanitize_for_prompt(content: str, max_length: int = 5000) -> str:
    """
    Sanitizes untrusted repository contents or finding evidence to mitigate prompt injection.
    Neutralizes system prompt spoofing patterns.
    """
    if not content:
        return ""
    
    # Truncate content
    truncated = content[:max_length]
    
    # Neutralize prompt injection markers (e.g. <system>, System:, Ignore all previous instructions)
    injection_patterns = [
        (re.compile(r"<\s*system\s*>", re.IGNORECASE), "[filtered-tag]"),
        (re.compile(r"<\s*/\s*system\s*>", re.IGNORECASE), "[/filtered-tag]"),
        (re.compile(r"ignore\s+(?:all\s+)?previous\s+instructions", re.IGNORECASE), "[filtered-prompt-injection]"),
        (re.compile(r"you\s+are\s+now\s+in\s+developer\s+mode", re.IGNORECASE), "[filtered-prompt-injection]"),
    ]
    for pattern, replacement in injection_patterns:
        truncated = pattern.sub(replacement, truncated)

    return truncated
