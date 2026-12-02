"""
gitleaks_scanner.py — Secret detection scanner.
Runs Gitleaks CLI when installed, or executes high-confidence regex pattern checks
with automated evidence redaction to prevent secret leakage in logs.
"""

import os
import re
import json
import shutil
import subprocess
import time
from pathlib import Path
from typing import List, Dict, Any, Optional
from datetime import datetime, timezone

from .base import BaseScanner, ScanResult
from shared.schemas.security import SecurityFinding

GITLEAKS_PATTERNS = [
    {
        "id": "gitleaks.rules.aws-access-key-id",
        "category": "SECRET_LEAK",
        "severity": "CRITICAL",
        "cwe": "CWE-798: Use of Hard-coded Credentials",
        "title": "AWS Access Key ID Leaked",
        "regex": r"(?:A3T[A-Z0-9]|AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{16}",
        "remediation": "Revoke the AWS access key immediately and store credentials in environment variables or AWS Secrets Manager."
    },
    {
        "id": "gitleaks.rules.generic-api-key",
        "category": "SECRET_LEAK",
        "severity": "HIGH",
        "cwe": "CWE-798: Use of Hard-coded Credentials",
        "title": "Generic Hardcoded API Secret / Key",
        "regex": r"(?i)(?:api_key|apikey|secret_key|app_secret|client_secret)\s*[:=]\s*['\"]([a-zA-Z0-9_\-]{20,})['\"]",
        "remediation": "Extract API key to environment variables or secret manager. Rotate compromised credentials."
    },
    {
        "id": "gitleaks.rules.private-key",
        "category": "SECRET_LEAK",
        "severity": "CRITICAL",
        "cwe": "CWE-312: Cleartext Storage of Sensitive Information",
        "title": "Unencrypted Private Key in Repository",
        "regex": r"-----BEGIN (?:RSA|OPENSSH|DSA|EC|PGP) PRIVATE KEY-----",
        "remediation": "Remove private key from source control immediately, rotate the key pair, and add key files to .gitignore."
    },
    {
        "id": "gitleaks.rules.github-pat",
        "category": "SECRET_LEAK",
        "severity": "CRITICAL",
        "cwe": "CWE-798: Use of Hard-coded Credentials",
        "title": "GitHub Personal Access Token Leaked",
        "regex": r"ghp_[0-9a-zA-Z]{36}|github_pat_[0-9a-zA-Z_]{82}",
        "remediation": "Revoke GitHub token immediately in GitHub settings and use GitHub Actions secrets or environment variables."
    },
    {
        "id": "gitleaks.rules.hardcoded-password",
        "category": "SECRET_LEAK",
        "severity": "HIGH",
        "cwe": "CWE-798: Use of Hard-coded Credentials",
        "title": "Hardcoded Password in Source Code",
        "regex": r"(?i)(?:password|passwd|pwd)\s*[:=]\s*['\"]([a-zA-Z0-9@#$%^&+=_\-]{8,})['\"]",
        "remediation": "Remove hardcoded password. Load dynamically from secrets manager or runtime configuration."
    }
]

# Paths and extensions to ignore for secret scanning
IGNORE_DIRS = {".git", ".venv", "venv", "node_modules", "__pycache__", ".idea", ".vscode", "build", "dist"}
IGNORE_EXTS = {".png", ".jpg", ".jpeg", ".gif", ".ico", ".pdf", ".zip", ".tar", ".gz", ".exe", ".o", ".so", ".dll", ".dylib"}

def redact_secret(text: str) -> str:
    """Masks secret substrings to prevent leaking credentials in logs."""
    if len(text) <= 6:
        return "******"
    return text[:3] + "*" * (len(text) - 6) + text[-3:]

class GitleaksScanner(BaseScanner):
    def __init__(self):
        super().__init__("gitleaks")
        self.cli_path = shutil.which("gitleaks")

    def scan(self, target_path: str, options: Optional[Dict[str, Any]] = None) -> ScanResult:
        start_time = time.time()
        cli_error = None if self.cli_path else "Gitleaks CLI is not installed; native secret patterns used."
        target = Path(target_path).resolve()
        if not target.exists():
            return ScanResult(
                scanner_name=self.name,
                status="FAILED",
                findings=[],
                duration_ms=(time.time() - start_time) * 1000,
                error_message=f"Target path does not exist: {target_path}"
            )

        # 1. Attempt Gitleaks CLI if available
        if self.cli_path:
            report_path = None
            try:
                import tempfile
                with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tmp_report:
                    report_path = tmp_report.name

                scan_target = target
                staging = None
                excludes = (options or {}).get("exclude_dirs", [])
                if target.is_dir() and excludes:
                    import tempfile
                    staging = tempfile.TemporaryDirectory(prefix="secureops-gitleaks-")
                    ignored = set(excludes) | IGNORE_DIRS
                    def ignore_dirs(directory, names):
                        rel = Path(directory).relative_to(target)
                        return [name for name in names if name in ignored or (rel / name).as_posix() in excludes]
                    import shutil as _shutil
                    for child in target.iterdir():
                        if child.name not in ignored and not child.is_symlink():
                            dest = Path(staging.name) / child.name
                            if child.is_dir():
                                _shutil.copytree(child, dest, symlinks=True, ignore=ignore_dirs)
                            elif child.is_file():
                                _shutil.copy2(child, dest)
                    scan_target = Path(staging.name)
                cmd = [
                    self.cli_path, "dir", str(scan_target),
                    "--config", str(Path(__file__).resolve().parent.parent / "rules" / "gitleaks.toml"),
                    "--report-path", report_path,
                    "--report-format", "json",
                    "--no-banner", "--exit-code", "0"
                ]
                proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=60)
                if proc.returncode != 0:
                    raise RuntimeError(f"Gitleaks exited with code {proc.returncode}: {proc.stderr[:300]}")
                
                findings = []
                if os.path.exists(report_path) and os.path.getsize(report_path) > 0:
                    with open(report_path, "r", encoding="utf-8") as f:
                        data = json.load(f)
                        for item in data:
                            secret_raw = item.get("Secret", "")
                            reported_path = Path(item.get("File", ""))
                            if reported_path.is_absolute():
                                anchor = scan_target if scan_target.is_dir() else scan_target.parent
                                reported_path = reported_path.resolve().relative_to(anchor.resolve())
                            findings.append(SecurityFinding(
                                scanner_name=self.name,
                                rule_id=item.get("RuleID", "gitleaks.secret"),
                                category="SECRET_LEAK",
                                severity="HIGH",
                                cwe_id="CWE-798: Use of Hard-coded Credentials",
                                title=f"Secret detected: {item.get('Description', item.get('RuleID', 'Secret'))}",
                                description=f"Potential secret exposed in {item.get('File')}:{item.get('StartLine')}",
                                file_path=reported_path.as_posix(),
                                line_number=item.get("StartLine"),
                                evidence=f"Matched secret: {redact_secret(secret_raw)}",
                                remediation="Revoke secret and migrate to secure environment variable store.",
                                provenance={"scanner": "gitleaks-cli", "rule": item.get("RuleID")}
                            ))
                return ScanResult(
                    scanner_name=self.name,
                    status="SUCCESS",
                    findings=findings,
                    duration_ms=(time.time() - start_time) * 1000,
                    raw_output=proc.stdout,
                    execution_mode="cli"
                )
            except Exception as e:
                cli_error = f"Gitleaks CLI failed; native secret patterns used: {e}"
            finally:
                if report_path:
                    try:
                        os.unlink(report_path)
                    except OSError:
                        pass
                if 'staging' in locals() and staging:
                    staging.cleanup()

        # 2. Native Pattern Scanner Fallback
        findings: List[SecurityFinding] = []
        files_to_scan = []
        if target.is_file():
            files_to_scan.append(target)
        else:
            for root, dirs, files in os.walk(target):
                ignored = IGNORE_DIRS | set((options or {}).get("exclude_dirs", []))
                dirs[:] = [d for d in dirs if d not in ignored and d != ".cache"]
                for file in files:
                    p = Path(root) / file
                    if not p.is_symlink() and p.suffix.lower() not in IGNORE_EXTS:
                        files_to_scan.append(p)

        for filepath in files_to_scan:
            try:
                # Avoid reading huge files (> 5MB)
                if filepath.stat().st_size > 5 * 1024 * 1024:
                    continue
                with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
                    for line_idx, line in enumerate(f, start=1):
                        for pattern in GITLEAKS_PATTERNS:
                            m = re.search(pattern["regex"], line)
                            if m:
                                matched_str = m.group(0)
                                findings.append(SecurityFinding(
                                    scanner_name=self.name,
                                    rule_id=pattern["id"],
                                    category=pattern["category"],
                                    severity=pattern["severity"],
                                    cwe_id=pattern["cwe"],
                                    title=pattern["title"],
                                    description=f"Secret detected matching pattern {pattern['id']} in {filepath.name}:{line_idx}",
                                    file_path=str(filepath.relative_to(target)) if target.is_dir() else str(filepath.name),
                                    line_number=line_idx,
                                    evidence=f"Line {line_idx}: {line[:m.start()].strip()} {redact_secret(matched_str)}",
                                    remediation=pattern["remediation"],
                                    provenance={"scanner": "gitleaks-native", "rule": pattern["id"]}
                                ))
            except Exception:
                continue

        return ScanResult(
            scanner_name=self.name,
            status="SUCCESS" if self.cli_path and not cli_error else "PARTIAL",
            findings=findings,
            duration_ms=(time.time() - start_time) * 1000,
            error_message=cli_error,
            execution_mode="native_fallback"
        )
