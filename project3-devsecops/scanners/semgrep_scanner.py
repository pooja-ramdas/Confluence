"""
semgrep_scanner.py — Static Application Security Testing (SAST) Scanner.
Runs Semgrep CLI when installed, or executes native pattern/AST rules for C and Python.
"""

import os
import re
import json
import ast
import shutil
import subprocess
import time
from pathlib import Path
from typing import List, Dict, Any, Optional
from datetime import datetime, timezone

from .base import BaseScanner, ScanResult
from shared.schemas.security import SecurityFinding

# Built-in Semgrep equivalent pattern rules for C and Python
SEMGREP_NATIVE_RULES = [
    {
        "id": "c.security.insecure-strcpy",
        "scanner": "semgrep",
        "category": "CODE_VULNERABILITY",
        "severity": "HIGH",
        "cwe": "CWE-120: Buffer Copy without Checking Size of Input",
        "title": "Use of inherently unsafe strcpy() without bounds checking",
        "pattern": r"\bstrcpy\s*\(\s*([a-zA-Z0-9_]+)\s*,\s*([a-zA-Z_][a-zA-Z0-9_]*)\s*\)",
        "file_exts": [".c", ".h", ".cpp"],
        "remediation": "Replace strcpy() with strncpy() or snprintf() specifying maximum destination buffer size."
    },
    {
        "id": "c.security.insecure-gets",
        "scanner": "semgrep",
        "category": "CODE_VULNERABILITY",
        "severity": "CRITICAL",
        "cwe": "CWE-242: Use of Inherently Dangerous Function",
        "title": "Use of inherently dangerous function gets()",
        "pattern": r"\bgets\s*\(",
        "file_exts": [".c", ".h"],
        "remediation": "Replace gets() with fgets() reading up to sizeof(buffer) bytes."
    },
    {
        "id": "c.security.format-string-injection",
        "scanner": "semgrep",
        "category": "CODE_VULNERABILITY",
        "severity": "HIGH",
        "cwe": "CWE-134: Use of Externally-Controlled Format String",
        "title": "Format string non-literal argument",
        "pattern": r"\bprintf\s*\(\s*([a-zA-Z0-9_]+)\s*\);",
        "file_exts": [".c", ".h"],
        "remediation": "Use printf(\"%s\", arg) instead of passing dynamic variable directly as format string."
    },
    {
        "id": "python.security.shell-injection-os-system",
        "scanner": "semgrep",
        "category": "CODE_VULNERABILITY",
        "severity": "HIGH",
        "cwe": "CWE-78: Improper Neutralization of Special Elements used in an OS Command",
        "title": "Direct shell execution with os.system",
        "pattern": r"\bos\.system\s*\(",
        "file_exts": [".py"],
        "remediation": "Use subprocess.run(..., shell=False) with parameterized arguments list."
    },
    {
        "id": "python.security.insecure-eval",
        "scanner": "semgrep",
        "category": "CODE_VULNERABILITY",
        "severity": "CRITICAL",
        "cwe": "CWE-95: Improper Neutralization of Directives in Dynamically Evaluated Code",
        "title": "Arbitrary code execution via eval()",
        "pattern": r"\beval\s*\(",
        "file_exts": [".py"],
        "remediation": "Avoid eval(); use ast.literal_eval() or explicit parser mapping."
    }
]

class SemgrepScanner(BaseScanner):
    def __init__(self):
        super().__init__("semgrep")
        self.cli_path = shutil.which("semgrep")

    def scan(self, target_path: str, options: Optional[Dict[str, Any]] = None) -> ScanResult:
        start_time = time.time()
        cli_error = None if self.cli_path else "Semgrep CLI is not installed; native pattern rules used."
        target = Path(target_path).resolve()
        if not target.exists():
            return ScanResult(
                scanner_name=self.name,
                status="FAILED",
                findings=[],
                duration_ms=(time.time() - start_time) * 1000,
                error_message=f"Target path does not exist: {target_path}"
            )

        # 1. Try Semgrep CLI if available
        if self.cli_path:
            try:
                rules_path = Path(__file__).resolve().parent.parent / "rules" / "semgrep-security.yml"
                cmd = [self.cli_path, "scan", "--config", str(rules_path), "--json", "--quiet"]
                for excluded in (options or {}).get("exclude_dirs", [".cache"]):
                    cmd.extend(["--exclude", excluded])
                cmd.append(str(target))
                proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=180)
                if proc.returncode in (0, 1):  # 1 can mean findings detected
                    data = json.loads(proc.stdout)
                    findings = self._parse_cli_output(data, target)
                    return ScanResult(
                        scanner_name=self.name,
                        status="SUCCESS",
                        findings=findings,
                        duration_ms=(time.time() - start_time) * 1000,
                        raw_output=proc.stdout[:2000]
                    )
                cli_error = f"Semgrep exited unsuccessfully with code {proc.returncode}: {proc.stderr[:300]}"
            except Exception as e:
                cli_error = f"Semgrep CLI failed; native pattern rules used: {e}"

        # 2. Native Pattern/AST Rule Scanning
        try:
            findings = self._scan_native_rules(target, options)
            return ScanResult(
                scanner_name=self.name,
                status="SUCCESS" if self.cli_path and not cli_error else "PARTIAL",
                findings=findings,
                duration_ms=(time.time() - start_time) * 1000,
                error_message=cli_error,
                execution_mode="native_fallback"
            )
        except Exception as e:
            return ScanResult(
                scanner_name=self.name,
                status="FAILED",
                findings=[],
                duration_ms=(time.time() - start_time) * 1000,
                error_message=f"Native SAST scan failed: {e}"
            )

    def _parse_cli_output(self, data: Dict[str, Any], base_dir: Path) -> List[SecurityFinding]:
        findings = []
        for res in data.get("results", []):
            result_path = Path(res.get("path", ""))
            if result_path.is_absolute():
                anchor = base_dir if base_dir.is_dir() else base_dir.parent
                result_path = result_path.relative_to(anchor)
            rel_file = result_path.as_posix()
            severity = res.get("extra", {}).get("severity", "MEDIUM").upper()
            severity = {"ERROR": "HIGH", "WARNING": "MEDIUM", "INFO": "LOW"}.get(severity, severity)
            metadata = res.get("extra", {}).get("metadata", {})
            findings.append(SecurityFinding(
                scanner_name=self.name,
                rule_id=res.get("check_id", "semgrep.rule"),
                category="CODE_VULNERABILITY",
                severity=severity,
                title=res.get("extra", {}).get("message", "Semgrep finding").splitlines()[0],
                description=res.get("extra", {}).get("message", ""),
                file_path=rel_file,
                line_number=res.get("start", {}).get("line"),
                evidence=res.get("extra", {}).get("lines", ""),
                remediation=res.get("extra", {}).get("metadata", {}).get("remediation"),
                cwe_id=str(metadata.get("cwe", "")) or None,
                provenance={"scanner": "semgrep-cli", "config": "project3-devsecops/rules/semgrep-security.yml"}
            ))
        return findings

    def _scan_native_rules(self, target: Path, options: Optional[Dict[str, Any]] = None) -> List[SecurityFinding]:
        findings = []
        files_to_scan = []
        if target.is_file():
            files_to_scan = [target]
        else:
            for root, dirs, files in os.walk(target):
                # Skip build, venv, git, node_modules
                excludes = set((options or {}).get("exclude_dirs", []))
                relative_root = Path(root).relative_to(target).as_posix()
                dirs[:] = [
                    d for d in dirs
                    if d not in {".git", ".cache", "build", "venv", ".venv", "node_modules", "__pycache__"}
                    and (d not in excludes and ((Path(relative_root) / d).as_posix() not in excludes))
                ]
                for f in files:
                    p = Path(root) / f
                    files_to_scan.append(p)

        for p in files_to_scan:
            ext = p.suffix
            matching_rules = [r for r in SEMGREP_NATIVE_RULES if ext in r["file_exts"]]
            if not matching_rules:
                continue

            try:
                content = p.read_text(encoding="utf-8", errors="ignore")
                lines = content.splitlines()
            except Exception:
                continue

            if ext == ".py":
                try:
                    tree = ast.parse(content)
                except SyntaxError:
                    continue
                for node in ast.walk(tree):
                    if not isinstance(node, ast.Call):
                        continue
                    rule_id = None
                    if isinstance(node.func, ast.Name) and node.func.id == "eval":
                        rule_id = "python.security.insecure-eval"
                    elif (isinstance(node.func, ast.Attribute) and node.func.attr == "system"
                          and isinstance(node.func.value, ast.Name) and node.func.value.id == "os"):
                        rule_id = "python.security.shell-injection-os-system"
                    rule = next((item for item in SEMGREP_NATIVE_RULES if item["id"] == rule_id), None)
                    if rule:
                        line_idx = node.lineno
                        rel_path = str(p.relative_to(target)) if target.is_dir() else p.name
                        findings.append(SecurityFinding(
                            scanner_name=self.name, rule_id=rule["id"], category=rule["category"],
                            severity=rule["severity"], title=rule["title"],
                            description="{} in {}:{}".format(rule["title"], rel_path, line_idx),
                            file_path=rel_path, line_number=line_idx, evidence=lines[line_idx - 1].strip(),
                            remediation=rule["remediation"], cwe_id=rule["cwe"], confidence=0.95,
                        ))
                continue

            for rule in matching_rules:
                for line_idx, line in enumerate(lines, 1):
                    # Skip comment lines
                    trimmed = line.strip()
                    if trimmed.startswith("//") or trimmed.startswith("#") or trimmed.startswith("/*"):
                        continue
                    if re.search(rule["pattern"], line):
                        rel_path = str(p.relative_to(target)) if target.is_dir() else str(p.name)
                        findings.append(SecurityFinding(
                            scanner_name=self.name,
                            rule_id=rule["id"],
                            category=rule["category"],
                            severity=rule["severity"],
                            title=rule["title"],
                            description=f"{rule['title']} in {rel_path}:{line_idx}",
                            file_path=rel_path,
                            line_number=line_idx,
                            evidence=line.strip(),
                            remediation=rule["remediation"],
                            cwe_id=rule["cwe"],
                            confidence=0.95
                        ))
        return findings
