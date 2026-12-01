"""
c_compiler_scanner.py — C/C++ Compiler Warnings and Sanitizer Diagnostic Scanner.
Runs gcc / clang with strict warning flags (-Wall -Wextra -Wformat=2 -Wformat-security)
or performs static analysis of dangerous C constructs.
"""

import os
import re
import shutil
import subprocess
import time
from pathlib import Path
from typing import List, Dict, Any, Optional

from .base import BaseScanner, ScanResult
from shared.schemas.security import SecurityFinding

C_COMPILER_REGEX_PATTERNS = [
    {
        "id": "compiler.warning.format-security",
        "category": "COMPILER_WARNING",
        "severity": "HIGH",
        "cwe": "CWE-134: Use of Externally-Controlled Format String",
        "title": "Compiler Warning: Format string is not a string literal",
        "pattern": r"(?:warning:\s*format not a string literal|warning:\s*format string is not a string literal)",
        "source_pattern": r"\b(?:printf|sprintf|fprintf)\s*\(\s*([a-zA-Z_][a-zA-Z0-9_]*)\s*\)",
        "remediation": "Specify format specifier explicitly, e.g., printf(\"%s\", var);"
    },
    {
        "id": "compiler.warning.implicit-function",
        "category": "COMPILER_WARNING",
        "severity": "MEDIUM",
        "cwe": "CWE-695: Use of Low-Level Functionality",
        "title": "Compiler Warning: Implicit declaration of function",
        "pattern": r"warning:\s*implicit declaration of function\s*['‘]([a-zA-Z0-9_]+)['’]",
        "source_pattern": r"\b(malloc|free|memcpy|strcpy|strlen|exit)\s*\(",
        "remediation": "Include the appropriate header file (e.g. <stdlib.h>, <string.h>)."
    },
    {
        "id": "compiler.warning.unbounded-buffer",
        "category": "COMPILER_WARNING",
        "severity": "HIGH",
        "cwe": "CWE-120: Buffer Copy without Checking Size of Input",
        "title": "Compiler Warning: Unsafe buffer manipulation",
        "pattern": r"warning:\s*(?:'strcpy'|'strcat'|'gets')\s*is deprecated",
        "source_pattern": r"\b(?:strcpy|strcat|gets)\s*\(",
        "remediation": "Replace with safe bounded alternatives (strncpy, strncat, fgets)."
    }
]

class CCompilerScanner(BaseScanner):
    def __init__(self):
        super().__init__("c_compiler")
        self.compiler_path = shutil.which("gcc") or shutil.which("clang")

    def scan(self, target_path: str, options: Optional[Dict[str, Any]] = None) -> ScanResult:
        start_time = time.time()
        target = Path(target_path).resolve()
        if not target.exists():
            return ScanResult(
                scanner_name=self.name,
                status="FAILED",
                findings=[],
                duration_ms=(time.time() - start_time) * 1000,
                error_message=f"Target path does not exist: {target_path}"
            )

        c_files = []
        if target.is_file() and target.suffix in (".c", ".h"):
            c_files.append(target)
        elif target.is_dir():
            for root, _, files in os.walk(target):
                if any(x in root for x in [".git", "build", "CMakeFiles"]):
                    continue
                for f in files:
                    if f.endswith(".c"):
                        c_files.append(Path(root) / f)

        findings: List[SecurityFinding] = []

        # 1. Attempt compiler check with gcc/clang if present
        if self.compiler_path and c_files:
            for c_file in c_files:
                try:
                    cmd = [
                        self.compiler_path,
                        "-fsyntax-only",
                        "-Wall",
                        "-Wextra",
                        "-Wformat=2",
                        "-Wformat-security",
                        "-Wno-unused-parameter",
                        str(c_file)
                    ]
                    proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=15)
                    diag_output = proc.stderr
                    # Parse gcc/clang diagnostic lines: file:line:col: warning: msg [-Wflag]
                    diag_pattern = re.compile(r"([^:\n]+):(\d+):(\d+):\s*(warning|error):\s*(.+?)(?:\s*\[(-W[^\]]+)\])?$")
                    for line in diag_output.splitlines():
                        m = diag_pattern.search(line.strip())
                        if m:
                            fpath, lineno, col, severity_str, msg, flag = m.groups()
                            flag_str = flag if flag else "warning"
                            sev = "CRITICAL" if severity_str == "error" else "MEDIUM"
                            if "format" in msg.lower() or "overflow" in msg.lower():
                                sev = "HIGH"
                            
                            findings.append(SecurityFinding(
                                scanner_name=self.name,
                                rule_id=f"c_compiler.{flag_str.lstrip('-W')}",
                                category="COMPILER_WARNING",
                                severity=sev,
                                title=f"Compiler Diagnostic: {msg.strip()}",
                                description=f"{severity_str.upper()} from {self.compiler_path}: {msg}",
                                file_path=str(c_file.relative_to(target)) if target.is_dir() else str(c_file.name),
                                line_number=int(lineno),
                                evidence=line.strip(),
                                remediation=f"Fix syntax/compiler diagnostic flagged by {flag_str}.",
                                provenance={"scanner": "compiler-cli", "tool": self.compiler_path}
                            ))
                except Exception:
                    pass

        # 2. Native Pattern Fallback for C safety issues if compiler was unavailable or didn't find them
        if not self.compiler_path or not findings:
            for c_file in c_files:
                try:
                    with open(c_file, "r", encoding="utf-8", errors="ignore") as f:
                        for line_idx, line in enumerate(f, start=1):
                            for pattern in C_COMPILER_REGEX_PATTERNS:
                                if re.search(pattern["source_pattern"], line):
                                    findings.append(SecurityFinding(
                                        scanner_name=self.name,
                                        rule_id=pattern["id"],
                                        category=pattern["category"],
                                        severity=pattern["severity"],
                                        cwe_id=pattern["cwe"],
                                        title=pattern["title"],
                                        description=f"Dangerous C pattern in {c_file.name}:{line_idx}",
                                        file_path=str(c_file.relative_to(target)) if target.is_dir() else str(c_file.name),
                                        line_number=line_idx,
                                        evidence=f"Line {line_idx}: {line.strip()}",
                                        remediation=pattern["remediation"],
                                        provenance={"scanner": "c_compiler-native", "rule": pattern["id"]}
                                    ))
                except Exception:
                    continue

        return ScanResult(
            scanner_name=self.name,
            status="SUCCESS",
            findings=findings,
            duration_ms=(time.time() - start_time) * 1000
        )
