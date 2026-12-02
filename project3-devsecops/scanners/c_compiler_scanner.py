"""
c_compiler_scanner.py — C/C++ Compiler Warnings and Sanitizer Diagnostic Scanner.
Runs gcc / clang with strict warning flags (-Wall -Wextra -Wformat=2 -Wformat-security)
or performs static analysis of dangerous C constructs.
"""

import os
import re
import ast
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
            for root, dirs, files in os.walk(target):
                excluded_dirs = set((options or {}).get("exclude_dirs", []))
                relative_root = Path(root).relative_to(target).as_posix()
                dirs[:] = [
                    d for d in dirs
                    if d not in {".git", ".cache", "build", "CMakeFiles", "node_modules", ".venv"}
                    and d not in excluded_dirs
                    and (Path(relative_root) / d).as_posix() not in excluded_dirs
                ]
                if any(x in root for x in [".git", ".cache", "build", "CMakeFiles"]):
                    continue
                for f in files:
                    if f.endswith(".c"):
                        candidate = Path(root) / f
                        if not candidate.is_symlink():
                            c_files.append(candidate)

        findings: List[SecurityFinding] = []

        # 1. Attempt compiler check with gcc/clang if present
        compiler_errors = []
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
                except Exception as exc:
                    compiler_errors.append("{}: {}".format(c_file.name, type(exc).__name__))

        # Always run source-pattern checks as well: compiler diagnostics can vary
        # by flags/version and must not hide a pre-existing unsafe construct.
        seen_locations = {(f.file_path, f.line_number, f.category) for f in findings}
        required_headers = {"malloc": "stdlib.h", "free": "stdlib.h", "exit": "stdlib.h",
                            "memcpy": "string.h", "strcpy": "string.h", "strlen": "string.h"}
        for c_file in c_files:
            try:
                with open(c_file, "r", encoding="utf-8", errors="ignore") as f:
                    source_lines = f.readlines()
                source_text = "".join(source_lines)
                for line_idx, line in enumerate(source_lines, start=1):
                        if line.lstrip().startswith(("//", "/*", "*")):
                            continue
                        for pattern in C_COMPILER_REGEX_PATTERNS:
                            call = re.search(pattern["source_pattern"], line)
                            if not call:
                                continue
                            if pattern["id"] == "compiler.warning.implicit-function" and self.compiler_path:
                                # The real compiler is authoritative for declaration warnings;
                                # source-only heuristics generate false positives through headers.
                                continue
                            if pattern["id"] == "compiler.warning.unbounded-buffer":
                                constant_copy = re.search(r'\bstrcpy\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*,\s*("(?:\\.|[^"\\])*")\s*\)', line)
                                if constant_copy:
                                    capacity = re.search(r"\bchar\s+{}\s*\[\s*(\d+)\s*\]".format(re.escape(constant_copy.group(1))), source_text)
                                    try:
                                        literal_length = len(ast.literal_eval(constant_copy.group(2)).encode("utf-8"))
                                    except (ValueError, SyntaxError):
                                        literal_length = None
                                    if capacity and literal_length is not None and literal_length < int(capacity.group(1)):
                                        continue
                            if pattern["id"] == "compiler.warning.implicit-function":
                                function = call.group(1)
                                header = required_headers.get(function)
                                if header and re.search(r"#\s*include\s*[<\"]{}[>\"]".format(re.escape(header)), source_text):
                                    continue
                            location = (str(c_file.relative_to(target)) if target.is_dir() else str(c_file.name), line_idx, pattern["category"])
                            if location not in seen_locations:
                                findings.append(SecurityFinding(
                                    scanner_name=self.name,
                                    rule_id=pattern["id"],
                                    category=pattern["category"],
                                    severity=pattern["severity"],
                                    cwe_id=pattern["cwe"],
                                    title=pattern["title"],
                                    description=f"Dangerous C pattern in {c_file.name}:{line_idx}",
                                    file_path=location[0],
                                    line_number=line_idx,
                                    evidence=f"Line {line_idx}: {line.strip()}",
                                    remediation=pattern["remediation"],
                                    provenance={"scanner": "c_compiler-native", "rule": pattern["id"]}
                                ))
                                seen_locations.add(location)
            except Exception:
                continue

        fallback_used = not self.compiler_path
        status = "FAILED" if compiler_errors else ("PARTIAL" if fallback_used else "SUCCESS")
        return ScanResult(
            scanner_name=self.name,
            status=status,
            findings=findings,
            duration_ms=(time.time() - start_time) * 1000,
            error_message=("; ".join(compiler_errors) if compiler_errors else "Compiler unavailable; native pattern rules used." if fallback_used else None),
            execution_mode="native_fallback" if fallback_used else ("compiler_cli" if not compiler_errors else "failed")
        )
