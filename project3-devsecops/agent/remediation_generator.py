"""
remediation_generator.py — Offline and LLM-ready remediation patch generator.
Generates minimal, non-breaking diff patches for identified security vulnerabilities.
"""

import re
from pathlib import Path
from typing import Dict, Any, Optional, Tuple
from shared.schemas.security import SecurityFinding

class RemediationGenerator:
    def __init__(self, repo_root: str):
        self.repo_root = Path(repo_root).resolve()

    def generate_patch(self, finding: SecurityFinding) -> Optional[Tuple[str, str]]:
        """
        Generates a (unified_diff_patch, explanation) tuple for a given SecurityFinding.
        Returns None if no automated remediation pattern matches.
        """
        if not finding.file_path:
            return None

        target_file = self.repo_root / finding.file_path
        if not target_file.exists() or not target_file.is_file():
            return None

        try:
            with open(target_file, "r", encoding="utf-8") as f:
                content = f.read()
        except Exception:
            return None

        # 1. Dependency vulnerability remediation
        if finding.category == "DEPENDENCY_VULNERABILITY":
            return self._remediate_dependency(target_file, content, finding)

        # 2. C Unsafe buffer / strcpy
        if "strcpy" in finding.rule_id or "unbounded-buffer" in finding.rule_id or "strcpy" in finding.evidence.lower():
            return self._remediate_strcpy(target_file, content, finding)

        # 3. Format string vulnerability
        if "format" in finding.rule_id or "format-string" in finding.rule_id:
            return self._remediate_format_string(target_file, content, finding)

        # 4. Secret leak remediation
        if finding.category == "SECRET_LEAK":
            return self._remediate_secret(target_file, content, finding)

        return None

    def _remediate_dependency(self, file_path: Path, content: str, finding: SecurityFinding) -> Optional[Tuple[str, str]]:
        # Match requirement lines like urllib3==1.26.5 or jinja2==3.0.0
        lines = content.splitlines(keepends=True)
        new_lines = []
        replaced = False
        fixed_version = None

        # Determine target fixed version from finding evidence or remediation text
        m_ver = re.search(r"(?:version\s+|>=\s*v?)([0-9]+(?:\.[0-9A-Za-z]+)+)", finding.remediation or "", re.IGNORECASE)
        if m_ver:
            fixed_version = m_ver.group(1)
        if not fixed_version:
            return None

        pkg_name = ""
        for line_number, line in enumerate(lines, start=1):
            line_str = line.strip()
            # If line is target
            if finding.line_number and line_number == finding.line_number:
                m_pkg = re.match(r"^([a-zA-Z0-9_\-\.]+)\s*([=><~]=?)\s*([0-9a-zA-Z\.\-]+)", line_str)
                if m_pkg:
                    pkg_name = m_pkg.group(1)
                    op = ">="
                    new_line = f"{pkg_name}>={fixed_version}\n"
                    new_lines.append(new_line)
                    replaced = True
                    continue
            new_lines.append(line)

        if replaced:
            import difflib
            patch = "".join(difflib.unified_diff(
                lines, new_lines,
                fromfile=f"a/{finding.file_path}",
                tofile=f"b/{finding.file_path}"
            ))
            explanation = f"Upgraded vulnerable dependency {pkg_name} to safe version >={fixed_version} to resolve {finding.cve_id or 'CVE'}."
            return patch, explanation
        return None

    def _remediate_strcpy(self, file_path: Path, content: str, finding: SecurityFinding) -> Optional[Tuple[str, str]]:
        lines = content.splitlines(keepends=True)
        new_lines = []
        replaced = False

        for idx, line in enumerate(lines, start=1):
            if finding.line_number and idx == finding.line_number:
                # Replace strcpy(dest, src); with snprintf(dest, sizeof(dest), "%s", src);
                m = re.search(r"strcpy\s*\(\s*([a-zA-Z0-9_]+)\s*,\s*([a-zA-Z0-9_\"]+)\s*\)\s*;", line)
                if m:
                    dest, src = m.groups()
                    indent = line[:line.find("strcpy")]
                    new_line = f"{indent}snprintf({dest}, sizeof({dest}), \"%s\", {src});\n"
                    new_lines.append(new_line)
                    replaced = True
                    continue
            new_lines.append(line)

        if replaced:
            import difflib
            patch = "".join(difflib.unified_diff(
                lines, new_lines,
                fromfile=f"a/{finding.file_path}",
                tofile=f"b/{finding.file_path}"
            ))
            explanation = f"Replaced unsafe strcpy() with bounded snprintf() specifying destination buffer size to prevent buffer overflow ({finding.cwe_id or 'CWE-120'})."
            return patch, explanation
        return None

    def _remediate_format_string(self, file_path: Path, content: str, finding: SecurityFinding) -> Optional[Tuple[str, str]]:
        lines = content.splitlines(keepends=True)
        new_lines = []
        replaced = False

        for idx, line in enumerate(lines, start=1):
            if finding.line_number and idx == finding.line_number:
                # Replace printf(var); with printf("%s", var);
                m = re.search(r"printf\s*\(\s*([a-zA-Z0-9_]+)\s*\)\s*;", line)
                if m:
                    var = m.group(1)
                    indent = line[:line.find("printf")]
                    new_line = f'{indent}printf("%s", {var});\n'
                    new_lines.append(new_line)
                    replaced = True
                    continue
            new_lines.append(line)

        if replaced:
            import difflib
            patch = "".join(difflib.unified_diff(
                lines, new_lines,
                fromfile=f"a/{finding.file_path}",
                tofile=f"b/{finding.file_path}"
            ))
            explanation = f"Fixed format string vulnerability by passing format specifier '%s' explicitly ({finding.cwe_id or 'CWE-134'})."
            return patch, explanation
        return None

    def _remediate_secret(self, file_path: Path, content: str, finding: SecurityFinding) -> Optional[Tuple[str, str]]:
        lines = content.splitlines(keepends=True)
        new_lines = []
        replaced = False

        for idx, line in enumerate(lines, start=1):
            if finding.line_number and idx == finding.line_number:
                # Replace API_KEY = "..." with API_KEY = os.getenv("API_KEY", "")
                m = re.search(r"([a-zA-Z0-9_]+)\s*=\s*['\"][a-zA-Z0-9_\-@#$%^&*+=]{8,}['\"]", line)
                if m:
                    var_name = m.group(1)
                    indent = line[:m.start()]
                    if not re.search(r"^\s*(?:import os|from os import)\b", content, re.MULTILINE):
                        new_lines.append("import os\n")
                    new_line = f'{indent}{var_name} = os.getenv("{var_name.upper()}", "")\n'
                    new_lines.append(new_line)
                    replaced = True
                    continue
            new_lines.append(line)

        if replaced:
            import difflib
            patch = "".join(difflib.unified_diff(
                lines, new_lines,
                fromfile=f"a/{finding.file_path}",
                tofile=f"b/{finding.file_path}"
            ))
            explanation = f"Removed hardcoded credential and loaded secret dynamically from environment variable ({finding.cwe_id or 'CWE-798'})."
            return patch, explanation
        return None
