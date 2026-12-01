"""
security_policy.py — DevSecOps governance and agent remediation policies.
Defines severity thresholds, human-in-the-loop requirements, and patch safety boundaries.
"""

from typing import Dict, Any, List, Optional
from shared.schemas.security import SecurityFinding
from shared.schemas.agent import AgentMode

class SecurityPolicy:
    def __init__(
        self,
        mode: AgentMode = AgentMode.APPROVAL_GATED,
        max_retries_per_finding: int = 2,
        require_approval_for_severities: Optional[List[str]] = None,
        max_diff_lines: int = 150
    ):
        self.mode = mode
        self.max_retries_per_finding = max_retries_per_finding
        self.require_approval_for_severities = require_approval_for_severities or ["CRITICAL", "HIGH", "MEDIUM"]
        self.max_diff_lines = max_diff_lines

    def requires_human_approval(self, finding: SecurityFinding) -> bool:
        """Determines whether a proposed remediation requires human approval."""
        if self.mode == AgentMode.READ_ONLY:
            return True
        if self.mode == AgentMode.APPROVAL_GATED:
            return True
        # In AUTONOMOUS_REMEDIATION, critical and high severity may still require review
        return finding.severity.upper() in self.require_approval_for_severities

    def is_patch_within_boundaries(self, patch_diff: str, target_file: str) -> bool:
        """Enforces limits on patch size and forbidden target files."""
        lines = patch_diff.splitlines()
        if len(lines) > self.max_diff_lines:
            return False

        # Disallow automated patches to sensitive paths
        forbidden_targets = [
            ".github/workflows",
            "CMakeLists.txt",
            ".env",
            "credentials",
            "security_policy.py"
        ]
        for ft in forbidden_targets:
            if ft in target_file:
                return False

        return True

    def calculate_triage_score(self, finding: SecurityFinding) -> float:
        """
        Calculates a priority score from 0.0 to 100.0 based on severity,
        exploitability, and category.
        """
        sev_weights = {
            "CRITICAL": 50.0,
            "HIGH": 35.0,
            "MEDIUM": 20.0,
            "LOW": 10.0,
            "INFO": 2.0
        }
        cat_weights = {
            "SECRET_LEAK": 40.0,
            "CODE_VULNERABILITY": 30.0,
            "DEPENDENCY_VULNERABILITY": 25.0,
            "COMPILER_WARNING": 15.0
        }
        score = sev_weights.get(finding.severity.upper(), 10.0) + cat_weights.get(finding.category, 10.0)
        return min(100.0, score)
