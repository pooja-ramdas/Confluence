"""
state_machine.py — Explicit lifecycle state machine for the Autonomous DevSecOps Agent.
TRIGGER -> SCAN -> NORMALIZE -> TRIAGE -> INVESTIGATE -> PLAN -> REMEDIATE -> VALIDATE -> REVIEW_PR -> AUDIT -> COMPLETED
"""

from typing import List, Optional, Set
from shared.schemas.agent import AgentState, StateTransition

# Allowed state transition graph
LEGAL_TRANSITIONS = {
    AgentState.TRIGGER: {AgentState.SCAN, AgentState.FAILED, AgentState.CANCELLED},
    AgentState.SCAN: {AgentState.NORMALIZE, AgentState.FAILED, AgentState.CANCELLED},
    AgentState.NORMALIZE: {AgentState.TRIAGE, AgentState.FAILED, AgentState.CANCELLED},
    AgentState.TRIAGE: {AgentState.INVESTIGATE, AgentState.AUDIT, AgentState.COMPLETED, AgentState.FAILED, AgentState.CANCELLED},
    AgentState.INVESTIGATE: {AgentState.PLAN, AgentState.AUDIT, AgentState.FAILED, AgentState.CANCELLED, AgentState.BUDGET_EXCEEDED},
    AgentState.PLAN: {AgentState.REMEDIATE, AgentState.REVIEW_PR, AgentState.AUDIT, AgentState.FAILED, AgentState.CANCELLED},
    AgentState.REMEDIATE: {AgentState.VALIDATE, AgentState.INVESTIGATE, AgentState.FAILED, AgentState.CANCELLED},
    AgentState.VALIDATE: {AgentState.REVIEW_PR, AgentState.PLAN, AgentState.INVESTIGATE, AgentState.AUDIT, AgentState.FAILED},
    AgentState.REVIEW_PR: {AgentState.AUDIT, AgentState.COMPLETED, AgentState.FAILED},
    AgentState.AUDIT: {AgentState.COMPLETED, AgentState.FAILED},
    # Terminal states have no outbound transitions
    AgentState.COMPLETED: set(),
    AgentState.FAILED: set(),
    AgentState.BUDGET_EXCEEDED: set(),
    AgentState.CANCELLED: set()
}

class AgentStateMachine:
    def __init__(self, initial_state: AgentState = AgentState.TRIGGER):
        self.current_state = initial_state
        self.history: List[StateTransition] = []

    def transition_to(self, new_state: AgentState, reason: str = "") -> bool:
        """Attempts to transition to a new state according to the state graph."""
        allowed = LEGAL_TRANSITIONS.get(self.current_state, set())
        if new_state not in allowed:
            raise ValueError(
                f"Illegal state transition from {self.current_state} to {new_state}. Allowed: {[s.value for s in allowed]}"
            )

        transition = StateTransition(
            from_state=self.current_state.value,
            to_state=new_state.value,
            reason=reason
        )
        self.history.append(transition)
        self.current_state = new_state
        return True

    @property
    def is_terminal(self) -> bool:
        return self.current_state in (
            AgentState.COMPLETED,
            AgentState.FAILED,
            AgentState.BUDGET_EXCEEDED,
            AgentState.CANCELLED
        )
