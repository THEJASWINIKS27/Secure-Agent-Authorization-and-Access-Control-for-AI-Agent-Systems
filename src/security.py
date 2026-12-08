"""
Security requirement: detect and prevent privilege escalation and unauthorized
actions. This module watches the stream of authorization decisions per agent
and raises risk flags / auto-suspends agents that look like they're probing
for access they don't have.
"""
from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass
from typing import Deque, Dict, List

from .agent_registry import AgentRegistry
from .audit import AuditLogger
from .models import AuthDecision, AuthRequest


@dataclass
class EscalationDetector:
    """
    Heuristics:
      - Repeated DENY results for the same agent in a short rolling window
        ("access probing") -> flag, and auto-suspend past a hard threshold.
      - An agent whose role is not the resource's declared 'min_role' but
        who is attempting privileged actions (write/delete/invoke on admin-tier
        resources) is flagged immediately as a possible escalation attempt.
    """
    registry: AgentRegistry
    audit: AuditLogger
    window_size: int = 5
    deny_threshold_to_flag: int = 3
    deny_threshold_to_suspend: int = 5

    def __post_init__(self) -> None:
        if self.window_size < 1:
            raise ValueError("window_size must be at least 1")
        if not 1 <= self.deny_threshold_to_flag <= self.window_size:
            raise ValueError("deny_threshold_to_flag must be within the rolling window")
        if not self.deny_threshold_to_flag <= self.deny_threshold_to_suspend <= self.window_size:
            raise ValueError("deny_threshold_to_suspend must be within the rolling window")
        self._recent_outcomes: Dict[str, Deque[bool]] = defaultdict(
            lambda: deque(maxlen=self.window_size)
        )

    def _flag_high_privilege_probe(self, request: AuthRequest) -> List[str]:
        flags = []
        high_risk_actions = {"write", "delete", "invoke", "grant", "admin", "escalate"}
        resource_tier = request.resource.attributes.get("tier", "standard")
        if request.action in high_risk_actions and resource_tier == "admin" and \
                request.agent.role not in request.resource.attributes.get("allowed_roles", []):
            flags.append("high_privilege_action_on_admin_resource")
        return flags

    def observe(self, request: AuthRequest, decision: AuthDecision) -> AuthDecision:
        agent_id = request.agent.agent_id

        decision.risk_flags.extend(self._flag_high_privilege_probe(request))
        recent_outcomes = self._recent_outcomes[agent_id]
        recent_outcomes.append(not decision.allowed)
        persisted_count = self.registry.record_outcome(
            agent_id, not decision.allowed, self.window_size
        )
        denied_attempts = persisted_count if persisted_count is not None else sum(recent_outcomes)

        if not decision.allowed:
            if denied_attempts >= self.deny_threshold_to_suspend:
                self.registry.suspend(
                    agent_id,
                    reason=f"Auto-suspended: {denied_attempts} denied attempts in the "
                           f"last {self.window_size} authorization requests "
                           f"(possible privilege escalation)",
                )
                decision.risk_flags.append("agent_auto_suspended")
                self.audit.log_decision(
                    event_type="security_alert",
                    agent_id=agent_id,
                    role=request.agent.role,
                    action="AUTO_SUSPEND",
                    resource_id="-",
                    allowed=False,
                    reason=f"Agent suspended after {denied_attempts} denied attempts in "
                           f"the last {self.window_size} authorization requests",
                )
            elif denied_attempts >= self.deny_threshold_to_flag:
                decision.risk_flags.append("repeated_denied_attempts")
                self.audit.log_decision(
                    event_type="security_alert",
                    agent_id=agent_id,
                    role=request.agent.role,
                    action="SUSPICIOUS_PATTERN",
                    resource_id=request.resource.resource_id,
                    allowed=False,
                    reason=f"{denied_attempts} denied attempts in the last "
                           f"{self.window_size} authorization requests — possible probing",
                )

        return decision

    def deny_count(self, agent_id: str) -> int:
        persisted_count = self.registry.count_recent_denials(agent_id, self.window_size)
        if persisted_count is not None:
            return persisted_count
        return sum(self._recent_outcomes.get(agent_id, ()))
