"""
Policy Enforcement requirement: apply centralized, configurable authorization policies.

Policies are loaded from a YAML file and evaluated using a deny-overrides,
default-deny strategy (standard for security-sensitive authorization systems):

  1. If ANY matching policy has effect=deny -> DENY.
  2. Else if ANY matching policy has effect=allow -> ALLOW.
  3. Else (no matching policy) -> DENY (fail closed).

Matching supports simple attribute-based conditions (ABAC-lite) on top of
role/action/resource (RBAC), plus time-window conditions for context awareness.
"""
from __future__ import annotations

import fnmatch
from dataclasses import dataclass, field
from datetime import datetime, time
from typing import Any, Dict, List, Optional

import yaml

from .models import AuthDecision, AuthRequest, Effect


def _match_list(value: str, patterns: List[str]) -> bool:
    """True if value matches any pattern in patterns; '*' matches everything."""
    if not patterns:
        return True
    return any(fnmatch.fnmatch(value, p) for p in patterns)


@dataclass
class Policy:
    id: str
    effect: Effect
    roles: List[str] = field(default_factory=lambda: ["*"])
    actions: List[str] = field(default_factory=lambda: ["*"])
    resources: List[str] = field(default_factory=lambda: ["*"])
    conditions: Dict[str, Any] = field(default_factory=dict)
    description: str = ""

    def matches(self, request: AuthRequest) -> bool:
        role_ok = _match_list(request.agent.role, self.roles)
        action_ok = _match_list(request.action, self.actions)
        resource_ok = _match_list(request.resource.resource_id, self.resources)
        if not (role_ok and action_ok and resource_ok):
            return False
        return self._conditions_ok(request)

    def _conditions_ok(self, request: AuthRequest) -> bool:
        cond = self.conditions
        if not cond:
            return True

        # Time-window condition, e.g. {"time_range": ["09:00", "18:00"]}
        if "time_range" in cond:
            start_s, end_s = cond["time_range"]
            now_t = request.context.timestamp.time()
            start_t = time.fromisoformat(start_s)
            end_t = time.fromisoformat(end_s)
            if start_t <= end_t:
                in_window = start_t <= now_t <= end_t
            else:  # window wraps past midnight
                in_window = now_t >= start_t or now_t <= end_t
            if not in_window:
                return False

        # Requires a specific agent attribute, e.g. {"require_attr": {"clearance": "high"}}
        if "require_attr" in cond:
            for key, expected in cond["require_attr"].items():
                if request.agent.attributes.get(key) != expected:
                    return False

        # Requires a specific resource attribute, e.g. {"require_resource_attr": {"pii": False}}
        if "require_resource_attr" in cond:
            for key, expected in cond["require_resource_attr"].items():
                if request.resource.attributes.get(key) != expected:
                    return False

        # Max risk score allowed from the security layer, e.g. {"max_risk_score": 2}
        if "max_risk_score" in cond:
            score = request.context.extra.get("risk_score", 0)
            if score > cond["max_risk_score"]:
                return False

        # Resource ownership boundary for user-scoped records.
        if cond.get("resource_owner_matches_user"):
            owner = request.resource.attributes.get("owner_user_id")
            if not request.context.user_id or owner != request.context.user_id:
                return False

        return True


class PolicyEngine:
    def __init__(self, policies: Optional[List[Policy]] = None) -> None:
        self.policies: List[Policy] = policies or []

    @classmethod
    def from_yaml(cls, path: str) -> "PolicyEngine":
        with open(path, "r", encoding="utf-8") as fh:
            data = yaml.safe_load(fh) or {}
        policies = []
        for raw in data.get("policies", []):
            policies.append(
                Policy(
                    id=raw["id"],
                    effect=Effect(raw["effect"]),
                    roles=raw.get("roles", ["*"]),
                    actions=raw.get("actions", ["*"]),
                    resources=raw.get("resources", ["*"]),
                    conditions=raw.get("conditions", {}) or {},
                    description=raw.get("description", ""),
                )
            )
        return cls(policies)

    def evaluate(self, request: AuthRequest) -> AuthDecision:
        matched = [p for p in self.policies if p.matches(request)]
        denies = [p for p in matched if p.effect == Effect.DENY]
        allows = [p for p in matched if p.effect == Effect.ALLOW]

        if denies:
            p = denies[0]
            return AuthDecision(
                allowed=False,
                effect=Effect.DENY,
                reason=f"Explicit deny policy '{p.id}' matched ({p.description or 'no description'})",
                matched_policy_id=p.id,
            )
        if allows:
            p = allows[0]
            return AuthDecision(
                allowed=True,
                effect=Effect.ALLOW,
                reason=f"Allow policy '{p.id}' matched ({p.description or 'no description'})",
                matched_policy_id=p.id,
            )
        return AuthDecision(
            allowed=False,
            effect=Effect.DENY,
            reason="No matching policy — default deny (fail closed)",
            matched_policy_id=None,
        )
