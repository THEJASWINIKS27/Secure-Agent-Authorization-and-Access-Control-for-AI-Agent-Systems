"""
Authorization requirement: evaluate whether an agent can perform a requested
action on a resource, considering identity, role, context, and policy.

This is the single entry point every other component (tool gateway, A2A
service) should call — so enforcement stays centralized.
"""
from __future__ import annotations

from typing import Optional

from .agent_registry import AgentRegistry
from .audit import AuditLogger
from .models import AuthDecision, AuthRequest, Effect, RequestContext, Resource
from .policy_engine import PolicyEngine
from .security import EscalationDetector


class AuthorizationService:
    def __init__(
        self,
        registry: AgentRegistry,
        policy_engine: PolicyEngine,
        audit_logger: AuditLogger,
        escalation_detector: Optional[EscalationDetector] = None,
    ) -> None:
        self.registry = registry
        self.policy_engine = policy_engine
        self.audit = audit_logger
        self.escalation_detector = escalation_detector or EscalationDetector(
            registry=registry, audit=audit_logger
        )

    def authorize(
        self,
        agent_id: str,
        action: str,
        resource: Resource,
        context: Optional[RequestContext] = None,
    ) -> AuthDecision:
        context = context or RequestContext()
        agent = self.registry.get(agent_id)
        audit_context = {
            "user_id": context.user_id,
            "session_id": context.session_id,
            "ip_address": context.ip_address,
            "timestamp": context.timestamp.isoformat(),
        }

        # Unknown or inactive agents are denied before policy evaluation even runs.
        if agent is None:
            decision = AuthDecision(False, Effect.DENY, reason=f"Unknown agent_id '{agent_id}'")
            self.audit.log_decision("authz_decision", agent_id, "-", action,
                                     resource.resource_id, False, decision.reason,
                                     context=audit_context,
                                     resource_type=resource.resource_type)
            return decision

        if not agent.is_active():
            decision = AuthDecision(
                False, Effect.DENY,
                reason=f"Agent '{agent_id}' is {agent.status.value}, not active",
            )
            self.audit.log_decision("authz_decision", agent_id, agent.role, action,
                                     resource.resource_id, False, decision.reason,
                                     context=audit_context,
                                     resource_type=resource.resource_type)
            return decision

        request = AuthRequest(agent=agent, action=action, resource=resource, context=context)
        decision = self.policy_engine.evaluate(request)
        decision = self.escalation_detector.observe(request, decision)

        self.audit.log_decision(
            event_type="authz_decision",
            agent_id=agent.agent_id,
            role=agent.role,
            action=action,
            resource_id=resource.resource_id,
            allowed=decision.allowed,
            reason=decision.reason,
            matched_policy_id=decision.matched_policy_id,
            extra={"risk_flags": decision.risk_flags} if decision.risk_flags else {},
            context=audit_context,
            resource_type=resource.resource_type,
        )
        return decision
