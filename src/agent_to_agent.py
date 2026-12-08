"""
Agent-to-Agent Access requirement: control which agents can communicate with
or delegate tasks to other agents. Reuses the same AuthorizationService so
decisions go through the same policy engine, security checks, and audit
trail — an A2A call is modeled as one agent requesting the 'delegate' (or
'invoke') action on a resource of type "agent:<target_agent_id>".
"""
from __future__ import annotations

from typing import Optional

from .authz_service import AuthorizationService
from .models import AuthDecision, RequestContext, Resource


class AgentToAgentService:
    def __init__(self, authz_service: AuthorizationService) -> None:
        self.authz = authz_service

    def authorize_delegation(
        self,
        source_agent_id: str,
        target_agent_id: str,
        task: str,
        context: Optional[RequestContext] = None,
    ) -> AuthDecision:
        target_agent = self.authz.registry.get(target_agent_id)
        target_role = target_agent.role if target_agent else "unknown"

        resource = Resource(
            resource_id=f"agent:{target_agent_id}",
            resource_type="agent",
            attributes={
                "target_role": target_role,
                "target_status": target_agent.status.value if target_agent else "unknown",
                "task": task,
            },
        )
        return self.authz.authorize(
            agent_id=source_agent_id,
            action="delegate",
            resource=resource,
            context=context,
        )
