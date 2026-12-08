"""
Tool/API Access requirement: restrict access to tools, databases, APIs, and
other resources. Every tool must be registered here and every call is
authorized before the underlying function ever runs.
"""
from __future__ import annotations

from typing import Any, Callable, Dict, Optional

from .authz_service import AuthorizationService
from .models import AuthDecision, RequestContext, Resource


class ToolAccessDenied(PermissionError):
    pass


class ToolGateway:
    def __init__(self, authz_service: AuthorizationService) -> None:
        self.authz = authz_service
        self._tools: Dict[str, Callable[..., Any]] = {}
        self._tool_meta: Dict[str, Resource] = {}

    def register_tool(
        self,
        tool_name: str,
        func: Callable[..., Any],
        resource_type: str = "tool",
        attributes: Optional[Dict[str, Any]] = None,
    ) -> None:
        if tool_name in self._tools:
            raise ValueError(f"Tool '{tool_name}' is already registered")
        self._tools[tool_name] = func
        self._tool_meta[tool_name] = Resource(
            resource_id=f"tool:{tool_name}",
            resource_type=resource_type,
            attributes=attributes or {},
        )

    def call(
        self,
        agent_id: str,
        tool_name: str,
        action: str = "invoke",
        context: Optional[RequestContext] = None,
        on_decision: Optional[Callable[[AuthDecision], None]] = None,
        **kwargs: Any,
    ) -> Any:
        if tool_name not in self._tools:
            resource = Resource(resource_id=f"tool:{tool_name}", resource_type="tool")
            decision = self.authz.authorize(agent_id, action, resource, context)
            raise ToolAccessDenied(
                f"Tool '{tool_name}' is not registered; access denied: {decision.reason}"
            )

        resource = self._tool_meta[tool_name]
        decision = self.authz.authorize(agent_id, action, resource, context)
        if on_decision is not None:
            on_decision(decision)

        if not decision.allowed:
            raise ToolAccessDenied(
                f"Agent '{agent_id}' denied '{action}' on tool '{tool_name}': {decision.reason}"
            )

        return self._tools[tool_name](**kwargs)
