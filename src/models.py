"""
Core data models used throughout the authorization framework.

Maps to problem-statement requirement: "Agent Identity" and "Context Awareness".
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, Optional


class Effect(str, Enum):
    ALLOW = "allow"
    DENY = "deny"


class AgentStatus(str, Enum):
    ACTIVE = "active"
    SUSPENDED = "suspended"
    REVOKED = "revoked"


@dataclass
class Agent:
    """A uniquely identified AI agent and its metadata."""
    agent_id: str
    name: str
    role: str
    owner_user: Optional[str] = None          # human/user this agent acts on behalf of
    attributes: Dict[str, Any] = field(default_factory=dict)
    status: AgentStatus = AgentStatus.ACTIVE
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    def is_active(self) -> bool:
        return self.status == AgentStatus.ACTIVE


@dataclass
class Resource:
    """A protected resource: a tool, API, database, file, or another agent."""
    resource_id: str          # e.g. "database:sales_db", "tool:send_email", "agent:billing-agent"
    resource_type: str        # "database", "tool", "api", "agent", "file"
    attributes: Dict[str, Any] = field(default_factory=dict)


@dataclass
class RequestContext:
    """Runtime/environmental context accompanying an authorization request."""
    user_id: Optional[str] = None
    session_id: Optional[str] = None
    timestamp: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    ip_address: Optional[str] = None
    extra: Dict[str, Any] = field(default_factory=dict)


@dataclass
class AuthRequest:
    """A single 'can agent X do action Y on resource Z' request."""
    agent: Agent
    action: str                 # e.g. "read", "write", "delete", "invoke", "delegate"
    resource: Resource
    context: RequestContext = field(default_factory=RequestContext)


@dataclass
class AuthDecision:
    allowed: bool
    effect: Effect
    reason: str
    matched_policy_id: Optional[str] = None
    risk_flags: list = field(default_factory=list)

    def __bool__(self) -> bool:
        return self.allowed
