"""
Auditability requirement: record every authorization request, decision, and
policy violation so unauthorized access and suspicious behavior can be
investigated later.
"""
from __future__ import annotations

import json
import os
from uuid import uuid4
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional


@dataclass
class AuditEvent:
    timestamp: str
    request_id: str
    event_type: str            # "authz_decision" | "a2a_decision" | "security_alert"
    agent_id: str
    role: str
    action: str
    resource_id: str
    allowed: bool
    reason: str
    matched_policy_id: Optional[str] = None
    extra: Dict[str, Any] = field(default_factory=dict)
    context: Dict[str, Any] = field(default_factory=dict)
    resource_type: Optional[str] = None


class AuditLogger:
    """Appends structured, timestamped audit events to a JSON-lines file and memory."""

    def __init__(self, log_path: str = "logs/audit.log", store=None) -> None:
        self.log_path = log_path
        self._store = store
        if store is None:
            os.makedirs(os.path.dirname(log_path) or ".", exist_ok=True)
        self._events: List[AuditEvent] = store.list_audit_events() if store is not None else []

    def log(self, event: AuditEvent) -> None:
        if self._store is not None:
            self._store.save_audit_event(event)
        else:
            self._events.append(event)
            with open(self.log_path, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(asdict(event)) + "\n")

    def log_decision(
        self,
        event_type: str,
        agent_id: str,
        role: str,
        action: str,
        resource_id: str,
        allowed: bool,
        reason: str,
        matched_policy_id: Optional[str] = None,
        extra: Optional[Dict[str, Any]] = None,
        context: Optional[Dict[str, Any]] = None,
        resource_type: Optional[str] = None,
    ) -> AuditEvent:
        event = AuditEvent(
            timestamp=datetime.now(timezone.utc).isoformat(),
            request_id=str(uuid4()),
            event_type=event_type,
            agent_id=agent_id,
            role=role,
            action=action,
            resource_id=resource_id,
            allowed=allowed,
            reason=reason,
            matched_policy_id=matched_policy_id,
            extra=extra or {},
            context=context or {},
            resource_type=resource_type,
        )
        self.log(event)
        return event

    def all_events(self) -> List[AuditEvent]:
        if self._store is not None:
            self._events = self._store.list_audit_events()
        return list(self._events)

    def events_for_agent(self, agent_id: str) -> List[AuditEvent]:
        return [e for e in self._events if e.agent_id == agent_id]

    def violations(self) -> List[AuditEvent]:
        return [e for e in self._events if not e.allowed]

    def print_summary(self) -> None:
        total = len(self._events)
        denied = len(self.violations())
        print(f"\n--- Audit Summary: {total} events, {denied} denied/violations ---")
        for e in self._events:
            status = "ALLOW" if e.allowed else "DENY "
            print(f"[{e.timestamp}] {status} | {e.event_type:15s} | agent={e.agent_id:14s} "
                  f"role={e.role:10s} action={e.action:10s} resource={e.resource_id:25s} | {e.reason}")
