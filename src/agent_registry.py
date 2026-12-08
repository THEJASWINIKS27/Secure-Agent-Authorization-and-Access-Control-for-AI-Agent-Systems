"""
Agent Identity requirement: uniquely identify agents and maintain their permissions/status.
"""
from __future__ import annotations

from typing import Dict, List, Optional

from .models import Agent, AgentStatus


class AgentRegistry:
    """In-memory identity store for agents. Swap the dict for a real DB in production."""

    def __init__(self, store=None) -> None:
        self._store = store
        self._agents: Dict[str, Agent] = {}
        if store is not None:
            self._agents = {agent.agent_id: agent for agent in store.list_agents()}

    def register(self, agent: Agent) -> Agent:
        if agent.agent_id in self._agents:
            raise ValueError(f"Agent '{agent.agent_id}' already registered")
        if self._store is not None:
            self._store.save_agent(agent)
        self._agents[agent.agent_id] = agent
        return agent

    def register_with_api_key(self, agent: Agent, key_hash: str) -> Agent:
        if agent.agent_id in self._agents or self._store is None:
            raise ValueError(f"Agent '{agent.agent_id}' already registered or storage unavailable")
        self._store.save_agent_with_api_key(agent, key_hash)
        self._agents[agent.agent_id] = agent
        return agent

    def get(self, agent_id: str) -> Optional[Agent]:
        if self._store is not None:
            agent = self._store.get_agent(agent_id)
            if agent is not None:
                self._agents[agent_id] = agent
                return agent
        agent = self._agents.get(agent_id)
        return agent

    def require(self, agent_id: str) -> Agent:
        agent = self.get(agent_id)
        if agent is None:
            raise KeyError(f"Unknown agent_id '{agent_id}'")
        return agent

    def list_agents(self) -> List[Agent]:
        if self._store is not None:
            self._agents = {agent.agent_id: agent for agent in self._store.list_agents()}
        return list(self._agents.values())

    def record_outcome(self, agent_id: str, denied: bool, window_size: int):
        if self._store is None:
            return None
        return self._store.record_outcome(agent_id, denied, window_size)

    def count_recent_denials(self, agent_id: str, window_size: int):
        if self._store is None:
            return None
        return self._store.count_recent_denials(agent_id, window_size)

    def suspend(self, agent_id: str, reason: str = "") -> None:
        agent = self.require(agent_id)
        agent.status = AgentStatus.SUSPENDED
        agent.attributes["suspend_reason"] = reason
        if self._store is not None:
            self._store.save_agent(agent)

    def revoke(self, agent_id: str, reason: str = "") -> None:
        agent = self.require(agent_id)
        agent.status = AgentStatus.REVOKED
        agent.attributes["revoke_reason"] = reason
        if self._store is not None:
            self._store.save_agent(agent)

    def reactivate(self, agent_id: str) -> None:
        agent = self.require(agent_id)
        if self._store is not None:
            attributes = dict(agent.attributes)
            attributes.pop("suspend_reason", None)
            self._store.save_agent(
                Agent(
                    agent_id=agent.agent_id,
                    name=agent.name,
                    role=agent.role,
                    owner_user=agent.owner_user,
                    attributes=attributes,
                    status=AgentStatus.ACTIVE,
                    created_at=agent.created_at,
                )
            )
        agent.status = AgentStatus.ACTIVE
        agent.attributes.pop("suspend_reason", None)

    def reactivate_with_api_key(self, agent_id: str, key_hash: str) -> Agent:
        agent = self.require(agent_id)
        if self._store is None:
            raise RuntimeError("Credential storage is required to reactivate this agent")
        self._store.reactivate_agent_with_api_key(agent_id, key_hash)
        agent.status = AgentStatus.ACTIVE
        agent.attributes.pop("suspend_reason", None)
        return agent
