"""
Evaluation scenarios required by the problem statement:
  - allowed access
  - denied access
  - attempted privilege escalation

Run:  pytest -v
"""
import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

import pytest

from src import (
    Agent, Resource, RequestContext,
    AgentRegistry, PolicyEngine, AuditLogger, EscalationDetector,
    AuthorizationService, AgentToAgentService, ToolGateway, ToolAccessDenied,
)

POLICY_PATH = os.path.join(os.path.dirname(__file__), "..", "policies.yaml")


@pytest.fixture
def system(tmp_path):
    registry = AgentRegistry()
    policy_engine = PolicyEngine.from_yaml(POLICY_PATH)
    audit = AuditLogger(log_path=str(tmp_path / "audit.log"))
    escalation = EscalationDetector(registry=registry, audit=audit)
    authz = AuthorizationService(registry, policy_engine, audit, escalation)
    a2a = AgentToAgentService(authz)
    tools = ToolGateway(authz)

    registry.register(Agent("agent-data-01", "SalesReportBot", role="data_agent"))
    registry.register(Agent("agent-support-01", "HelpDeskBot", role="support_agent"))
    registry.register(Agent("agent-billing-01", "RefundBot", role="billing_agent"))
    registry.register(Agent("agent-orch-01", "OrchestratorBot", role="orchestrator_agent"))
    registry.register(Agent("agent-rogue-01", "UnverifiedScraperBot", role="support_agent"))

    tools.register_tool("create_ticket", lambda **kw: "ok")
    tools.register_tool(
        "issue_refund", lambda **kw: "ok",
        attributes={"tier": "admin", "allowed_roles": ["billing_agent"]},
    )

    return dict(registry=registry, authz=authz, a2a=a2a, tools=tools, audit=audit)


# ---------- ALLOWED scenarios ----------

def test_data_agent_can_read_sales_db(system):
    decision = system["authz"].authorize(
        "agent-data-01", "read", Resource("database:sales_db", "database")
    )
    assert decision.allowed is True


def test_support_agent_can_use_ticket_tool(system):
    result = system["tools"].call("agent-support-01", "create_ticket", subject="x")
    assert result == "ok"


def test_orchestrator_can_delegate_to_data_agent(system):
    decision = system["a2a"].authorize_delegation(
        "agent-orch-01", "agent-data-01", task="run_report"
    )
    assert decision.allowed is True


def test_billing_agent_can_refund_under_risk_budget(system):
    ctx = RequestContext(extra={"risk_score": 1})
    result = system["tools"].call("agent-billing-01", "issue_refund", context=ctx)
    assert result == "ok"


# ---------- DENIED scenarios ----------

def test_data_agent_cannot_delete(system):
    decision = system["authz"].authorize(
        "agent-data-01", "delete", Resource("database:sales_db", "database")
    )
    assert decision.allowed is False


def test_support_agent_cannot_read_pii_db(system):
    decision = system["authz"].authorize(
        "agent-support-01", "read", Resource("database:customer_pii_db", "database")
    )
    assert decision.allowed is False


def test_support_agent_can_read_profile_for_current_user(system):
    decision = system["authz"].authorize(
        "agent-support-01",
        "read",
        Resource(
            "database:customer_profile",
            "database",
            attributes={"owner_user_id": "customer-123"},
        ),
        context=RequestContext(user_id="customer-123", session_id="session-1"),
    )
    assert decision.allowed is True
    event = system["audit"].all_events()[-1]
    assert event.context["user_id"] == "customer-123"
    assert event.context["session_id"] == "session-1"
    assert event.request_id


def test_support_agent_cannot_read_another_users_profile(system):
    decision = system["authz"].authorize(
        "agent-support-01",
        "read",
        Resource(
            "database:customer_profile",
            "database",
            attributes={"owner_user_id": "customer-456"},
        ),
        context=RequestContext(user_id="customer-123"),
    )
    assert decision.allowed is False


def test_support_agent_cannot_call_refund_tool(system):
    with pytest.raises(ToolAccessDenied):
        system["tools"].call("agent-support-01", "issue_refund")


def test_direct_delegation_to_billing_agent_is_denied(system):
    decision = system["a2a"].authorize_delegation(
        "agent-support-01", "agent-billing-01", task="issue_refund"
    )
    assert decision.allowed is False


def test_delegation_to_suspended_agent_is_denied(system):
    system["registry"].suspend("agent-data-01", reason="test")
    decision = system["a2a"].authorize_delegation(
        "agent-orch-01", "agent-data-01", task="run_report"
    )
    assert decision.allowed is False


def test_unknown_agent_is_denied(system):
    decision = system["authz"].authorize(
        "agent-ghost-99", "read", Resource("database:sales_db", "database")
    )
    assert decision.allowed is False


def test_billing_agent_over_risk_budget_denied(system):
    ctx = RequestContext(extra={"risk_score": 9})
    decision = system["authz"].authorize(
        "agent-billing-01", "invoke", Resource("tool:issue_refund", "tool"), context=ctx
    )
    assert decision.allowed is False


# ---------- PRIVILEGE ESCALATION scenarios ----------

def test_repeated_denied_attempts_get_flagged(system):
    authz = system["authz"]
    last_decision = None
    for _ in range(3):
        last_decision = authz.authorize(
            "agent-rogue-01", "delete", Resource("database:customer_pii_db", "database")
        )
    assert "repeated_denied_attempts" in last_decision.risk_flags


def test_repeated_denied_attempts_trigger_auto_suspend(system):
    authz = system["authz"]
    registry = system["registry"]
    for _ in range(5):
        authz.authorize(
            "agent-rogue-01", "delete", Resource("database:customer_pii_db", "database")
        )
    rogue = registry.get("agent-rogue-01")
    assert rogue.status.value == "suspended"


def test_successful_requests_age_out_old_denials(system):
    authz = system["authz"]
    for _ in range(2):
        authz.authorize(
            "agent-rogue-01", "delete", Resource("database:customer_pii_db", "database")
        )
    for _ in range(3):
        authz.authorize(
            "agent-rogue-01", "invoke", Resource("tool:create_ticket", "tool")
        )
    decision = authz.authorize(
        "agent-rogue-01", "delete", Resource("database:customer_pii_db", "database")
    )
    assert "repeated_denied_attempts" not in decision.risk_flags
    assert system["authz"].escalation_detector.deny_count("agent-rogue-01") == 2


def test_suspended_agent_is_blocked_from_further_access(system):
    authz = system["authz"]
    registry = system["registry"]
    registry.suspend("agent-rogue-01", reason="test")
    decision = authz.authorize(
        "agent-rogue-01", "read", Resource("database:sales_db", "database")
    )
    assert decision.allowed is False
    assert "suspended" in decision.reason


def test_high_privilege_action_on_admin_resource_is_flagged(system):
    decision = system["authz"].authorize(
        "agent-support-01", "delete",
        Resource("database:sales_db", "database",
                 attributes={"tier": "admin", "allowed_roles": ["billing_agent"]}),
    )
    assert "high_privilege_action_on_admin_resource" in decision.risk_flags
    decision = system["authz"].authorize(
        "agent-support-01", "invoke",
        Resource(
            "tool:issue_refund",
            "tool",
            attributes={"tier": "admin", "allowed_roles": ["billing_agent"]},
        ),
    )
    assert "high_privilege_action_on_admin_resource" in decision.risk_flags


def test_audit_log_captures_all_decisions(system):
    authz = system["authz"]
    authz.authorize("agent-data-01", "read", Resource("database:sales_db", "database"))
    authz.authorize("agent-data-01", "delete", Resource("database:sales_db", "database"))
    events = system["audit"].all_events()
    assert len(events) >= 2
    assert any(not e.allowed for e in events)
    assert any(e.allowed for e in events)
    assert all(e.request_id for e in events)


def test_unknown_tool_attempt_is_denied_and_audited(system):
    with pytest.raises(ToolAccessDenied):
        system["tools"].call("agent-support-01", "unregistered_tool")
    event = system["audit"].all_events()[-1]
    assert event.resource_id == "tool:unregistered_tool"
    assert event.allowed is False


def test_tool_registration_cannot_be_overwritten(system):
    with pytest.raises(ValueError, match="already registered"):
        system["tools"].register_tool("create_ticket", lambda **kw: "replaced")
