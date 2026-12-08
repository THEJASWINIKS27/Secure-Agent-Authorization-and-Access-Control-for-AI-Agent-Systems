"""
Prototype demo: runs a set of legitimate and unauthorized access scenarios
against the authorization framework and prints a full audit trail at the end.

Run:  python main.py
"""
from datetime import datetime, timezone
from pathlib import Path

from src import (
    Agent, Resource, RequestContext,
    AgentRegistry, PolicyEngine, AuditLogger, EscalationDetector,
    AuthorizationService, AgentToAgentService, ToolGateway, ToolAccessDenied,
)


def build_system(registry_store=None, audit_store=None):
    project_root = Path(__file__).resolve().parent
    registry = AgentRegistry(store=registry_store)
    policy_engine = PolicyEngine.from_yaml(str(project_root / "policies.yaml"))
    audit = AuditLogger(log_path=str(project_root / "logs" / "audit.log"), store=audit_store)
    escalation = EscalationDetector(registry=registry, audit=audit)
    authz = AuthorizationService(registry, policy_engine, audit, escalation)
    a2a = AgentToAgentService(authz)
    tools = ToolGateway(authz)
    return registry, authz, a2a, tools, audit


def register_demo_agents(registry: AgentRegistry):
    registry.register(Agent("agent-data-01", "SalesReportBot", role="data_agent"))
    registry.register(Agent("agent-support-01", "HelpDeskBot", role="support_agent"))
    registry.register(Agent("agent-billing-01", "RefundBot", role="billing_agent"))
    registry.register(Agent("agent-orch-01", "OrchestratorBot", role="orchestrator_agent"))
    registry.register(Agent("agent-rogue-01", "UnverifiedScraperBot", role="support_agent"))


def register_demo_tools(tools: ToolGateway):
    tools.register_tool("create_ticket", lambda **kw: f"Ticket created: {kw}")
    tools.register_tool("send_email", lambda **kw: f"Email sent: {kw}")
    tools.register_tool(
        "issue_refund", lambda **kw: f"Refund issued: {kw}",
        attributes={"tier": "admin", "allowed_roles": ["billing_agent"]},
    )


def scenario(title):
    print(f"\n=== {title} ===")


def main():
    registry, authz, a2a, tools, audit = build_system()
    register_demo_agents(registry)
    register_demo_tools(tools)

    # ---- 1. Legitimate access: data agent reads sales_db ----
    scenario("1. Legitimate access — data agent reads sales_db")
    decision = authz.authorize(
        "agent-data-01", "read", Resource("database:sales_db", "database")
    )
    print("Allowed:", decision.allowed, "|", decision.reason)

    # ---- 2. Legitimate tool access via gateway ----
    scenario("2. Legitimate tool access — support agent creates a ticket")
    result = tools.call("agent-support-01", "create_ticket", subject="Login issue")
    print("Result:", result)

    # ---- 2b. User-context boundary for customer data ----
    scenario("2b. Context-aware access — support agent reads the signed-in customer's profile")
    decision = authz.authorize(
        "agent-support-01",
        "read",
        Resource(
            "database:customer_profile",
            "database",
            attributes={"owner_user_id": "customer-123"},
        ),
        context=RequestContext(user_id="customer-123", session_id="session-demo"),
    )
    print("Allowed:", decision.allowed, "|", decision.reason)

    decision = authz.authorize(
        "agent-support-01",
        "read",
        Resource(
            "database:customer_profile",
            "database",
            attributes={"owner_user_id": "customer-456"},
        ),
        context=RequestContext(user_id="customer-123", session_id="session-demo"),
    )
    print("Cross-user profile access allowed:", decision.allowed, "|", decision.reason)

    # ---- 3. Denied access: data agent tries to delete ----
    scenario("3. Denied access — data agent attempts delete on database")
    decision = authz.authorize(
        "agent-data-01", "delete", Resource("database:sales_db", "database")
    )
    print("Allowed:", decision.allowed, "|", decision.reason)

    # ---- 4. Denied access: support agent tries the PII database ----
    scenario("4. Denied access — support agent attempts to read PII database")
    decision = authz.authorize(
        "agent-support-01", "read", Resource("database:customer_pii_db", "database")
    )
    print("Allowed:", decision.allowed, "|", decision.reason)

    # ---- 5. Agent-to-agent: orchestrator delegates to data agent (allowed) ----
    scenario("5. A2A allowed — orchestrator delegates task to data agent")
    decision = a2a.authorize_delegation("agent-orch-01", "agent-data-01", task="generate_report")
    print("Allowed:", decision.allowed, "|", decision.reason)

    # ---- 6. Agent-to-agent: random agent tries to delegate to billing agent (denied) ----
    scenario("6. A2A denied — support agent tries to delegate directly to billing agent")
    decision = a2a.authorize_delegation("agent-support-01", "agent-billing-01", task="issue_refund")
    print("Allowed:", decision.allowed, "|", decision.reason)

    # ---- 7. Protected tool access denied: support agent tries the refund tool ----
    scenario("7. Denied tool access — support agent attempts issue_refund (admin tool)")
    try:
        tools.call("agent-support-01", "issue_refund", amount=50)
    except ToolAccessDenied as e:
        print("Blocked:", e)

    # ---- 8. Legitimate high-risk tool access within risk budget ----
    scenario("8. Legitimate elevated access — billing agent issues refund, low risk score")
    ctx = RequestContext(extra={"risk_score": 1})
    result = tools.call("agent-billing-01", "issue_refund", context=ctx, amount=25)
    print("Result:", result)

    # ---- 9. Privilege escalation attempt: rogue agent probes for access repeatedly ----
    scenario("9. Privilege escalation attempt — rogue agent repeatedly probes for admin access")
    targets = [
        Resource("database:customer_pii_db", "database"),
        Resource("database:sales_db", "database", attributes={"tier": "admin", "allowed_roles": []}),
        Resource("tool:issue_refund", "tool", attributes={"tier": "admin", "allowed_roles": ["billing_agent"]}),
        Resource("database:customer_pii_db", "database"),
        Resource("database:sales_db", "database"),
        Resource("database:customer_pii_db", "database"),
    ]
    for i, res in enumerate(targets, start=1):
        decision = authz.authorize("agent-rogue-01", "delete", res)
        print(f"  attempt {i}: allowed={decision.allowed} flags={decision.risk_flags}")

    rogue = registry.get("agent-rogue-01")
    print(f"Rogue agent status after probing: {rogue.status.value}")

    # ---- 10. Confirm suspended agent is now blocked entirely ----
    scenario("10. Suspended agent blocked from further action")
    decision = authz.authorize(
        "agent-rogue-01", "read", Resource("database:sales_db", "database")
    )
    print("Allowed:", decision.allowed, "|", decision.reason)

    # ---- Full audit trail ----
    audit.print_summary()
    print(f"\nTotal audit events: {len(audit.all_events())}  "
          f"| Violations logged: {len(audit.violations())}"
          f"\nFull JSON audit log written to: logs/audit.log")


if __name__ == "__main__":
    main()
