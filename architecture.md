# System Architecture

```mermaid
flowchart TB
    Browser[Security dashboard]
    Proxy[TLS reverse proxy]
    API[REST API]

    subgraph Agents
        A1[Data Agent]
        A2[Support Agent]
        A3[Billing Agent]
        A4[Orchestrator Agent]
    end

    subgraph AuthzCore [Authorization Service]
        REG[Agent Registry\nidentity + status]
        PE[Policy Engine\nRBAC + ABAC conditions]
        SEC[Escalation Detector\nrisk flags + auto-suspend]
        AUD[Audit Logger\nSQL audit store]
    end

    subgraph Enforcement Points
        TG[Tool Gateway]
        A2A[Agent-to-Agent Service]
    end

    subgraph Protected Resources
        DB[(Databases)]
        TOOLS[Tools / APIs]
        OTHERAGENT[Other Agents]
    end

    A1 -->|action, resource| TG
    A2 -->|action, resource| TG
    A3 -->|action, resource| TG
    A4 -->|delegate| A2A
    Browser --> Proxy --> API
    API -->|authorize / inspect| REG
    API --> TG

    TG --> REG
    TG --> PE
    A2A --> REG
    A2A --> PE

    PE --> SEC
    SEC --> AUD
    REG --> AUD

    TG -->|allowed| TOOLS
    TG -->|allowed| DB
    A2A -->|allowed| OTHERAGENT

    API --> PG[(PostgreSQL\nagent identities + credential hashes)]
    AUD --> PG
```

## Component responsibilities

| Component | File | Requirement satisfied |
|---|---|---|
| `Agent`, `Resource`, `RequestContext` | `src/models.py` | Agent Identity, Context Awareness |
| `AgentRegistry` | `src/agent_registry.py` | Agent Identity (unique IDs, status: active/suspended/revoked) |
| `PolicyEngine`, `Policy`, `policies.yaml` | `src/policy_engine.py` | Policy Enforcement (centralized, configurable, deny-overrides / default-deny) |
| `AuthorizationService` | `src/authz_service.py` | Authorization (single evaluation entry point) |
| `AgentToAgentService` | `src/agent_to_agent.py` | Agent-to-Agent Access Control |
| `ToolGateway` | `src/tool_gateway.py` | Tool/API Access restriction |
| `EscalationDetector` | `src/security.py` | Security — privilege escalation / suspicious behavior detection |
| `AuditLogger`, `AuditEvent` | `src/audit.py` | Auditability |
| `SQLStore` | `src/storage.py` | Durable agent, credential, outcome, and audit-event storage |
| Local REST API and dashboard | `dashboard.py`, `static/index.html` | Interactive operator console and request simulation |

## Decision flow

1. A caller (agent, tool wrapper, or A2A request) calls `AuthorizationService.authorize(agent_id, action, resource, context)`.
2. The service resolves the agent's identity and status from the `AgentRegistry`. Unknown or inactive agents are denied immediately.
3. The `PolicyEngine` evaluates all policies whose `role` / `action` / `resource` glob patterns match the request, then applies any ABAC-style `conditions` (time windows, required attributes, risk-score ceilings).
4. **Deny-overrides, default-deny**: an explicit `deny` match beats any `allow` match; if nothing matches, the request is denied (fail closed).
5. The `EscalationDetector` inspects the decision and the agent's recent history: it flags high-privilege actions on admin-tier resources, flags repeated denials within a rolling authorization window, and auto-suspends an agent that crosses a denial threshold.
6. Every request/decision (including internal security alerts) is written to `AuditLogger`. The self-hosted deployment stores records in PostgreSQL; the local CLI demonstration writes JSON-lines to `logs/audit.log`.

## Threat scenarios demonstrated (`main.py`, `tests/test_scenarios.py`)

- Legitimate role-appropriate access (allow).
- Out-of-role access attempts, e.g. a data agent trying to delete, a support agent touching a PII database (deny).
- Unauthorized delegation between agents (deny).
- Protected tool/API access blocked for a role without permission (deny).
- Context-aware allow: an action permitted only under a risk-score ceiling or time window.
- User-scoped data access: support agents can read a customer profile only when the authenticated context user matches the resource owner.
- Delegation checks the target agent's status; unknown, suspended, and revoked targets do not satisfy the allow policy.
- Privilege escalation: an agent repeatedly probing denied resources gets flagged, then auto-suspended, then fully blocked from any further action — with each step recorded in the audit trail.

## Audit event fields

Each authorization event is emitted as a JSON object on its own line. It includes a unique `request_id`, decision timestamp, agent identity and role, action, resource ID and type, matched policy, decision reason, and available user/session/IP context. Tool-gateway attempts against unregistered names also pass through authorization and produce a default-deny audit event.

## Self-hosted deployment boundary

The Docker Compose profile places PostgreSQL and the API on a private network and publishes only the Caddy HTTPS reverse proxy. PostgreSQL has separate superuser, schema-migration, and runtime credentials; the API container runs with a read-only filesystem and no Linux capabilities. Alembic applies versioned schema changes before the API starts. Production configuration rejects the development key, SQLite, or demo data.
