# Secure Agent Authorization Framework — Technical Report

## Executive summary

This project implements an authorization framework and operator dashboard for
AI-agent systems. It evaluates whether a registered agent may perform an action
on a resource using its identity and role, a centralized policy bundle, and
trusted request context. Requests fail closed when no policy allows them, and
explicit deny policies override allow policies.

This is an authorization layer, **not an LLM or a complete autonomous agent**.
The included agents and tools are demonstrations. The framework can be
integrated with an LLM agent, company APIs, and data stores, but this prototype
does not itself connect to those real systems.

## Architecture and design

See [architecture.md](./architecture.md) for the architecture diagram. The
implementation consists of:

- A unique agent registry with active, suspended, and revoked states.
- A YAML policy engine with role/action/resource matching, deny-overrides, and
  context conditions such as risk-score ceilings, time ranges, required
  attributes, and user-to-resource ownership checks.
- One authorization service shared by tool and agent-delegation enforcement.
- A tool gateway that invokes its registered tool only after authorization.
- Escalation detection based on privileged actions and denied attempts within a
  rolling per-agent window.
- Structured audit events containing request IDs, decisions, matched policies,
  agent/resource data, and available context.
- A browser dashboard and REST API for authorization simulation, agent
  management, and audit inspection.
- SQL persistence. Local development uses SQLite; the self-hosted deployment
  profile is configured for PostgreSQL, migrations, per-agent credentials, and
  HTTPS through Caddy.

The self-hosted profile requires a separately configured administrator key.
Agent bearer keys are randomly generated, stored as SHA-256 hashes, bound to
one agent identity, and can be rotated or revoked. Database migrations are
versioned with Alembic. The runtime database role cannot update or delete audit
rows; database administrators remain trusted.

## Requirement coverage

| Requirement | Implementation | Assessment |
|---|---|---|
| Agent identity and permissions | Unique agent IDs, roles, status controls, and agent-bound API credentials | Implemented |
| Dynamic authorization | Central service evaluates each action/resource request | Implemented |
| Centralized policies | YAML policy bundle; deny-overrides and default-deny | Implemented |
| Agent-to-agent access | Delegation checks source role and target role/status | Implemented |
| Tool/API access | Tool gateway and authenticated authorization API | Framework implemented; real company tools require integration |
| Context awareness | User, session, time, risk score, resource ownership, and agent/resource attributes | Implemented in policy engine; trusted production context must come from the host application |
| Auditability | Request-level audit records and security alerts persisted by SQL storage | Implemented; not cryptographically immutable |
| Security controls | Unknown/inactive agents denied, credentials bound to agent, probing detection, automatic suspension | Prototype controls implemented |

## Evaluation

Validation run in the project workspace:

- `pytest -q`: **48 passed** (latest full-suite run; dashboard tests also pass after the latest UI changes).
- `python main.py`: completed the demonstration with **22 audit events**, of
  which **17 were denied/violation events**.
- Demonstrated allowed outcomes: data-agent read, owner-matched customer
  profile read, support ticket tool invocation, orchestrator delegation, and a
  low-risk billing refund.
- Demonstrated denied outcomes: cross-user profile access, data deletion,
  support access to the PII database, direct delegation to billing, support
  access to the refund tool, and access after automatic suspension.
- Persistence tests cover agent status, API-key hash verification, audit-event
  retrieval, and bounded escalation outcomes.
- Dashboard API tests verify administrator authentication, agent-bound keys,
  key rotation/reactivation, security headers, request validation, and
  authorization decisions.
- Alembic schema upgrade/downgrade was smoke-tested against temporary SQLite.
- Live local dashboard health, authenticated overview, and unauthenticated
  request rejection were verified.

The expected allow/deny results are asserted in [tests/test_scenarios.py](./tests/test_scenarios.py)
and [tests/test_dashboard.py](./tests/test_dashboard.py). These are functional
prototype tests, not performance, penetration, or compliance certification.

## Limitations and operational boundary

1. **Not an LLM agent:** the five sample identities and demo tools illustrate
   the framework; no model is connected.
2. **No real protected-resource adapter is included:** an integrating service
   must call the authorization API before its actual operation and must not
   perform that operation if authorization is denied or unavailable.
3. **Deployment verification remains outstanding:** Docker was unavailable in
   the development environment, so the full PostgreSQL + API + Caddy HTTPS
   Compose deployment has not been launched end-to-end. The local SQLite path
   and migrations were tested.
4. **Trusted user context:** the production agent endpoint deliberately rejects
   caller-supplied user, resource-owner, and risk fields. A company integration
   must derive these from its authenticated identity/session and trusted
   resource metadata before authorization.
5. **Operator authentication:** the initial self-hosted profile uses a shared
   administrator API key rather than enterprise SSO/OIDC or fine-grained human
   operator roles.
6. **Audit trust:** database permissions reduce accidental or application-level
   audit tampering, but PostgreSQL superusers can still alter records. High
   assurance deployments should export records to independently administered
   immutable storage.
7. **Policy operations:** production policies are loaded from the mounted YAML
   bundle and require a reviewed deployment/restart to change. Policy editing,
   approval workflows, version pinning, and rollback are future work.
8. **Detection and resilience:** escalation detection is a transparent
   threshold heuristic, not behavioral AI. Rate limiting, SSO, high
   availability, encrypted backup/restore drills, metrics/alerting, and
   penetration testing are still needed for a real enterprise rollout.

## Future improvements

- Run the full Compose profile in a Docker-enabled environment and test
  PostgreSQL permissions and TLS renewal.
- Add company identity-provider integration (OIDC/SAML), granular operator
  roles, and mTLS or workload identity for agent services.
- Add reference middleware/SDKs that wrap actual database/API/tool calls and
  fail closed if the authorization service cannot be reached.
- Add signed/versioned policy bundles, policy preview, approvals, and rollback.
- Export audit events to immutable external storage; implement retention,
  backup restoration drills, monitoring, and alerting.
- Conduct independent threat modeling, load testing, and penetration testing
  before using the framework to guard production resources.
