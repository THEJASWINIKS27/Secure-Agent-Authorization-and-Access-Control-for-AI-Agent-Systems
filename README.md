# Secure Agent Authorization and Access Control for AI Agent Systems

A self-hostable AI-agent authorization framework with agent identity,
centralized policy enforcement (RBAC + ABAC), agent-to-agent access control,
protected tool/API integration, privilege-escalation detection, and an
operator dashboard with a PostgreSQL-backed audit trail.

This directly implements every item in the project's "Core Requirements"
table — see `architecture.md` for the mapping and the diagram.

## Project layout

```
ai_agent_auth/
├── main.py                  # End-to-end allow/deny/escalation demonstration
├── dashboard.py             # Local FastAPI API and browser dashboard
├── policies.yaml            # Centralized, configurable authorization policies
├── requirements.txt
├── requirements-prod.txt     # Runtime-only container dependencies
├── Dockerfile               # Non-root API image
├── docker-compose.yml       # PostgreSQL, API, and HTTPS proxy stack
├── Caddyfile                # TLS reverse-proxy configuration
├── alembic.ini
├── migrations/              # Versioned database schema
├── architecture.md          # Architecture diagram + design write-up (deliverable #1)
├── TECHNICAL_REPORT.md      # Design, requirement mapping, evaluation, limitations
├── static/
│   └── index.html            # Security console UI
├── src/
│   ├── models.py            # Agent, Resource, RequestContext, AuthRequest, AuthDecision
│   ├── agent_registry.py    # Agent Identity requirement
│   ├── policy_engine.py     # Policy Enforcement requirement
│   ├── authz_service.py     # Authorization requirement (central entry point)
│   ├── agent_to_agent.py    # Agent-to-Agent Access requirement
│   ├── tool_gateway.py      # Tool/API Access requirement
│   ├── security.py          # Security / privilege-escalation detection requirement
│   ├── audit.py             # Auditability requirement
│   └── storage.py           # SQLite/PostgreSQL persistence
├── tests/
│   ├── test_scenarios.py    # Policy, access, and escalation evaluation
│   └── test_dashboard.py    # Browser/API contract tests
│   └── test_storage.py      # Persistence and credentials
└── logs/
    └── audit.log            # Local CLI demo JSONL output only
```

## Setup in VS Code

1. Open the `ai_agent_auth` folder in VS Code (`File > Open Folder`).
2. Create and activate a virtual environment (Terminal panel):
   ```bash
   python -m venv .venv
   # Windows:
   .venv\Scripts\activate
   # macOS/Linux:
   source .venv/bin/activate
   ```
3. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```
4. Select the `.venv` interpreter in VS Code (`Ctrl+Shift+P` → "Python: Select Interpreter").

## Open the browser dashboard

For local development:

```bash
pip install -r requirements.txt
python dashboard.py
```

Open `http://127.0.0.1:8080` in your browser. Use **User account → Create account** for a read-only account, or **Administrator** with the development-only key `local-development-only-change-me` for full control. Local accounts are immediately active; local password recovery displays a development-only reset link because no email provider is configured. In VS Code, you can instead select **Run authorization dashboard** from **Run and Debug** (`Ctrl+Shift+D`). The local build stores state in ignored `data/sentinel.db`; sample agents and simulated tools are enabled for evaluation. **Never use the development key, sample agents, or this local configuration in production.**

The operator console has direct, refreshable routes for `/overview`, `/agents`, `/simulator`, `/policies`, `/security`, and `/audit`. The policy center displays the loaded YAML rules and their scopes. The security posture page reports checks based on the active runtime configuration and calls out controls that are not implemented, such as operator SSO/MFA and independently immutable audit storage; it is not a compliance certification. The audit explorer searches the latest 500 persisted events and exports the filtered results as CSV.

## Self-hosted company deployment

The production profile uses PostgreSQL, an isolated runtime database account, schema migrations, an administrator API key, individual agent API keys, and Caddy-managed HTTPS. The API and database are not published directly to the host; only the TLS proxy exposes ports 80/443.

1. Install Docker Engine/Desktop with Compose v2 and configure a DNS name pointing to the host. Allow inbound ports 80 and 443 so Caddy can obtain certificates.
2. Copy `.env.example` to `.env`. Generate **four different** 32-byte random hexadecimal values, one for each secret:

   ```powershell
   Copy-Item .env.example .env
   python -c "import secrets; print(secrets.token_hex(32))"
   ```

   Set unique values for `POSTGRES_SUPERUSER_PASSWORD`, `POSTGRES_MIGRATION_PASSWORD`, `POSTGRES_APP_PASSWORD`, and `ADMIN_API_KEY`. Configure `SMTP_HOST`, `SMTP_PORT`, `SMTP_FROM_EMAIL`, and an HTTPS `PUBLIC_BASE_URL` for account-verification and password-recovery email. Set `SMTP_USERNAME` and `SMTP_PASSWORD` if required by the mail provider. Use the same public host for `SITE_ADDRESS` and `PUBLIC_BASE_URL`. Keep `.env` private and out of source control.
3. Start the stack:

   ```powershell
   docker compose up --build -d
   ```

4. Open `https://<SITE_ADDRESS>` and choose **Administrator** to sign in using `ADMIN_API_KEY` from `.env`. Production signups receive an email verification link before account activation; all public signups create regular read-only accounts and cannot grant administrator privileges. The database migration runs before the API starts. **Production demo seeding is disabled**; add agents from the Agent Registry page. Each generated agent key is shown once—copy it into the company's secret manager.
5. Agents call `POST /v1/authorize` with `Authorization: Bearer <agent-key>` and a JSON body containing `agent_id`, `action`, `resource_id`, and `resource_type`. A key is tied to its registered agent; unknown, revoked, or mismatched credentials fail closed. The endpoint returns a decision; the integrating application must enforce the result before performing the protected operation.
6. Keep policy changes reviewed and restart the API to load the updated mounted `policies.yaml`. Suspend agents from the dashboard to revoke their credentials. Rotate a key by calling the authenticated `POST /api/agents/{agent_id}/rotate-key`; capture the returned key once.

The database is persisted in a Docker volume. User passwords use salted PBKDF2-HMAC-SHA256 hashes; browser sessions, one-time 30-minute password-reset tokens, and 24-hour email-verification tokens are stored as SHA-256 digests. Verification and password-reset links carry their tokens in URL fragments, which browsers do not send to the web server. Pending users can request a new verification email at most once per minute. A successful password reset revokes that account's existing sessions. SMTP delivery is required for verification and password recovery; reset and resend responses do not disclose whether an email belongs to an account or expose tokens in production. The runtime database role is denied update/delete/truncate on audit and escalation-outcome tables; PostgreSQL superusers remain able to alter them. Establish and regularly test encrypted, off-host backups and a retention policy for audit records before a company pilot. For example, use the organization's secret manager for all `.env` values and restrict access to the Docker host and PostgreSQL backups.

## Deploy the dashboard on Vercel

Vercel runs the FastAPI app as a serverless function; it does not run this project's Docker Compose stack, PostgreSQL container, Caddy proxy, or persistent volumes. Use an external PostgreSQL provider and an SMTP relay. The repository includes `app.py` as the Python runtime entrypoint. Local Compose deployment remains available and unchanged.

1. Create a PostgreSQL database with a pooled connection URL for the app. Prefer separate migration-owner and runtime roles; give the runtime role only the access it needs. Neon is one managed PostgreSQL option.
2. Configure an SMTP relay and verify your sender domain. Resend supports SMTP; use `smtp.resend.com`, port `587`, username `resend`, and the SMTP password/API key from that provider. Never put credentials in the repository.
3. Import `THEJASWINIKS27/Secure-Agent-Authorization-and-Access-Control-for-AI-Agent-Systems` in Vercel. Select the repository root as the project root and configure these **Production** environment variables in Vercel Project Settings:

   | Variable | Value |
   | --- | --- |
   | `APP_ENV` | `production` |
   | `ADMIN_API_KEY` | A unique random value of at least 32 characters |
   | `DATABASE_URL` | The runtime-role PostgreSQL URL; use the provider's pooled URL |
   | `DEMO_SEED` | `false` |
   | `SMTP_HOST` | `smtp.resend.com` (or your SMTP provider's host) |
   | `SMTP_PORT` | `587` |
   | `SMTP_USERNAME` | `resend` (or the value from your SMTP provider) |
   | `SMTP_PASSWORD` | The SMTP credential from your provider |
   | `SMTP_FROM_EMAIL` | An address on your verified sender domain |
   | `SMTP_STARTTLS` | `true` |
   | `PUBLIC_BASE_URL` | Your HTTPS Vercel deployment URL |

   Generate an admin key locally with `python -c "import secrets; print(secrets.token_hex(32))"` and enter it directly in Vercel. Do not use the example or local development key. Keep Preview deployments unconfigured or use separate test credentials and a separate database.
4. Before sending production traffic, apply migrations to the database using the migration-owner URL from a trusted local terminal: set `DATABASE_URL` to that URL, run `python -m alembic upgrade head`, then clear the terminal variable. Do not use the runtime-role URL for migrations or commit either URL.
5. Deploy from Vercel and verify `/healthz`, account verification email delivery, and the dashboard. The application stores all persistent state in PostgreSQL; files written to a Vercel function's local filesystem are not durable.

## Security boundary and production status

This is a **production-oriented self-hosted baseline**, not a claim of security certification or a substitute for an organization's security review. It now has separately authenticated administrator and email-verified read-only user accounts, salted password hashes, expiring browser sessions, one-time email password resets, per-agent random credentials stored as SHA-256 hashes, strict request schemas, PostgreSQL persistence, versioned schema migrations, an unprivileged read-only API container, a private database network, and HTTPS reverse-proxy configuration. Read-only accounts share the installation's overview, agent registry, and policy data; audit, security-posture, simulator, and management functions remain administrator-only. Keep TLS enabled, replace all sample secrets, secure backups and host access, monitor logs, configure upstream rate limiting, and perform threat modeling, penetration testing, and operational recovery testing before production use.

The operator interface does not yet implement SSO or MFA, and public self-signup creates read-only accounts for this shared installation rather than isolated tenants. Disable or restrict public account creation at the organization edge if that does not match your access policy. The policy engine still uses a local YAML policy bundle, and the audit database isn't intrinsically immutable against privileged database administrators. Enforcement is effective only when each company integrates `/v1/authorize` into the actual tool/resource execution path and refuses to act on denied or unavailable authorization responses. User identity and resource ownership must come from a trusted company integration—not agent-supplied fields. The sample browser simulator is disabled in production, and `/v1/authorize` intentionally rejects caller-supplied user, risk, and resource-owner attributes.

## Run the demo prototype

```bash
python main.py
```

This will:
- Register five demo agents with different roles (`data_agent`, `support_agent`, `billing_agent`, `orchestrator_agent`).
- Demonstrate legitimate and unauthorized access, user-scoped customer profiles, agent-to-agent delegation, protected tool calls, and a privilege-escalation attempt that gets flagged and auto-suspended.
- Print a full audit summary and write structured JSON events to `logs/audit.log`.

In VS Code, open **Run and Debug** (`Ctrl+Shift+D`) and choose **Run authorization demo**. Choose **Run authorization tests** to run the evaluation suite in the integrated terminal.

## Run the automated evaluation (allow / deny / escalation)

```bash
pytest -v
```

48 tests covering authorization decisions, rolling-window escalation, database persistence, legacy account-schema upgrades, agent-key binding/rotation/reactivation, account signup and role enforcement, production email verification and resend throttling, password recovery, admin authentication, and dashboard/API behavior.

## Extending it

- **Add a new agent role / permission**: add entries to `policies.yaml` — no code changes needed. This is the "centralized, configurable" policy requirement in action.
- **Protect a new tool or API**: call `tool_gateway.register_tool("my_tool", my_function, attributes={...})`, then always invoke it via `tools.call(agent_id, "my_tool", ...)` instead of calling `my_function` directly. Duplicate tool registrations are rejected.
- **Add a new agent**: `registry.register(Agent("agent-id", "Name", role="some_role"))`.
- **Storage**: local runs use SQLite; the company Compose profile uses PostgreSQL. Agent status, hashed agent credentials, audit records, and escalation-window outcomes are persisted through `src/storage.py`.
- **Tighten security**: tune `EscalationDetector.deny_threshold_to_flag` / `deny_threshold_to_suspend` and `window_size` in `main.py`'s `build_system()`. The thresholds are measured against the latest authorization outcomes, so successful requests age out old denials.

## Design notes / limitations (for the technical report deliverable)

- **Fail closed by default**: any request that matches no policy is denied, and an explicit `deny` always overrides an `allow` — standard practice for security-critical authorization.
- **Audit records**: database persistence provides operational durability, not cryptographic tamper evidence. Export records to a separately administered immutable/WORM log service for high-assurance investigations.
- **Escalation detection is heuristic** (denial-count threshold + admin-tier action flagging), not ML-based. It's intentionally simple and explainable — a good place to extend with anomaly detection later.
- **Company integration**: the self-hosted API uses per-agent bearer secrets; enterprises may additionally require mTLS, SSO/OIDC for human operators, secret rotation automation, rate limits, and externally managed immutable audit storage.
