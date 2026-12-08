"""Local web dashboard for the agent authorization prototype."""
from __future__ import annotations

from dataclasses import asdict
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
import hashlib
import hmac
import logging
import os
from pathlib import Path
import secrets
import smtplib
import ssl
from typing import Literal, Optional
from urllib.parse import quote

import uvicorn
from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.exc import IntegrityError, SQLAlchemyError

from main import build_system, register_demo_tools
from src import Agent, AgentStatus, RequestContext, Resource, ToolAccessDenied
from src.storage import SQLStore


ROOT = Path(__file__).resolve().parent
logger = logging.getLogger(__name__)
APP_ENV = os.getenv("APP_ENV", "development").lower()
if APP_ENV not in {"development", "production"}:
    raise RuntimeError("APP_ENV must be either 'development' or 'production'")
IS_PRODUCTION = APP_ENV == "production"
DEFAULT_DEV_ADMIN_KEY = "local-development-only-change-me"
ADMIN_API_KEY = os.getenv("ADMIN_API_KEY", DEFAULT_DEV_ADMIN_KEY)
DATABASE_URL = os.getenv("DATABASE_URL", f"sqlite:///{ROOT / 'data' / 'sentinel.db'}")
SMTP_HOST = os.getenv("SMTP_HOST", "").strip()
SMTP_PORT = int(os.getenv("SMTP_PORT", "587"))
SMTP_USERNAME = os.getenv("SMTP_USERNAME", "").strip()
SMTP_PASSWORD = os.getenv("SMTP_PASSWORD", "")
SMTP_FROM_EMAIL = os.getenv("SMTP_FROM_EMAIL", "").strip()
SMTP_STARTTLS = os.getenv("SMTP_STARTTLS", "true").lower() in {"1", "true", "yes"}
PUBLIC_BASE_URL = os.getenv("PUBLIC_BASE_URL", "").rstrip("/")
USER_SESSION_TTL = timedelta(hours=8)
PASSWORD_RESET_TTL = timedelta(minutes=30)
EMAIL_VERIFICATION_TTL = timedelta(hours=24)
DEMO_SEED = os.getenv("DEMO_SEED", "false" if IS_PRODUCTION else "true").lower() in {
    "1", "true", "yes"
}

if IS_PRODUCTION:
    if not ADMIN_API_KEY or ADMIN_API_KEY == DEFAULT_DEV_ADMIN_KEY or len(ADMIN_API_KEY) < 32:
        raise RuntimeError("Production requires ADMIN_API_KEY with at least 32 characters")
    if not DATABASE_URL.startswith(("postgresql://", "postgresql+psycopg://")):
        raise RuntimeError("Production requires PostgreSQL through DATABASE_URL")
    if DEMO_SEED:
        raise RuntimeError("DEMO_SEED must be disabled in production")
    if not SMTP_HOST or not SMTP_FROM_EMAIL or not PUBLIC_BASE_URL.startswith("https://"):
        raise RuntimeError(
            "Production requires SMTP_HOST, SMTP_FROM_EMAIL, and an HTTPS PUBLIC_BASE_URL"
        )
    if not SMTP_STARTTLS:
        raise RuntimeError("Production SMTP connections must use STARTTLS")
if bool(SMTP_USERNAME) != bool(SMTP_PASSWORD):
    raise RuntimeError("SMTP_USERNAME and SMTP_PASSWORD must be configured together")
if SMTP_HOST and (not SMTP_FROM_EMAIL or not PUBLIC_BASE_URL):
    raise RuntimeError("SMTP requires SMTP_FROM_EMAIL and PUBLIC_BASE_URL")

store = SQLStore(DATABASE_URL)
if not IS_PRODUCTION:
    store.initialize()
registry, authz, a2a, tools, audit = build_system(
    registry_store=store,
    audit_store=store,
)
if DEMO_SEED:
    for demo_agent in (
        Agent("agent-data-01", "SalesReportBot", role="data_agent"),
        Agent("agent-support-01", "HelpDeskBot", role="support_agent"),
        Agent("agent-billing-01", "RefundBot", role="billing_agent"),
        Agent("agent-orch-01", "OrchestratorBot", role="orchestrator_agent"),
        Agent("agent-rogue-01", "UnverifiedScraperBot", role="support_agent"),
    ):
        if registry.get(demo_agent.agent_id) is None:
            registry.register(demo_agent)
if DEMO_SEED:
    register_demo_tools(tools)

app = FastAPI(
    title="Sentinel Agent Authorization",
    description="Local dashboard and API for the agent authorization prototype.",
    version="0.2.0",
    docs_url=None if IS_PRODUCTION else "/docs",
    redoc_url=None if IS_PRODUCTION else "/redoc",
)


class AuthorizationInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    agent_id: str = Field(min_length=1, max_length=100)
    action: str = Field(min_length=1, max_length=40)
    resource_id: str = Field(min_length=1, max_length=200)
    resource_type: Literal["database", "tool", "api", "agent", "file"]
    user_id: Optional[str] = Field(default=None, max_length=100)
    session_id: Optional[str] = Field(default="dashboard-session", max_length=100)
    risk_score: int = Field(default=0, ge=0, le=100)
    owner_user_id: Optional[str] = Field(default=None, max_length=100)


class AgentAuthorizationInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    agent_id: str = Field(min_length=1, max_length=100)
    action: str = Field(min_length=1, max_length=40)
    resource_id: str = Field(min_length=1, max_length=200)
    resource_type: Literal["database", "tool", "api", "agent", "file"]


class LoginInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    api_key: str = Field(min_length=1, max_length=512)


class UserSignupInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    email: str = Field(
        min_length=5,
        max_length=254,
        pattern=r"^[^@\s]+@[^@\s]+\.[^@\s]+$",
    )
    display_name: str = Field(min_length=1, max_length=120)
    password: str = Field(min_length=12, max_length=128)


class UserLoginInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    email: str = Field(min_length=5, max_length=254)
    password: str = Field(min_length=1, max_length=128)


class ForgotPasswordInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    email: str = Field(
        min_length=5,
        max_length=254,
        pattern=r"^[^@\s]+@[^@\s]+\.[^@\s]+$",
    )


class ResetPasswordInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    token: str = Field(min_length=20, max_length=256)
    password: str = Field(min_length=12, max_length=128)


class EmailVerificationInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    token: str = Field(min_length=20, max_length=256)


class AgentRegistrationInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    agent_id: str = Field(min_length=1, max_length=100, pattern=r"^[A-Za-z0-9._:-]+$")
    name: str = Field(min_length=1, max_length=200)
    role: str = Field(min_length=1, max_length=100, pattern=r"^[A-Za-z0-9_-]+$")
    owner_user: Optional[str] = Field(default=None, max_length=200)


def _bearer(authorization: Optional[str]) -> str:
    if not authorization:
        return ""
    scheme, separator, token = authorization.partition(" ")
    return token if separator and scheme.lower() == "bearer" else ""


def require_admin(authorization: Optional[str]) -> None:
    token = _bearer(authorization)
    if not token or not hmac.compare_digest(token, ADMIN_API_KEY):
        raise HTTPException(
            status_code=401,
            detail="Admin authentication required",
            headers={"WWW-Authenticate": "Bearer"},
        )


def _password_hash(password: str) -> str:
    salt = secrets.token_bytes(16)
    iterations = 600_000
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, iterations)
    return f"pbkdf2_sha256${iterations}${salt.hex()}${digest.hex()}"


def _verify_password(password: str, stored_hash: str) -> bool:
    try:
        algorithm, iteration_text, salt_hex, digest_hex = stored_hash.split("$", 3)
        iterations = int(iteration_text)
        if algorithm != "pbkdf2_sha256" or not 100_000 <= iterations <= 2_000_000:
            return False
        expected = bytes.fromhex(digest_hex)
        actual = hashlib.pbkdf2_hmac(
            "sha256", password.encode(), bytes.fromhex(salt_hex), iterations
        )
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(actual, expected)


DUMMY_PASSWORD_HASH = _password_hash(secrets.token_urlsafe(24))


def _public_user(user: dict) -> dict:
    return {
        "user_id": user["user_id"],
        "email": user["email"],
        "display_name": user["display_name"],
        "role": "viewer",
    }


def _new_user_session(user: dict) -> dict:
    token = secrets.token_urlsafe(32)
    expires_at = datetime.now(timezone.utc) + USER_SESSION_TTL
    store.create_user_session(
        user["user_id"], hashlib.sha256(token.encode()).hexdigest(), expires_at
    )
    return {
        "access_token": token,
        "token_type": "bearer",
        "expires_at": expires_at.isoformat(),
        "user": _public_user(user),
    }


def _dashboard_identity(authorization: Optional[str]) -> dict:
    token = _bearer(authorization)
    if token and hmac.compare_digest(token, ADMIN_API_KEY):
        return {"role": "admin"}
    if token:
        user = store.get_user_for_session(hashlib.sha256(token.encode()).hexdigest())
        if user:
            return {"role": user["role"], **_public_user(user)}
    raise HTTPException(
        status_code=401,
        detail="Sign in to access the dashboard",
        headers={"WWW-Authenticate": "Bearer"},
    )


def require_dashboard_access(authorization: Optional[str]) -> dict:
    return _dashboard_identity(authorization)


def _send_email(email: str, subject: str, content: str) -> None:
    message = EmailMessage()
    message["Subject"] = subject
    message["From"] = SMTP_FROM_EMAIL
    message["To"] = email
    message.set_content(content)
    with smtplib.SMTP(SMTP_HOST, SMTP_PORT, timeout=10) as smtp:
        smtp.ehlo()
        if SMTP_STARTTLS:
            smtp.starttls(context=ssl.create_default_context())
            smtp.ehlo()
        if SMTP_USERNAME:
            smtp.login(SMTP_USERNAME, SMTP_PASSWORD)
        smtp.send_message(message)


def _send_password_reset(email: str, reset_url: str) -> None:
    _send_email(
        email,
        "Reset your Sentinel password",
        "A password reset was requested for your Sentinel account.\n\n"
        f"Use this one-time link within 30 minutes:\n{reset_url}\n\n"
        "If you did not request this, you can ignore this message.",
    )


def _send_email_verification(email: str, verification_url: str) -> None:
    _send_email(
        email,
        "Verify your Sentinel account",
        "A Sentinel account was created using this email address.\n\n"
        f"Verify your email within 24 hours:\n{verification_url}\n\n"
        "If you did not create this account, you can ignore this message.",
    )


def require_agent(agent_id: str, authorization: Optional[str]) -> None:
    token = _bearer(authorization)
    if not token or not store.verify_api_key(agent_id, hashlib.sha256(token.encode()).hexdigest()):
        raise HTTPException(
            status_code=401,
            detail="Valid credentials for this agent are required",
            headers={"WWW-Authenticate": "Bearer"},
        )


@app.middleware("http")
async def secure_response_headers(request: Request, call_next):
    nonce = secrets.token_urlsafe(18)
    request.state.csp_nonce = nonce
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    response.headers["Content-Security-Policy"] = (
        f"default-src 'self'; img-src 'self' data:; style-src 'self' 'nonce-{nonce}'; "
        f"script-src 'self' 'nonce-{nonce}'; connect-src 'self'; object-src 'none'; "
        "base-uri 'self'; frame-ancestors 'none'"
    )
    if request.url.path.startswith("/api/") or request.url.path.startswith("/v1/"):
        response.headers["Cache-Control"] = "no-store"
    return response


@app.get("/healthz", include_in_schema=False)
def healthcheck():
    try:
        with store.engine.connect() as connection:
            connection.exec_driver_sql("SELECT 1")
    except SQLAlchemyError as exc:
        raise HTTPException(status_code=503, detail="Database unavailable") from exc
    return {"status": "ok"}


def _decision_payload(decision, tool_output: Optional[str] = None) -> dict:
    return {
        "allowed": decision.allowed,
        "effect": decision.effect.value,
        "reason": decision.reason,
        "matched_policy_id": decision.matched_policy_id,
        "risk_flags": decision.risk_flags,
        "tool_output": tool_output,
    }


def _authorize(data: AuthorizationInput) -> dict:
    agent = registry.get(data.agent_id)
    if agent is None:
        decision = authz.authorize(
            data.agent_id,
            data.action,
            Resource(data.resource_id, data.resource_type),
            RequestContext(user_id=data.user_id, session_id=data.session_id),
        )
        return _decision_payload(decision)

    context = RequestContext(
        user_id=data.user_id,
        session_id=data.session_id,
        extra={"risk_score": data.risk_score},
    )

    if data.resource_type == "agent":
        target_id = data.resource_id.removeprefix("agent:")
        target = registry.get(target_id)
        resource = Resource(
            data.resource_id,
            data.resource_type,
            attributes={
                "target_role": target.role if target else "unknown",
                "target_status": target.status.value if target else "unknown",
            },
        )
        decision = authz.authorize(data.agent_id, data.action, resource, context)
        return _decision_payload(decision)

    # Registered tools are always enforced by the gateway, which also executes
    # the demo tool only after its authorization decision succeeds.
    if data.resource_type == "tool" and data.action == "invoke":
        tool_name = data.resource_id.removeprefix("tool:")
        decisions = []
        try:
            output = tools.call(
                data.agent_id,
                tool_name,
                context=context,
                on_decision=decisions.append,
            )
        except ToolAccessDenied as exc:
            if not decisions:
                raise RuntimeError("Tool denial produced no authorization decision") from exc
            return _decision_payload(decisions[0])
        if not decisions:
            raise RuntimeError("Tool invocation produced no authorization decision")
        return _decision_payload(decisions[0], tool_output=output)

    attrs = {}
    if data.owner_user_id is not None:
        attrs["owner_user_id"] = data.owner_user_id
    decision = authz.authorize(
        data.agent_id,
        data.action,
        Resource(data.resource_id, data.resource_type, attributes=attrs),
        context,
    )
    return _decision_payload(decision)


@app.get("/", include_in_schema=False)
@app.get("/overview", include_in_schema=False)
@app.get("/simulator", include_in_schema=False)
@app.get("/agents", include_in_schema=False)
@app.get("/policies", include_in_schema=False)
@app.get("/security", include_in_schema=False)
@app.get("/audit", include_in_schema=False)
def dashboard(request: Request):
    html = (ROOT / "static" / "index.html").read_text(encoding="utf-8")
    nonce = request.state.csp_nonce
    html = html.replace("<style>", f'<style nonce="{nonce}">')
    html = html.replace("<script>", f'<script nonce="{nonce}">')
    return HTMLResponse(html, headers={"Cache-Control": "no-store"})


@app.get("/api/overview")
def overview(authorization: Optional[str] = Header(default=None, alias="Authorization")):
    identity = require_dashboard_access(authorization)
    return overview_data(include_sensitive=identity["role"] == "admin")


@app.get("/api/agents")
def agents(authorization: Optional[str] = Header(default=None, alias="Authorization")):
    require_dashboard_access(authorization)
    return overview_data()["agents"]


def overview_data(include_sensitive: bool = True):
    events = audit.all_events() if include_sensitive else []
    return {
        "agents": [
            {
                "agent_id": agent.agent_id,
                "name": agent.name,
                "role": agent.role,
                "status": agent.status.value,
            }
            for agent in registry.list_agents()
        ],
        "policies": [
            {
                "id": policy.id,
                "effect": policy.effect.value,
                "description": policy.description,
                "roles": policy.roles,
                "actions": policy.actions,
                "resources": policy.resources,
                "conditions": policy.conditions,
            }
            for policy in authz.policy_engine.policies
        ],
        "metrics": {
            "total_decisions": store.count_audit_events("authz_decision"),
            "allowed": store.count_audit_events("authz_decision", allowed=True),
            "denied": store.count_audit_events("authz_decision", allowed=False),
            "active_agents": sum(agent.is_active() for agent in registry.list_agents()),
            "alerts": store.count_audit_events("security_alert"),
        },
        "security_posture": security_posture_data() if include_sensitive else None,
        "events": (
            [asdict(event) for event in reversed(events[-30:])]
            if include_sensitive
            else []
        ),
    }


def security_posture_data() -> dict:
    is_postgresql = store.engine.dialect.name == "postgresql"
    admin_key_meets_baseline = (
        len(ADMIN_API_KEY) >= 32 and ADMIN_API_KEY != DEFAULT_DEV_ADMIN_KEY
    )
    checks = [
        {
            "id": "admin_key",
            "title": "Administrator credential",
            "status": "pass" if admin_key_meets_baseline else "attention",
            "detail": (
                "A non-default administrator key meets the 32-character baseline."
                if admin_key_meets_baseline
                else "Replace the development default with a unique random key of at least 32 characters."
            ),
        },
        {
            "id": "database",
            "title": "Production database",
            "status": "pass" if is_postgresql else "attention",
            "detail": (
                "PostgreSQL is configured for persistent deployment."
                if is_postgresql
                else "SQLite is suitable for local evaluation; configure PostgreSQL for deployment."
            ),
        },
        {
            "id": "demo_data",
            "title": "Demo data",
            "status": "attention" if DEMO_SEED else "pass",
            "detail": (
                "Demo identities and tools are enabled; remove them before production use."
                if DEMO_SEED
                else "Demo seeding is disabled."
            ),
        },
        {
            "id": "api_docs",
            "title": "API documentation exposure",
            "status": "attention" if app.docs_url else "pass",
            "detail": (
                "Interactive API docs are available in this environment."
                if app.docs_url
                else "Interactive API docs are disabled."
            ),
        },
        {
            "id": "agent_credentials",
            "title": "Agent credentials",
            "status": "pass",
            "detail": "Agent API credentials are stored as SHA-256 digests, not plaintext keys.",
        },
        {
            "id": "browser_headers",
            "title": "Browser security headers",
            "status": "pass",
            "detail": "Responses use a nonce-based CSP, frame protection, and no-sniff headers.",
        },
        {
            "id": "operator_identity",
            "title": "Operator authentication",
            "status": "attention",
            "detail": "Administrators use the separately configured admin key and user accounts are read-only; SSO and MFA are not implemented.",
        },
        {
            "id": "password_recovery",
            "title": "Password recovery delivery",
            "status": "pass" if SMTP_HOST and SMTP_FROM_EMAIL else "attention",
            "detail": (
                "Time-limited reset links are delivered through the configured SMTP relay."
                if SMTP_HOST and SMTP_FROM_EMAIL
                else "Email delivery is not configured; development shows a local reset link. Configure SMTP before deployment."
            ),
        },
        {
            "id": "email_verification",
            "title": "Signup email verification",
            "status": "pass",
            "detail": "Production accounts require a one-time email verification link before sign-in; local development accounts activate immediately.",
        },
        {
            "id": "authentication_throttling",
            "title": "Authentication rate limiting",
            "status": "attention",
            "detail": "Apply trusted-proxy rate limits to signup, login, and password-reset endpoints.",
        },
        {
            "id": "audit_protection",
            "title": "Audit immutability",
            "status": "attention",
            "detail": "Audit events are persisted, but privileged database operators can still alter records.",
        },
    ]
    return {
        "environment": APP_ENV,
        "database": store.engine.dialect.name,
        "checks": checks,
        "summary": {
            "passing": sum(check["status"] == "pass" for check in checks),
            "attention": sum(check["status"] == "attention" for check in checks),
        },
    }


@app.get("/api/security-posture")
def security_posture(
    authorization: Optional[str] = Header(default=None, alias="Authorization"),
):
    require_admin(authorization)
    return security_posture_data()


@app.get("/api/audit")
def audit_events(
    limit: int = 100,
    authorization: Optional[str] = Header(default=None, alias="Authorization"),
):
    require_admin(authorization)
    if not 1 <= limit <= 500:
        raise HTTPException(status_code=422, detail="limit must be between 1 and 500")
    return [asdict(event) for event in reversed(audit.all_events()[-limit:])]


@app.post("/api/authorize")
def authorize(
    data: AuthorizationInput,
    authorization: Optional[str] = Header(default=None, alias="Authorization"),
):
    require_admin(authorization)
    return _authorize(data)


@app.post("/v1/authorize")
def agent_authorize(
    data: AgentAuthorizationInput,
    authorization: Optional[str] = Header(default=None, alias="Authorization"),
):
    require_agent(data.agent_id, authorization)
    agent = registry.get(data.agent_id)
    if agent is None:
        return _decision_payload(
            authz.authorize(
                data.agent_id, data.action, Resource(data.resource_id, data.resource_type)
            )
        )
    if data.resource_type == "agent":
        target = registry.get(data.resource_id.removeprefix("agent:"))
        resource = Resource(
            data.resource_id,
            data.resource_type,
            attributes={
                "target_role": target.role if target else "unknown",
                "target_status": target.status.value if target else "unknown",
            },
        )
    else:
        resource = Resource(data.resource_id, data.resource_type)
    context = RequestContext(user_id=agent.owner_user)
    decision = authz.authorize(data.agent_id, data.action, resource, context)
    return _decision_payload(decision)


@app.post("/api/login")
def login(data: LoginInput):
    if not hmac.compare_digest(data.api_key, ADMIN_API_KEY):
        raise HTTPException(
            status_code=401,
            detail="Invalid admin key",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return {"authenticated": True, "role": "admin"}


@app.post("/api/auth/signup")
def user_signup(data: UserSignupInput):
    email = data.email.strip().lower()
    display_name = data.display_name.strip()
    if not display_name:
        raise HTTPException(status_code=422, detail="Display name is required")
    try:
        user = store.create_user(
            email,
            display_name,
            _password_hash(data.password),
            email_verified=not IS_PRODUCTION,
        )
    except IntegrityError as exc:
        raise HTTPException(status_code=409, detail="An account with this email already exists") from exc
    if IS_PRODUCTION:
        token = secrets.token_urlsafe(32)
        store.create_email_verification(
            user["user_id"],
            hashlib.sha256(token.encode()).hexdigest(),
            EMAIL_VERIFICATION_TTL,
        )
        verification_url = (
            f"{PUBLIC_BASE_URL}/#verify_token={quote(token, safe='')}"
        )
        try:
            _send_email_verification(email, verification_url)
        except (OSError, smtplib.SMTPException) as exc:
            store.delete_user(user["user_id"])
            logger.warning("Account verification email delivery failed: %s", type(exc).__name__)
            raise HTTPException(
                status_code=503, detail="Unable to send a verification email. Try again later."
            ) from exc
        return {
            "verification_required": True,
            "message": "Check your email to verify your account before signing in.",
        }
    return _new_user_session(user)


@app.post("/api/auth/login")
def user_login(data: UserLoginInput):
    email = data.email.strip().lower()
    user = store.get_user_by_email(email)
    stored_hash = user["password_hash"] if user else DUMMY_PASSWORD_HASH
    password_matches = _verify_password(data.password, stored_hash)
    if user is None or not password_matches or not user["email_verified"]:
        raise HTTPException(status_code=401, detail="Invalid email or password")
    return _new_user_session(user)


@app.post("/api/auth/logout")
def user_logout(authorization: Optional[str] = Header(default=None, alias="Authorization")):
    token = _bearer(authorization)
    if token and not hmac.compare_digest(token, ADMIN_API_KEY):
        store.delete_user_session(hashlib.sha256(token.encode()).hexdigest())
    return {"authenticated": False}


@app.post("/api/auth/forgot-password")
def forgot_password(data: ForgotPasswordInput, request: Request):
    email = data.email.strip().lower()
    user = store.get_user_by_email(email)
    response = {"message": "If an account exists for that email, a reset link will be sent."}
    if user is None or not user["email_verified"]:
        return response

    token = secrets.token_urlsafe(32)
    token_hash = hashlib.sha256(token.encode()).hexdigest()
    if not store.create_password_reset(user["user_id"], token_hash, PASSWORD_RESET_TTL):
        return response

    base_url = PUBLIC_BASE_URL or str(request.base_url).rstrip("/")
    reset_link = f"{base_url}/#reset_token={quote(token, safe='')}"
    if not SMTP_HOST:
        if IS_PRODUCTION:
            store.delete_password_reset(token_hash)
            raise HTTPException(status_code=503, detail="Password recovery email is unavailable")
        response["development_reset_url"] = reset_link
        return response

    try:
        _send_password_reset(email, reset_link)
    except (OSError, smtplib.SMTPException) as exc:
        store.delete_password_reset(token_hash)
        logger.warning("Password reset email delivery failed: %s", type(exc).__name__)
    return response


@app.post("/api/auth/verify-email")
def verify_email(data: EmailVerificationInput):
    token_hash = hashlib.sha256(data.token.encode()).hexdigest()
    if not store.verify_user_email(token_hash):
        raise HTTPException(status_code=400, detail="Verification link is invalid or expired")
    return {"email_verified": True}


@app.post("/api/auth/resend-verification")
def resend_verification(data: ForgotPasswordInput):
    email = data.email.strip().lower()
    user = store.get_user_by_email(email)
    response = {
        "message": "If an unverified account exists for that email, a verification link will be sent."
    }
    if user is None or user["email_verified"]:
        return response

    token = secrets.token_urlsafe(32)
    token_hash = hashlib.sha256(token.encode()).hexdigest()
    if not store.create_email_verification(
        user["user_id"], token_hash, EMAIL_VERIFICATION_TTL
    ):
        return response
    verification_url = f"{PUBLIC_BASE_URL}/#verify_token={quote(token, safe='')}"
    try:
        _send_email_verification(email, verification_url)
    except (OSError, smtplib.SMTPException) as exc:
        logger.warning("Account verification email delivery failed: %s", type(exc).__name__)
    return response


@app.post("/api/auth/reset-password")
def reset_password(data: ResetPasswordInput):
    token_hash = hashlib.sha256(data.token.encode()).hexdigest()
    if not store.complete_password_reset(token_hash, _password_hash(data.password)):
        raise HTTPException(status_code=400, detail="Reset link is invalid or expired")
    return {"password_reset": True}


@app.post("/api/agents")
def create_agent(
    data: AgentRegistrationInput,
    authorization: Optional[str] = Header(default=None, alias="Authorization"),
):
    require_admin(authorization)
    if registry.get(data.agent_id) is not None:
        raise HTTPException(status_code=409, detail="Agent ID already exists")
    agent = Agent(
        agent_id=data.agent_id,
        name=data.name,
        role=data.role,
        owner_user=data.owner_user,
    )
    api_key = secrets.token_urlsafe(32)
    try:
        registry.register_with_api_key(agent, hashlib.sha256(api_key.encode()).hexdigest())
    except IntegrityError as exc:
        raise HTTPException(status_code=409, detail="Agent ID already exists") from exc
    return {
        "agent": {
            "agent_id": agent.agent_id,
            "name": agent.name,
            "role": agent.role,
            "status": agent.status.value,
        },
        "api_key": api_key,
        "warning": "Copy this key now. It will not be shown again.",
    }


@app.post("/api/agents/{agent_id}/suspend")
def suspend_agent(
    agent_id: str,
    authorization: Optional[str] = Header(default=None, alias="Authorization"),
):
    require_admin(authorization)
    if registry.get(agent_id) is None:
        raise HTTPException(status_code=404, detail="Agent not found")
    registry.suspend(agent_id, reason="Suspended by administrator")
    store.revoke_api_key(agent_id)
    return {"agent_id": agent_id, "status": AgentStatus.SUSPENDED.value}


@app.post("/api/agents/{agent_id}/rotate-key")
def rotate_agent_key(
    agent_id: str,
    authorization: Optional[str] = Header(default=None, alias="Authorization"),
):
    require_admin(authorization)
    if registry.get(agent_id) is None:
        raise HTTPException(status_code=404, detail="Agent not found")
    if registry.require(agent_id).status != AgentStatus.ACTIVE:
        raise HTTPException(status_code=409, detail="Reactivate the agent before rotating credentials")
    api_key = secrets.token_urlsafe(32)
    store.save_api_key(agent_id, hashlib.sha256(api_key.encode()).hexdigest())
    return {"agent_id": agent_id, "api_key": api_key, "warning": "Copy this key now; it will not be shown again."}


@app.post("/api/agents/{agent_id}/reactivate")
def reactivate_agent(
    agent_id: str,
    authorization: Optional[str] = Header(default=None, alias="Authorization"),
):
    require_admin(authorization)
    agent = registry.get(agent_id)
    if agent is None:
        raise HTTPException(status_code=404, detail="Agent not found")
    if agent.status == AgentStatus.ACTIVE:
        raise HTTPException(status_code=409, detail="Agent is already active")
    if agent.status == AgentStatus.REVOKED:
        raise HTTPException(status_code=409, detail="Revoked agents cannot be reactivated")
    api_key = secrets.token_urlsafe(32)
    registry.reactivate_with_api_key(agent_id, hashlib.sha256(api_key.encode()).hexdigest())
    return {
        "agent_id": agent_id,
        "status": AgentStatus.ACTIVE.value,
        "api_key": api_key,
        "warning": "Copy this new key now. Previous credentials have been invalidated.",
    }


@app.post("/api/scenarios/{scenario_name}")
def run_scenario(
    scenario_name: str,
    authorization: Optional[str] = Header(default=None, alias="Authorization"),
):
    require_admin(authorization)
    if IS_PRODUCTION:
        raise HTTPException(status_code=404, detail="Demo scenarios are disabled")
    scenarios = {
        "allowed-read": [
            AuthorizationInput(
                agent_id="agent-data-01",
                action="read",
                resource_id="database:sales_db",
                resource_type="database",
            )
        ],
        "denied-pii": [
            AuthorizationInput(
                agent_id="agent-support-01",
                action="read",
                resource_id="database:customer_pii_db",
                resource_type="database",
            )
        ],
        "delegation": [
            AuthorizationInput(
                agent_id="agent-orch-01",
                action="delegate",
                resource_id="agent:agent-data-01",
                resource_type="agent",
            )
        ],
        "protected-tool": [
            AuthorizationInput(
                agent_id="agent-support-01",
                action="invoke",
                resource_id="tool:create_ticket",
                resource_type="tool",
            )
        ],
        "escalation": [
            AuthorizationInput(
                agent_id="agent-rogue-01",
                action="delete",
                resource_id="database:customer_pii_db",
                resource_type="database",
            )
            for _ in range(5)
        ],
    }
    if scenario_name not in scenarios:
        raise HTTPException(status_code=404, detail="Unknown demo scenario")

    results = [_authorize(item) for item in scenarios[scenario_name]]
    return {"scenario": scenario_name, "results": results, "overview": overview_data()}


if __name__ == "__main__":
    uvicorn.run(
        "dashboard:app",
        host=os.getenv("HOST", "127.0.0.1" if not IS_PRODUCTION else "0.0.0.0"),
        port=int(os.getenv("PORT", "8080")),
        workers=int(os.getenv("WEB_CONCURRENCY", "1")),
        reload=False,
    )
