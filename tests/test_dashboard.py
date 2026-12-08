from fastapi.testclient import TestClient
import hashlib
from datetime import timedelta
import uuid
from urllib.parse import parse_qs, urlparse

import dashboard
from dashboard import ADMIN_API_KEY, app


client = TestClient(app)
ADMIN_HEADERS = {"Authorization": f"Bearer {ADMIN_API_KEY}"}


def test_dashboard_serves_browser_console():
    response = client.get("/")
    assert response.status_code == 200
    assert "Authorization overview" in response.text
    assert "Decision simulator" in response.text


def test_dashboard_sections_have_individual_page_routes():
    for path in ("/overview", "/agents", "/simulator", "/policies", "/security", "/audit"):
        response = client.get(path)
        assert response.status_code == 200
        assert f'href="{path}"' in response.text


def test_overview_exposes_agents_policies_and_metrics():
    response = client.get("/api/overview", headers=ADMIN_HEADERS)
    assert response.status_code == 200
    data = response.json()
    ids = {agent["agent_id"] for agent in data["agents"]}
    assert {
        "agent-data-01",
        "agent-support-01",
        "agent-billing-01",
        "agent-orch-01",
        "agent-rogue-01",
    } <= ids
    assert data["policies"]
    assert {"roles", "actions", "resources", "conditions"} <= data["policies"][0].keys()
    assert data["metrics"]["active_agents"] >= 5


def test_security_posture_is_admin_only_and_does_not_expose_secrets():
    assert client.get("/api/security-posture").status_code == 401
    response = client.get("/api/security-posture", headers=ADMIN_HEADERS)
    assert response.status_code == 200
    data = response.json()
    check_ids = {check["id"] for check in data["checks"]}
    assert {"admin_key", "database", "agent_credentials", "operator_identity"} <= check_ids
    assert data["summary"]["passing"] + data["summary"]["attention"] == len(data["checks"])
    assert ADMIN_API_KEY not in response.text


def test_decision_simulator_allows_permitted_read():
    response = client.post(
        "/api/authorize",
        json={
            "agent_id": "agent-data-01",
            "action": "read",
            "resource_id": "database:sales_db",
            "resource_type": "database",
        },
        headers=ADMIN_HEADERS,
    )
    assert response.status_code == 200
    assert response.json()["allowed"] is True
    assert response.json()["matched_policy_id"] == "pol-data-read"


def test_decision_simulator_denies_pii_access():
    response = client.post(
        "/api/authorize",
        json={
            "agent_id": "agent-support-01",
            "action": "read",
            "resource_id": "database:customer_pii_db",
            "resource_type": "database",
        },
        headers=ADMIN_HEADERS,
    )
    assert response.status_code == 200
    assert response.json()["allowed"] is False


def test_dashboard_delegation_scenario_checks_target_attributes():
    response = client.post("/api/scenarios/delegation", headers=ADMIN_HEADERS)
    assert response.status_code == 200
    assert response.json()["results"][0]["allowed"] is True


def test_protected_tool_is_executed_only_after_authorization():
    response = client.post(
        "/api/authorize",
        json={
            "agent_id": "agent-support-01",
            "action": "invoke",
            "resource_id": "tool:create_ticket",
            "resource_type": "tool",
        },
        headers=ADMIN_HEADERS,
    )
    assert response.status_code == 200
    assert response.json()["allowed"] is True
    assert "Ticket created" in response.json()["tool_output"]


def test_audit_endpoint_returns_structured_request_ids():
    response = client.get("/api/audit?limit=10", headers=ADMIN_HEADERS)
    assert response.status_code == 200
    events = response.json()
    assert events
    assert all(event["request_id"] for event in events)


def test_unknown_scenario_is_rejected():
    response = client.post(
        "/api/scenarios/does-not-exist", headers=ADMIN_HEADERS
    )
    assert response.status_code == 404


def test_admin_dashboard_requires_authentication():
    assert client.get("/api/overview").status_code == 401
    assert client.get(
        "/api/overview", headers={"Authorization": "Bearer wrong-key"}
    ).status_code == 401


def test_login_rejects_invalid_admin_key():
    response = client.post("/api/login", json={"api_key": "invalid"})
    assert response.status_code == 401


def test_signup_creates_read_only_account_and_keeps_admin_actions_protected():
    email = f"viewer-{uuid.uuid4().hex[:12]}@example.com"
    signup = client.post(
        "/api/auth/signup",
        json={
            "email": email.upper(),
            "display_name": "Dashboard Viewer",
            "password": "correct horse battery staple",
        },
    )
    assert signup.status_code == 200
    result = signup.json()
    assert result["user"]["role"] == "viewer"
    assert result["user"]["email"] == email
    assert "password" not in result["user"]
    token = result["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    overview = client.get("/api/overview", headers=headers)
    assert overview.status_code == 200
    assert overview.json()["events"] == []
    assert overview.json()["security_posture"] is None
    assert client.get("/api/agents", headers=headers).status_code == 200
    assert client.get("/api/audit", headers=headers).status_code == 401
    assert client.get("/api/security-posture", headers=headers).status_code == 401
    assert client.post("/api/scenarios/allowed-read", headers=headers).status_code == 401
    assert client.post("/api/agents", headers=headers, json={
        "agent_id": f"viewer-created-{uuid.uuid4().hex[:8]}",
        "name": "Unauthorized agent",
        "role": "viewer",
    }).status_code == 401
    assert client.post("/api/auth/logout", headers=headers).status_code == 200
    assert client.get("/api/overview", headers=headers).status_code == 401

    user = dashboard.store.get_user_by_email(email)
    assert user is not None
    assert "correct horse battery staple" not in user["password_hash"]
    assert user["password_hash"].startswith("pbkdf2_sha256$")


def test_signup_rejects_short_password_and_duplicate_email():
    email = f"duplicate-{uuid.uuid4().hex[:12]}@example.com"
    payload = {
        "email": email,
        "display_name": "Viewer",
        "password": "correct horse battery staple",
    }
    assert client.post("/api/auth/signup", json={**payload, "password": "too-short"}).status_code == 422
    assert client.post("/api/auth/signup", json=payload).status_code == 200
    assert client.post("/api/auth/signup", json=payload).status_code == 409


def test_production_signup_requires_single_use_email_verification(monkeypatch):
    email = f"verify-{uuid.uuid4().hex[:12]}@example.com"
    sent = {}
    monkeypatch.setattr(dashboard, "IS_PRODUCTION", True)
    monkeypatch.setattr(dashboard, "SMTP_HOST", "smtp.example.com")
    monkeypatch.setattr(dashboard, "SMTP_FROM_EMAIL", "sentinel@example.com")
    monkeypatch.setattr(dashboard, "PUBLIC_BASE_URL", "https://sentinel.example.com")
    monkeypatch.setattr(
        dashboard,
        "_send_email_verification",
        lambda recipient, link: sent.update(recipient=recipient, link=link),
    )
    payload = {
        "email": email,
        "display_name": "Verified Viewer",
        "password": "correct horse battery staple",
    }

    signup = client.post("/api/auth/signup", json=payload)
    assert signup.status_code == 200
    assert signup.json()["verification_required"] is True
    assert "access_token" not in signup.json()
    assert sent["recipient"] == email
    token = parse_qs(urlparse(sent["link"]).fragment)["verify_token"][0]
    assert client.post("/api/auth/login", json={
        "email": email,
        "password": payload["password"],
    }).status_code == 401

    verified = client.post("/api/auth/verify-email", json={"token": token})
    assert verified.status_code == 200
    assert verified.json()["email_verified"] is True
    assert client.post("/api/auth/verify-email", json={"token": token}).status_code == 400
    assert client.post("/api/auth/login", json={
        "email": email,
        "password": payload["password"],
    }).status_code == 200


def test_resend_verification_is_generic_and_rate_limited(monkeypatch):
    email = f"resend-{uuid.uuid4().hex[:12]}@example.com"
    sent = []
    monkeypatch.setattr(dashboard, "IS_PRODUCTION", True)
    monkeypatch.setattr(dashboard, "SMTP_HOST", "smtp.example.com")
    monkeypatch.setattr(dashboard, "SMTP_FROM_EMAIL", "sentinel@example.com")
    monkeypatch.setattr(dashboard, "PUBLIC_BASE_URL", "https://sentinel.example.com")
    monkeypatch.setattr(
        dashboard,
        "_send_email_verification",
        lambda recipient, link: sent.append((recipient, link)),
    )
    signup = client.post(
        "/api/auth/signup",
        json={
            "email": email,
            "display_name": "Pending Viewer",
            "password": "correct horse battery staple",
        },
    )
    assert signup.status_code == 200
    expected_message = (
        "If an unverified account exists for that email, a verification link will be sent."
    )

    resend = client.post("/api/auth/resend-verification", json={"email": email})
    missing = client.post(
        "/api/auth/resend-verification",
        json={"email": f"missing-{uuid.uuid4().hex[:12]}@example.com"},
    )
    assert resend.json() == missing.json() == {"message": expected_message}
    assert len(sent) == 1
    user = dashboard.store.get_user_by_email(email)
    assert user is not None
    dashboard.store.delete_user(user["user_id"])


def test_expired_user_sessions_cannot_access_dashboard(monkeypatch):
    monkeypatch.setattr(dashboard, "USER_SESSION_TTL", timedelta(seconds=-1))
    signup = client.post(
        "/api/auth/signup",
        json={
            "email": f"expired-{uuid.uuid4().hex[:12]}@example.com",
            "display_name": "Expired Viewer",
            "password": "correct horse battery staple",
        },
    ).json()
    headers = {"Authorization": f"Bearer {signup['access_token']}"}
    assert client.get("/api/overview", headers=headers).status_code == 401


def test_password_reset_link_is_single_use_and_revokes_existing_sessions():
    email = f"reset-{uuid.uuid4().hex[:12]}@example.com"
    initial_password = "original password 123"
    signup = client.post(
        "/api/auth/signup",
        json={
            "email": email,
            "display_name": "Reset User",
            "password": initial_password,
        },
    ).json()
    session_hash = hashlib.sha256(signup["access_token"].encode()).hexdigest()

    response = client.post("/api/auth/forgot-password", json={"email": email.upper()})
    assert response.status_code == 200
    assert response.json()["message"].startswith("If an account exists")
    reset_link = response.json()["development_reset_url"]
    token = parse_qs(urlparse(reset_link).fragment)["reset_token"][0]

    changed = client.post(
        "/api/auth/reset-password",
        json={"token": token, "password": "replacement password 456"},
    )
    assert changed.status_code == 200
    assert dashboard.store.get_user_for_session(session_hash) is None
    assert client.post("/api/auth/reset-password", json={
        "token": token,
        "password": "another replacement 789",
    }).status_code == 400
    assert client.post("/api/auth/login", json={
        "email": email,
        "password": initial_password,
    }).status_code == 401
    assert client.post("/api/auth/login", json={
        "email": email,
        "password": "replacement password 456",
    }).status_code == 200


def test_production_password_reset_sends_link_without_returning_token(monkeypatch):
    email = f"mail-reset-{uuid.uuid4().hex[:12]}@example.com"
    client.post(
        "/api/auth/signup",
        json={
            "email": email,
            "display_name": "Mail User",
            "password": "correct horse battery staple",
        },
    )
    sent = {}
    monkeypatch.setattr(dashboard, "IS_PRODUCTION", True)
    monkeypatch.setattr(dashboard, "SMTP_HOST", "smtp.example.com")
    monkeypatch.setattr(dashboard, "SMTP_FROM_EMAIL", "sentinel@example.com")
    monkeypatch.setattr(dashboard, "PUBLIC_BASE_URL", "https://sentinel.example.com")
    monkeypatch.setattr(
        dashboard,
        "_send_password_reset",
        lambda recipient, link: sent.update(recipient=recipient, link=link),
    )

    response = client.post("/api/auth/forgot-password", json={"email": email})
    assert response.status_code == 200
    assert "development_reset_url" not in response.json()
    assert response.json()["message"].startswith("If an account exists")
    assert sent["recipient"] == email
    assert sent["link"].startswith("https://sentinel.example.com/#reset_token=")


def test_agent_api_key_is_bound_to_its_identity():
    agent_id = f"test-agent-{uuid.uuid4().hex[:12]}"
    created = client.post(
        "/api/agents",
        headers=ADMIN_HEADERS,
        json={"agent_id": agent_id, "name": "Test Agent", "role": "test_role"},
    )
    assert created.status_code == 200
    credential = created.json()["api_key"]
    body = {
        "agent_id": agent_id,
        "action": "read",
        "resource_id": "database:sales_db",
        "resource_type": "database",
    }
    authorized = client.post(
        "/v1/authorize",
        headers={"Authorization": f"Bearer {credential}"},
        json=body,
    )
    assert authorized.status_code == 200
    assert authorized.json()["allowed"] is False
    body["agent_id"] = "agent-data-01"
    mismatched = client.post(
        "/v1/authorize",
        headers={"Authorization": f"Bearer {credential}"},
        json=body,
    )
    assert mismatched.status_code == 401


def test_agent_key_rotation_invalidates_the_previous_key():
    agent_id = f"rotate-agent-{uuid.uuid4().hex[:12]}"
    registered = client.post(
        "/api/agents",
        headers=ADMIN_HEADERS,
        json={"agent_id": agent_id, "name": "Rotatable", "role": "test_role"},
    )
    old_key = registered.json()["api_key"]
    rotated = client.post(
        f"/api/agents/{agent_id}/rotate-key",
        headers=ADMIN_HEADERS,
    )
    assert rotated.status_code == 200
    new_key = rotated.json()["api_key"]
    body = {
        "agent_id": agent_id,
        "action": "read",
        "resource_id": "database:sales_db",
        "resource_type": "database",
    }
    assert client.post(
        "/v1/authorize",
        headers={"Authorization": f"Bearer {old_key}"},
        json=body,
    ).status_code == 401
    assert client.post(
        "/v1/authorize",
        headers={"Authorization": f"Bearer {new_key}"},
        json=body,
    ).status_code == 200


def test_reactivation_rotates_credentials_and_restores_active_status():
    agent_id = f"resume-agent-{uuid.uuid4().hex[:12]}"
    registered = client.post(
        "/api/agents",
        headers=ADMIN_HEADERS,
        json={"agent_id": agent_id, "name": "Recoverable", "role": "test_role"},
    )
    old_key = registered.json()["api_key"]
    suspended = client.post(
        f"/api/agents/{agent_id}/suspend",
        headers=ADMIN_HEADERS,
    )
    assert suspended.json()["status"] == "suspended"
    restored = client.post(
        f"/api/agents/{agent_id}/reactivate",
        headers=ADMIN_HEADERS,
    )
    assert restored.status_code == 200
    new_key = restored.json()["api_key"]
    body = {
        "agent_id": agent_id,
        "action": "read",
        "resource_id": "database:sales_db",
        "resource_type": "database",
    }
    assert client.post(
        "/v1/authorize",
        headers={"Authorization": f"Bearer {old_key}"},
        json=body,
    ).status_code == 401
    assert client.post(
        "/v1/authorize",
        headers={"Authorization": f"Bearer {new_key}"},
        json=body,
    ).status_code == 200


def test_agent_cannot_supply_untrusted_user_or_resource_attributes():
    response = client.post(
        "/v1/authorize",
        headers={"Authorization": "Bearer fake"},
        json={
            "agent_id": "agent-data-01",
            "action": "read",
            "resource_id": "database:sales_db",
            "resource_type": "database",
            "user_id": "forged-user",
            "owner_user_id": "forged-user",
            "risk_score": 0,
        },
    )
    assert response.status_code == 422


def test_security_headers_use_nonce_csp_and_no_store():
    response = client.get("/")
    nonce = response.headers["content-security-policy"].split("nonce-")[1].split("'")[0]
    assert response.headers["x-frame-options"] == "DENY"
    assert "'unsafe-inline'" not in response.headers["content-security-policy"]
    assert f'<script nonce="{nonce}">' in response.text


def test_dashboard_uses_graphite_violet_and_coral_palette():
    response = client.get("/")
    assert "--bg:#111116" in response.text
    assert "--navy:#17151e" in response.text
    assert "--cyan:#a277ff" in response.text
    assert "--red:#ff7f79" in response.text
    assert "Authenticated administrator" in response.text
    assert "color-scheme:dark" in response.text
