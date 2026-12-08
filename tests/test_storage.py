import hashlib

from src import Agent, AgentRegistry, AuditLogger
from src.storage import SQLStore


def test_agents_credentials_audit_and_escalation_outcomes_persist(tmp_path):
    store = SQLStore(f"sqlite:///{(tmp_path / 'sentinel.db').as_posix()}")
    store.initialize()
    try:
        registry = AgentRegistry(store=store)
        agent = Agent("durable-agent-01", "Durable Agent", "analytics")
        secret = "random-one-time-agent-secret"
        registry.register_with_api_key(agent, hashlib.sha256(secret.encode()).hexdigest())
        registry.suspend(agent.agent_id, "test suspension")

        assert AgentRegistry(store=store).require(agent.agent_id).status.value == "suspended"
        assert store.verify_api_key(agent.agent_id, hashlib.sha256(secret.encode()).hexdigest())
        assert not store.verify_api_key(agent.agent_id, hashlib.sha256(b"wrong").hexdigest())

        audit = AuditLogger(str(tmp_path / "unused.jsonl"), store=store)
        event = audit.log_decision(
            "authz_decision",
            agent.agent_id,
            agent.role,
            "read",
            "database:reports",
            False,
            "default deny",
            context={"session_id": "session-1"},
        )
        restored = AuditLogger(str(tmp_path / "unused.jsonl"), store=store)
        assert restored.all_events()[0].request_id == event.request_id
        assert restored.all_events()[0].context["session_id"] == "session-1"

        store.record_outcome(agent.agent_id, True, 3)
        store.record_outcome(agent.agent_id, False, 3)
        store.record_outcome(agent.agent_id, True, 3)
        assert store.count_recent_denials(agent.agent_id, 3) == 2
        for _ in range(10):
            store.record_outcome(agent.agent_id, False, 3)
        assert store.count_outcome_rows(agent.agent_id) == 3
    finally:
        store.close()


def test_initialize_upgrades_existing_local_user_account_schema(tmp_path):
    database_url = f"sqlite:///{(tmp_path / 'legacy.db').as_posix()}"
    legacy_engine = SQLStore(database_url).engine
    with legacy_engine.begin() as connection:
        connection.exec_driver_sql(
            "CREATE TABLE user_accounts ("
            "user_id VARCHAR(36) PRIMARY KEY, email VARCHAR(254) NOT NULL UNIQUE, "
            "display_name VARCHAR(120) NOT NULL, password_hash VARCHAR(256) NOT NULL, "
            "role VARCHAR(20) NOT NULL, created_at DATETIME NOT NULL)"
        )
        connection.exec_driver_sql(
            "INSERT INTO user_accounts "
            "(user_id, email, display_name, password_hash, role, created_at) "
            "VALUES ('legacy-user', 'legacy@example.com', 'Legacy User', "
            "'existing-hash', 'viewer', '2025-01-01 00:00:00')"
        )
    legacy_engine.dispose()

    store = SQLStore(database_url)
    store.initialize()
    try:
        legacy_user = store.get_user_by_email("legacy@example.com")
        assert legacy_user is not None
        assert legacy_user["email_verified"] is False
        assert store.create_user(
            "new@example.com", "New User", "hashed-password", email_verified=True
        )["email_verified"] is True
    finally:
        store.close()
