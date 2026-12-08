"""SQLAlchemy persistence for agent identities, credential hashes, and audit events."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hmac
from pathlib import Path
from typing import Optional
import uuid

from sqlalchemy import Boolean, DateTime, ForeignKey, Integer, JSON, String, Text, create_engine, delete, func, inspect, select
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, sessionmaker

from .audit import AuditEvent
from .models import Agent, AgentStatus


class Base(DeclarativeBase):
    pass


class AgentRow(Base):
    __tablename__ = "agents"

    agent_id: Mapped[str] = mapped_column(String(100), primary_key=True)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    role: Mapped[str] = mapped_column(String(100), nullable=False, index=True)
    owner_user: Mapped[Optional[str]] = mapped_column(String(200))
    attributes: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    status: Mapped[str] = mapped_column(String(20), nullable=False, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class AgentCredentialRow(Base):
    __tablename__ = "agent_credentials"

    agent_id: Mapped[str] = mapped_column(
        ForeignKey("agents.agent_id", ondelete="CASCADE"), primary_key=True
    )
    key_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    revoked: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)


class AuditRow(Base):
    __tablename__ = "audit_events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    request_id: Mapped[str] = mapped_column(String(36), unique=True, nullable=False, index=True)
    timestamp: Mapped[str] = mapped_column(String(40), nullable=False, index=True)
    event_type: Mapped[str] = mapped_column(String(40), nullable=False, index=True)
    agent_id: Mapped[str] = mapped_column(String(100), nullable=False, index=True)
    role: Mapped[str] = mapped_column(String(100), nullable=False)
    action: Mapped[str] = mapped_column(String(100), nullable=False)
    resource_id: Mapped[str] = mapped_column(String(300), nullable=False)
    allowed: Mapped[bool] = mapped_column(Boolean, nullable=False, index=True)
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    matched_policy_id: Mapped[Optional[str]] = mapped_column(String(200))
    extra: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    context: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    resource_type: Mapped[Optional[str]] = mapped_column(String(100))


class AuthorizationOutcomeRow(Base):
    __tablename__ = "authorization_outcomes"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    agent_id: Mapped[str] = mapped_column(String(100), nullable=False, index=True)
    denied: Mapped[bool] = mapped_column(Boolean, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, index=True
    )


class UserAccountRow(Base):
    __tablename__ = "user_accounts"

    user_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    email: Mapped[str] = mapped_column(String(254), nullable=False, unique=True, index=True)
    display_name: Mapped[str] = mapped_column(String(120), nullable=False)
    password_hash: Mapped[str] = mapped_column(String(256), nullable=False)
    role: Mapped[str] = mapped_column(String(20), nullable=False, default="viewer")
    email_verified: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class UserSessionRow(Base):
    __tablename__ = "user_sessions"

    token_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    user_id: Mapped[str] = mapped_column(
        ForeignKey("user_accounts.user_id", ondelete="CASCADE"), nullable=False, index=True
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class PasswordResetRow(Base):
    __tablename__ = "password_resets"

    token_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    user_id: Mapped[str] = mapped_column(
        ForeignKey("user_accounts.user_id", ondelete="CASCADE"), nullable=False, index=True
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class EmailVerificationRow(Base):
    __tablename__ = "email_verifications"

    token_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    user_id: Mapped[str] = mapped_column(
        ForeignKey("user_accounts.user_id", ondelete="CASCADE"), nullable=False, index=True
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class SQLStore:
    def __init__(self, database_url: str) -> None:
        if database_url.startswith("sqlite:///"):
            db_path = database_url.removeprefix("sqlite:///")
            if db_path != ":memory:":
                Path(db_path).parent.mkdir(parents=True, exist_ok=True)
            connect_args = {"check_same_thread": False}
        else:
            connect_args = {}
        self.engine = create_engine(
            database_url,
            pool_pre_ping=True,
            connect_args=connect_args,
        )
        self._sessions = sessionmaker(self.engine, expire_on_commit=False)

    def initialize(self) -> None:
        Base.metadata.create_all(self.engine)
        # Existing local databases predate email verification and need this additive column.
        columns = {
            column["name"] for column in inspect(self.engine).get_columns("user_accounts")
        }
        if "email_verified" not in columns:
            column_type = UserAccountRow.__table__.c.email_verified.type.compile(
                dialect=self.engine.dialect
            )
            default_value = "FALSE" if self.engine.dialect.name == "postgresql" else "0"
            with self.engine.begin() as connection:
                connection.exec_driver_sql(
                    "ALTER TABLE user_accounts ADD COLUMN email_verified "
                    f"{column_type} NOT NULL DEFAULT {default_value}"
                )

    @staticmethod
    def _agent(row: AgentRow) -> Agent:
        created_at = row.created_at
        if created_at.tzinfo is None:
            created_at = created_at.replace(tzinfo=timezone.utc)
        return Agent(
            agent_id=row.agent_id,
            name=row.name,
            role=row.role,
            owner_user=row.owner_user,
            attributes=dict(row.attributes or {}),
            status=AgentStatus(row.status),
            created_at=created_at,
        )

    def save_agent(self, agent: Agent) -> None:
        with self._sessions.begin() as session:
            row = session.get(AgentRow, agent.agent_id)
            values = {
                "name": agent.name,
                "role": agent.role,
                "owner_user": agent.owner_user,
                "attributes": agent.attributes,
                "status": agent.status.value,
                "created_at": agent.created_at,
            }
            if row is None:
                session.add(AgentRow(agent_id=agent.agent_id, **values))
            else:
                for key, value in values.items():
                    setattr(row, key, value)

    def save_agent_with_api_key(self, agent: Agent, key_hash: str) -> None:
        with self._sessions.begin() as session:
            session.add(
                AgentRow(
                    agent_id=agent.agent_id,
                    name=agent.name,
                    role=agent.role,
                    owner_user=agent.owner_user,
                    attributes=agent.attributes,
                    status=agent.status.value,
                    created_at=agent.created_at,
                )
            )
            session.add(
                AgentCredentialRow(
                    agent_id=agent.agent_id,
                    key_hash=key_hash,
                    created_at=datetime.now(timezone.utc),
                    revoked=False,
                )
            )

    def reactivate_agent_with_api_key(self, agent_id: str, key_hash: str) -> None:
        with self._sessions.begin() as session:
            row = session.get(AgentRow, agent_id)
            if row is None:
                raise KeyError(f"Unknown agent_id '{agent_id}'")
            row.status = AgentStatus.ACTIVE.value
            row.attributes = dict(row.attributes or {})
            row.attributes.pop("suspend_reason", None)
            credential = session.get(AgentCredentialRow, agent_id)
            if credential is None:
                session.add(
                    AgentCredentialRow(
                        agent_id=agent_id,
                        key_hash=key_hash,
                        created_at=datetime.now(timezone.utc),
                        revoked=False,
                    )
                )
            else:
                credential.key_hash = key_hash
                credential.created_at = datetime.now(timezone.utc)
                credential.revoked = False

    def get_agent(self, agent_id: str) -> Optional[Agent]:
        with self._sessions() as session:
            row = session.get(AgentRow, agent_id)
            return self._agent(row) if row else None

    def list_agents(self) -> list[Agent]:
        with self._sessions() as session:
            rows = session.scalars(select(AgentRow).order_by(AgentRow.agent_id)).all()
            return [self._agent(row) for row in rows]

    def save_api_key(self, agent_id: str, key_hash: str) -> None:
        with self._sessions.begin() as session:
            row = session.get(AgentCredentialRow, agent_id)
            if row is None:
                session.add(
                    AgentCredentialRow(
                        agent_id=agent_id,
                        key_hash=key_hash,
                        created_at=datetime.now(timezone.utc),
                        revoked=False,
                    )
                )
            else:
                row.key_hash = key_hash
                row.created_at = datetime.now(timezone.utc)
                row.revoked = False

    def verify_api_key(self, agent_id: str, key_hash: str) -> bool:
        with self._sessions() as session:
            credential = session.get(AgentCredentialRow, agent_id)
            return bool(credential and not credential.revoked and hmac.compare_digest(
                credential.key_hash, key_hash
            ))

    @staticmethod
    def _user_payload(row: UserAccountRow) -> dict:
        return {
            "user_id": row.user_id,
            "email": row.email,
            "display_name": row.display_name,
            "password_hash": row.password_hash,
            "role": row.role,
            "email_verified": row.email_verified,
            "created_at": row.created_at,
        }

    def create_user(
        self, email: str, display_name: str, password_hash: str, email_verified: bool = True
    ) -> dict:
        row = UserAccountRow(
            user_id=str(uuid.uuid4()),
            email=email,
            display_name=display_name,
            password_hash=password_hash,
            role="viewer",
            email_verified=email_verified,
            created_at=datetime.now(timezone.utc),
        )
        with self._sessions.begin() as session:
            session.add(row)
            session.flush()
            return self._user_payload(row)

    def get_user_by_email(self, email: str) -> Optional[dict]:
        with self._sessions() as session:
            row = session.scalar(select(UserAccountRow).where(UserAccountRow.email == email))
            return self._user_payload(row) if row else None

    def create_user_session(self, user_id: str, token_hash: str, expires_at: datetime) -> None:
        with self._sessions.begin() as session:
            session.execute(
                delete(UserSessionRow).where(UserSessionRow.expires_at < datetime.now(timezone.utc))
            )
            session.add(
                UserSessionRow(
                    token_hash=token_hash,
                    user_id=user_id,
                    expires_at=expires_at,
                    created_at=datetime.now(timezone.utc),
                )
            )

    def get_user_for_session(self, token_hash: str) -> Optional[dict]:
        now = datetime.now(timezone.utc)
        with self._sessions() as session:
            row = session.execute(
                select(UserSessionRow, UserAccountRow)
                .join(UserAccountRow, UserSessionRow.user_id == UserAccountRow.user_id)
                .where(UserSessionRow.token_hash == token_hash)
            ).first()
            if row is None:
                return None
            user_session, user = row
            expires_at = user_session.expires_at
            if expires_at.tzinfo is None:
                expires_at = expires_at.replace(tzinfo=timezone.utc)
            if expires_at <= now:
                return None
            return self._user_payload(user)

    def delete_user_session(self, token_hash: str) -> None:
        with self._sessions.begin() as session:
            session.execute(
                delete(UserSessionRow).where(UserSessionRow.token_hash == token_hash)
            )

    def create_password_reset(
        self, user_id: str, token_hash: str, ttl: timedelta = timedelta(minutes=30)
    ) -> bool:
        now = datetime.now(timezone.utc)
        with self._sessions.begin() as session:
            session.execute(
                delete(PasswordResetRow).where(PasswordResetRow.expires_at < now)
            )
            recent = session.scalar(
                select(PasswordResetRow.token_hash)
                .where(
                    PasswordResetRow.user_id == user_id,
                    PasswordResetRow.created_at >= now - timedelta(minutes=1),
                )
                .limit(1)
            )
            if recent:
                return False
            session.execute(
                delete(PasswordResetRow).where(PasswordResetRow.user_id == user_id)
            )
            session.add(
                PasswordResetRow(
                    token_hash=token_hash,
                    user_id=user_id,
                    expires_at=now + ttl,
                    created_at=now,
                )
            )
            return True

    def create_email_verification(
        self, user_id: str, token_hash: str, ttl: timedelta
    ) -> bool:
        now = datetime.now(timezone.utc)
        with self._sessions.begin() as session:
            session.execute(
                delete(EmailVerificationRow).where(EmailVerificationRow.expires_at < now)
            )
            recent = session.scalar(
                select(EmailVerificationRow.token_hash)
                .where(
                    EmailVerificationRow.user_id == user_id,
                    EmailVerificationRow.created_at >= now - timedelta(minutes=1),
                )
                .limit(1)
            )
            if recent:
                return False
            session.execute(
                delete(EmailVerificationRow).where(EmailVerificationRow.user_id == user_id)
            )
            session.add(
                EmailVerificationRow(
                    token_hash=token_hash,
                    user_id=user_id,
                    expires_at=now + ttl,
                    created_at=now,
                )
            )
            return True

    def verify_user_email(self, token_hash: str) -> bool:
        now = datetime.now(timezone.utc)
        with self._sessions.begin() as session:
            verification = session.scalar(
                select(EmailVerificationRow)
                .where(EmailVerificationRow.token_hash == token_hash)
                .with_for_update()
            )
            if verification is None:
                return False
            expires_at = verification.expires_at
            if expires_at.tzinfo is None:
                expires_at = expires_at.replace(tzinfo=timezone.utc)
            if expires_at <= now:
                session.delete(verification)
                return False
            user_id = verification.user_id
            user = session.get(UserAccountRow, user_id)
            if user is None:
                session.delete(verification)
                return False
            user.email_verified = True
            session.execute(
                delete(EmailVerificationRow).where(EmailVerificationRow.user_id == user_id)
            )
            return True

    def delete_password_reset(self, token_hash: str) -> None:
        with self._sessions.begin() as session:
            session.execute(
                delete(PasswordResetRow).where(PasswordResetRow.token_hash == token_hash)
            )

    def complete_password_reset(self, token_hash: str, password_hash: str) -> bool:
        now = datetime.now(timezone.utc)
        with self._sessions.begin() as session:
            reset = session.scalar(
                select(PasswordResetRow)
                .where(PasswordResetRow.token_hash == token_hash)
                .with_for_update()
            )
            if reset is None:
                return False
            expires_at = reset.expires_at
            if expires_at.tzinfo is None:
                expires_at = expires_at.replace(tzinfo=timezone.utc)
            if expires_at <= now:
                session.delete(reset)
                return False
            user_id = reset.user_id
            user = session.get(UserAccountRow, user_id)
            if user is None or not user.email_verified:
                session.delete(reset)
                return False
            user.password_hash = password_hash
            session.execute(
                delete(UserSessionRow).where(UserSessionRow.user_id == user_id)
            )
            session.execute(delete(PasswordResetRow).where(PasswordResetRow.user_id == user_id))
            return True

    def delete_user(self, user_id: str) -> None:
        with self._sessions.begin() as session:
            session.execute(delete(UserSessionRow).where(UserSessionRow.user_id == user_id))
            session.execute(delete(PasswordResetRow).where(PasswordResetRow.user_id == user_id))
            session.execute(
                delete(EmailVerificationRow).where(EmailVerificationRow.user_id == user_id)
            )
            session.execute(delete(UserAccountRow).where(UserAccountRow.user_id == user_id))

    def revoke_api_key(self, agent_id: str) -> None:
        with self._sessions.begin() as session:
            credential = session.get(AgentCredentialRow, agent_id)
            if credential is not None:
                credential.revoked = True

    def record_outcome(self, agent_id: str, denied: bool, window_size: int) -> int:
        with self._sessions.begin() as session:
            session.execute(
                select(AgentRow.agent_id)
                .where(AgentRow.agent_id == agent_id)
                .with_for_update()
            ).one()
            session.add(
                AuthorizationOutcomeRow(
                    agent_id=agent_id,
                    denied=denied,
                    created_at=datetime.now(timezone.utc),
                )
            )
            recent_ids = session.scalars(
                select(AuthorizationOutcomeRow.id)
                .where(AuthorizationOutcomeRow.agent_id == agent_id)
                .order_by(AuthorizationOutcomeRow.id.desc())
                .limit(window_size)
            ).all()
            outcomes = session.scalars(
                select(AuthorizationOutcomeRow.denied)
                .where(AuthorizationOutcomeRow.id.in_(recent_ids))
            ).all()
            session.execute(
                delete(AuthorizationOutcomeRow).where(
                    AuthorizationOutcomeRow.agent_id == agent_id,
                    AuthorizationOutcomeRow.id.not_in(recent_ids),
                )
            )
            return sum(outcomes)

    def count_recent_denials(self, agent_id: str, window_size: int) -> int:
        with self._sessions() as session:
            outcomes = session.scalars(
                select(AuthorizationOutcomeRow.denied)
                .where(AuthorizationOutcomeRow.agent_id == agent_id)
                .order_by(AuthorizationOutcomeRow.id.desc())
                .limit(window_size)
            ).all()
            return sum(outcomes)

    def count_outcome_rows(self, agent_id: str) -> int:
        with self._sessions() as session:
            return session.scalar(
                select(func.count())
                .select_from(AuthorizationOutcomeRow)
                .where(AuthorizationOutcomeRow.agent_id == agent_id)
            ) or 0

    def save_audit_event(self, event: AuditEvent) -> None:
        with self._sessions.begin() as session:
            session.add(
                AuditRow(
                    request_id=event.request_id,
                    timestamp=event.timestamp,
                    event_type=event.event_type,
                    agent_id=event.agent_id,
                    role=event.role,
                    action=event.action,
                    resource_id=event.resource_id,
                    allowed=event.allowed,
                    reason=event.reason,
                    matched_policy_id=event.matched_policy_id,
                    extra=event.extra,
                    context=event.context,
                    resource_type=event.resource_type,
                )
            )

    @staticmethod
    def _audit_event(row: AuditRow) -> AuditEvent:
        return AuditEvent(
            timestamp=row.timestamp,
            request_id=row.request_id,
            event_type=row.event_type,
            agent_id=row.agent_id,
            role=row.role,
            action=row.action,
            resource_id=row.resource_id,
            allowed=row.allowed,
            reason=row.reason,
            matched_policy_id=row.matched_policy_id,
            extra=dict(row.extra or {}),
            context=dict(row.context or {}),
            resource_type=row.resource_type,
        )

    def list_audit_events(self, limit: int = 5000) -> list[AuditEvent]:
        with self._sessions() as session:
            rows = session.scalars(
                select(AuditRow).order_by(AuditRow.id.desc()).limit(limit)
            ).all()
            return [self._audit_event(row) for row in reversed(rows)]

    def count_audit_events(
        self, event_type: Optional[str] = None, allowed: Optional[bool] = None
    ) -> int:
        with self._sessions() as session:
            query = select(func.count()).select_from(AuditRow)
            if event_type is not None:
                query = query.where(AuditRow.event_type == event_type)
            if allowed is not None:
                query = query.where(AuditRow.allowed.is_(allowed))
            return session.scalar(query) or 0

    def close(self) -> None:
        self.engine.dispose()
