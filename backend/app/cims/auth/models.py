"""One table per credential category (CM2) plus an audit trail. Secrets are ciphertext only.

Times that gate access are epoch seconds so SQLite and PostgreSQL compare them identically.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

from sqlalchemy import (
    JSON,
    CheckConstraint,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
    Uuid,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base

_STATUS = "status IN ('active','revoked','reauth_required')"
_ENV = "environment IN ('sandbox','production')"


def _now() -> datetime:
    return datetime.now(UTC)


class _Credential:
    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    environment: Mapped[str] = mapped_column(String(16), nullable=False)
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="active")
    key_id: Mapped[str] = mapped_column(String(64), nullable=False)
    version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    expires_at: Mapped[float | None] = mapped_column(Float)
    rotated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)


class PlatformCredentialRow(_Credential, Base):
    __tablename__ = "cims_platform_credentials"
    __table_args__ = (
        UniqueConstraint("provider_id", "environment", "auth_type", name="uq_cims_platform_cred"),
        CheckConstraint(_STATUS, name="status"),
        CheckConstraint(_ENV, name="environment"),
        CheckConstraint(
            "auth_type IN ('api_key','oauth2_client','service_account')", name="auth_type"
        ),
    )

    provider_id: Mapped[str] = mapped_column(
        ForeignKey("cims_providers.id", ondelete="CASCADE"), nullable=False
    )
    auth_type: Mapped[str] = mapped_column(String(20), nullable=False)
    secret_ciphertext: Mapped[str] = mapped_column(Text, nullable=False)


class OAuthGrantRow(_Credential, Base):
    __tablename__ = "cims_user_oauth_grants"
    __table_args__ = (
        UniqueConstraint("user_id", "provider_id", "environment", name="uq_cims_oauth_grant"),
        CheckConstraint(_STATUS, name="status"),
        CheckConstraint(_ENV, name="environment"),
    )

    user_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False)
    provider_id: Mapped[str] = mapped_column(
        ForeignKey("cims_providers.id", ondelete="CASCADE"), nullable=False
    )
    access_ciphertext: Mapped[str] = mapped_column(Text, nullable=False)
    refresh_ciphertext: Mapped[str | None] = mapped_column(Text)
    scopes: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    refresh_lease: Mapped[str | None] = mapped_column(String(36))
    refresh_lease_until: Mapped[float] = mapped_column(Float, nullable=False, default=0)


class BrowserSessionRow(_Credential, Base):
    """Holds only an encrypted reference; the Native Browser owns the session material."""

    __tablename__ = "cims_user_browser_sessions"
    __table_args__ = (
        UniqueConstraint("user_id", "provider_id", "environment", name="uq_cims_browser_session"),
        CheckConstraint(_STATUS, name="status"),
        CheckConstraint(_ENV, name="environment"),
    )

    user_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False)
    provider_id: Mapped[str] = mapped_column(
        ForeignKey("cims_providers.id", ondelete="CASCADE"), nullable=False
    )
    ref_ciphertext: Mapped[str] = mapped_column(Text, nullable=False)


class CredentialAuditRow(Base):
    __tablename__ = "cims_credential_audit_events"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    category: Mapped[str] = mapped_column(String(32), nullable=False)
    action: Mapped[str] = mapped_column(String(32), nullable=False)
    outcome: Mapped[str] = mapped_column(String(16), nullable=False)
    reason: Mapped[str | None] = mapped_column(String(64))
    provider_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    subject_id: Mapped[str | None] = mapped_column(String(128))
    correlation_id: Mapped[str] = mapped_column(String(128), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
