"""Persistence for the three CM2 categories. Each store reads exactly one table.

User-owned rows are always filtered by user AND provider AND environment, and the same values
are bound into the ciphertext. Mutations must be authorized by AASF before reaching here.
"""

from __future__ import annotations

import json
import re
import time
import uuid
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.cims.auth.crypto import Ciphertext, EncryptionProvider
from app.cims.auth.models import (
    BrowserSessionRow,
    CredentialAuditRow,
    OAuthGrantRow,
    PlatformCredentialRow,
)
from app.cims.auth.types import (
    CredentialCategory,
    CredentialError,
    CredentialMetadata,
    CredentialStatus,
    Environment,
    Secret,
)

Sessions = async_sessionmaker[AsyncSession]
Clock = Callable[[], float]
# Opaque handle only: no JSON, cookie pairs, spaces or URLs.
_SESSION_REF = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{7,199}$")


class CredentialAudit:
    def __init__(self, sessions: Sessions) -> None:
        self._sessions = sessions

    @staticmethod
    def stage(
        session: AsyncSession,
        category: CredentialCategory,
        action: str,
        provider_id: str,
        *,
        subject_id: str | None,
        correlation_id: str,
        outcome: str = "success",
        reason: str | None = None,
    ) -> None:
        session.add(
            CredentialAuditRow(
                category=category.value,
                action=action,
                outcome=outcome,
                reason=reason,
                provider_id=provider_id,
                subject_id=subject_id,
                correlation_id=correlation_id,
            )
        )

    async def record(
        self, category: CredentialCategory, action: str, provider_id: str, **fields: Any
    ) -> None:
        """Own transaction, so a denial survives the caller's rollback."""
        async with self._sessions.begin() as session:
            self.stage(session, category, action, provider_id, **fields)


class _Store:
    category: CredentialCategory
    model: Any
    cipher_fields: tuple[str, ...]

    def __init__(
        self, sessions: Sessions, encryption: EncryptionProvider, clock: Clock = time.time
    ) -> None:
        self._sessions = sessions
        self._encryption = encryption
        self._clock = clock

    def _context(self, row: Any, field: str) -> tuple[str, ...]:
        owner = str(getattr(row, "user_id", "platform"))
        kind = getattr(row, "auth_type", "")
        return (self.category, owner, row.provider_id, row.environment, kind, str(row.id), field)

    def _seal(self, row: Any, field: str, plaintext: str) -> str:
        sealed = self._encryption.encrypt(plaintext, self._context(row, field))
        row.key_id = sealed.key_id
        return sealed.blob

    def open(self, row: Any, field: str) -> Secret:
        value = Ciphertext(row.key_id, getattr(row, field))
        return Secret(self._encryption.decrypt(value, self._context(row, field)))

    async def _find(self, session: AsyncSession, **key: Any) -> Any:
        statement = select(self.model).filter_by(**key).with_for_update()
        return (await session.execute(statement)).scalar_one_or_none()

    def check(self, row: Any, *, allow_expired: bool = False) -> None:
        if row is None:
            raise CredentialError("credential_not_found")
        if row.status != CredentialStatus.ACTIVE:
            raise CredentialError(f"credential_{row.status}")
        if not allow_expired and row.expires_at is not None and row.expires_at <= self._clock():
            raise CredentialError("credential_expired")

    async def load(self, **key: Any) -> Any:
        async with self._sessions() as session:
            return (await session.execute(select(self.model).filter_by(**key))).scalar_one_or_none()

    def metadata(self, row: Any) -> CredentialMetadata:
        expires = None
        if row.expires_at is not None:
            expires = datetime.fromtimestamp(row.expires_at, UTC)
        return CredentialMetadata(
            category=self.category,
            provider_id=row.provider_id,
            status=CredentialStatus(row.status),
            expires_at=expires,
            version=row.version,
            scopes=tuple(getattr(row, "scopes", ())),
        )

    async def _upsert(
        self,
        key: dict[str, Any],
        secrets: dict[str, str | None],
        *,
        expires_at: float | None,
        correlation_id: str,
        **extra: Any,
    ) -> CredentialMetadata:
        """Create or rotate. Rotation bumps the version and invalidates any refresh in flight."""
        async with self._sessions.begin() as session:
            row = await self._find(session, **key)
            action = "rotate"
            if row is None:
                action = "create"
                row = self.model(id=uuid.uuid4(), version=0, **key)
                session.add(row)
            for field, plaintext in secrets.items():
                setattr(
                    row, field, None if plaintext is None else self._seal(row, field, plaintext)
                )
            for name, value in extra.items():
                setattr(row, name, value)
            row.status, row.expires_at, row.revoked_at = "active", expires_at, None
            row.version += 1
            row.rotated_at = datetime.now(UTC)
            self._audit(session, action, row, correlation_id)
            await session.flush()
            return self.metadata(row)

    def _audit(self, session: AsyncSession, action: str, row: Any, correlation_id: str) -> None:
        user = getattr(row, "user_id", None)
        CredentialAudit.stage(
            session,
            self.category,
            action,
            row.provider_id,
            subject_id=None if user is None else str(user),
            correlation_id=correlation_id,
        )

    async def _revoke(self, key: dict[str, Any], correlation_id: str) -> bool:
        """Irreversibly drops the stored ciphertext."""
        async with self._sessions.begin() as session:
            row = await self._find(session, **key)
            if row is None:
                return False
            for field in self.cipher_fields:
                setattr(row, field, None if field == "refresh_ciphertext" else "")
            row.status, row.revoked_at = "revoked", datetime.now(UTC)
            row.version += 1
            self._audit(session, "revoke", row, correlation_id)
            return True

    async def rekey(self) -> int:
        """Re-encrypt rows still sealed with a previous key (encryption-key rotation)."""
        active = self._encryption.active_key_id
        changed = 0
        async with self._sessions.begin() as session:
            statement = (
                select(self.model)
                .where(self.model.key_id != active, self.model.status != "revoked")
                .with_for_update()
            )
            for row in (await session.execute(statement)).scalars():
                plain = {
                    f: self.open(row, f).reveal() for f in self.cipher_fields if getattr(row, f)
                }
                for field, value in plain.items():
                    setattr(row, field, self._seal(row, field, value))
                changed += 1
        return changed


class PlatformCredentialStore(_Store):
    category = CredentialCategory.PLATFORM
    model = PlatformCredentialRow
    cipher_fields = ("secret_ciphertext",)

    @staticmethod
    def key(provider_id: str, environment: Environment, auth_type: str) -> dict[str, Any]:
        return {
            "provider_id": provider_id,
            "environment": Environment(environment).value,
            "auth_type": auth_type,
        }

    async def put(
        self,
        provider_id: str,
        environment: Environment,
        secret: Secret,
        *,
        auth_type: str = "api_key",
        expires_at: float | None = None,
        correlation_id: str,
    ) -> CredentialMetadata:
        if auth_type not in ("api_key", "oauth2_client", "service_account"):
            raise ValueError("unsupported platform auth_type")
        return await self._upsert(
            self.key(provider_id, environment, auth_type),
            {"secret_ciphertext": secret.reveal()},
            expires_at=expires_at,
            correlation_id=correlation_id,
        )

    async def put_oauth_client(
        self,
        provider_id: str,
        environment: Environment,
        client_id: str,
        client_secret: Secret,
        *,
        correlation_id: str,
    ) -> CredentialMetadata:
        blob = json.dumps({"client_id": client_id, "client_secret": client_secret.reveal()})
        return await self.put(
            provider_id,
            environment,
            Secret(blob),
            auth_type="oauth2_client",
            correlation_id=correlation_id,
        )

    async def get(
        self, provider_id: str, environment: Environment, auth_type: str = "api_key"
    ) -> Secret:
        row = await self.load(**self.key(provider_id, environment, auth_type))
        self.check(row)
        return self.open(row, "secret_ciphertext")

    async def revoke(
        self,
        provider_id: str,
        environment: Environment,
        auth_type: str = "api_key",
        *,
        correlation_id: str,
    ) -> bool:
        return await self._revoke(self.key(provider_id, environment, auth_type), correlation_id)


class _UserStore(_Store):
    @staticmethod
    def key(user_id: uuid.UUID, provider_id: str, environment: Environment) -> dict[str, Any]:
        return {
            "user_id": user_id,
            "provider_id": provider_id,
            "environment": Environment(environment).value,
        }

    async def revoke(
        self,
        user_id: uuid.UUID,
        provider_id: str,
        environment: Environment,
        *,
        correlation_id: str,
    ) -> bool:
        return await self._revoke(self.key(user_id, provider_id, environment), correlation_id)


class OAuthGrantStore(_UserStore):
    category = CredentialCategory.OAUTH
    model = OAuthGrantRow
    cipher_fields = ("access_ciphertext", "refresh_ciphertext")

    async def put(
        self,
        user_id: uuid.UUID,
        provider_id: str,
        environment: Environment,
        *,
        access_token: Secret,
        refresh_token: Secret | None,
        scopes: tuple[str, ...],
        expires_at: float | None,
        correlation_id: str,
    ) -> CredentialMetadata:
        return await self._upsert(
            self.key(user_id, provider_id, environment),
            {
                "access_ciphertext": access_token.reveal(),
                "refresh_ciphertext": refresh_token.reveal() if refresh_token else None,
            },
            expires_at=expires_at,
            correlation_id=correlation_id,
            scopes=sorted(set(scopes)),
            refresh_lease=None,
            refresh_lease_until=0,
        )

    async def claim_refresh(self, row: OAuthGrantRow, lease: str, seconds: float) -> bool:
        """Single conditional UPDATE: at most one worker refreshes a given grant version."""
        now = self._clock()
        statement = (
            update(OAuthGrantRow)
            .where(
                OAuthGrantRow.id == row.id,
                OAuthGrantRow.version == row.version,
                OAuthGrantRow.status == "active",
                OAuthGrantRow.refresh_lease_until <= now,
            )
            .values(refresh_lease=lease, refresh_lease_until=now + seconds)
            .returning(OAuthGrantRow.id)
        )
        async with self._sessions.begin() as session:
            return (await session.execute(statement)).first() is not None

    async def finish_refresh(
        self,
        key: dict[str, Any],
        lease: str,
        *,
        access_token: Secret,
        refresh_token: Secret | None,
        expires_at: float | None,
        scopes: tuple[str, ...] | None,
        correlation_id: str,
    ) -> bool:
        """False when the grant was revoked or rotated meanwhile: the result is discarded."""
        async with self._sessions.begin() as session:
            row = await self._find(session, **key)
            if row is None or row.status != "active" or row.refresh_lease != lease:
                return False
            # Re-seal both fields so they always share one key_id.
            refresh = refresh_token
            if refresh is None and row.refresh_ciphertext:
                refresh = self.open(row, "refresh_ciphertext")
            row.access_ciphertext = self._seal(row, "access_ciphertext", access_token.reveal())
            if refresh is not None:
                row.refresh_ciphertext = self._seal(row, "refresh_ciphertext", refresh.reveal())
            if scopes is not None:
                row.scopes = sorted(set(scopes))
            row.expires_at = expires_at
            row.version += 1
            row.rotated_at = datetime.now(UTC)
            row.refresh_lease, row.refresh_lease_until = None, 0
            self._audit(session, "refresh", row, correlation_id)
            return True

    async def fail_refresh(
        self,
        key: dict[str, Any],
        lease: str,
        *,
        reauth: bool,
        cooldown: float,
        correlation_id: str,
    ) -> None:
        """A transient failure keeps the lease for ``cooldown`` so waiters do not stampede."""
        async with self._sessions.begin() as session:
            row = await self._find(session, **key)
            if row is None or row.refresh_lease != lease:
                return
            if reauth:
                row.status = "reauth_required"
                row.refresh_lease, row.refresh_lease_until = None, 0
            else:
                row.refresh_lease_until = self._clock() + cooldown
            self._audit(
                session, "reauth_required" if reauth else "refresh_failed", row, correlation_id
            )


class BrowserSessionStore(_UserStore):
    category = CredentialCategory.BROWSER
    model = BrowserSessionRow
    cipher_fields = ("ref_ciphertext",)

    async def put(
        self,
        user_id: uuid.UUID,
        provider_id: str,
        environment: Environment,
        *,
        session_ref: Secret,
        expires_at: float | None,
        correlation_id: str,
    ) -> CredentialMetadata:
        if not _SESSION_REF.match(session_ref.reveal()):
            raise ValueError("session_ref must be an opaque reference, not session material")
        return await self._upsert(
            self.key(user_id, provider_id, environment),
            {"ref_ciphertext": session_ref.reveal()},
            expires_at=expires_at,
            correlation_id=correlation_id,
        )
