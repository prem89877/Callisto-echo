"""Fail-closed UMCS Sensitive Vault operations (logical Vault under UMCS).

* AISL classifies; UMCS stores/enforces; AASF alone authorizes (``AASFVaultAuthorizer``).
* No KMS/object-store adapter => every operation fails closed. No local plaintext/key fallback.
* The Vault is never automatic consent for permanent storage: storing needs explicit user
  confirmation, a consent reference, a future retention expiry AND an AASF permit.
* Retrieval is only for operational purposes - never for LLM context or vector search.
* Every store/retrieve/delete attempt (success, denied, error) writes an append-only audit
  row holding opaque references only.
* Retention expiry is handled by ``lifecycle.run_retention_sweep`` (owner/JWT scoped).
"""

from __future__ import annotations

import re
import uuid
from datetime import UTC, datetime
from typing import Protocol

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.rls import attach_umcs_write_context
from app.security.data_protection import Classification
from app.umcs.models import SensitiveVaultAudit, SensitiveVaultRecord
from app.umcs.secret_guard import reject_authentication_secrets
from app.umcs.sensitive_vault import SensitiveVaultAdapter, VaultObjectRef

_ALLOWED_RETRIEVAL_PURPOSES = frozenset({"user_view", "security_operation", "compliance_export"})
_SAFE_REFERENCE = re.compile(r"^[A-Za-z0-9_.:-]{1,128}$")
_CREDENTIAL_PREFIXES = ("sb_secret_", "bearer_", "service_role_", "eyj")


class AASFVaultAuthorizer(Protocol):
    """Integration contract. The composition root injects the real AASF decision service."""

    async def authorize_vault_access(
        self,
        *,
        actor_user_id: str,
        owner_user_id: str,
        tenant_id: str,
        object_id: str,
        action: str,
        classification: str,
        purpose: str,
        permit_ref: str | None,
    ) -> bool: ...


class VaultUnavailableError(RuntimeError):
    pass


_vault_enabled = False  # DISABLED by default; the composition root enables it explicitly.


def configure_vault(*, enabled: bool) -> None:
    """Enable/disable every Vault operation (called from the composition root)."""
    global _vault_enabled
    _vault_enabled = bool(enabled)


def _require_enabled() -> None:
    if not _vault_enabled:
        raise VaultUnavailableError("vault_disabled")


class VaultAccessDeniedError(PermissionError):
    pass


def _check_ref(value: str | None, field: str, *, optional: bool = False) -> None:
    if value is None and optional:
        return
    if (
        not isinstance(value, str)
        or not _SAFE_REFERENCE.fullmatch(value)
        or value.lower().startswith(_CREDENTIAL_PREFIXES)
    ):
        raise ValueError(f"{field} must be an opaque non-secret reference, not a credential.")


def _owner(user_id: uuid.UUID, tenant_id: str) -> tuple[uuid.UUID, str]:
    # MVP tenant model: tenant_id == owner user UUID. No cross-user tenant is invented.
    if not isinstance(user_id, uuid.UUID) or not tenant_id or tenant_id != str(user_id):
        raise VaultAccessDeniedError("Vault owner/tenant context is invalid.")
    return user_id, tenant_id


def _require_user_rls_context(session: AsyncSession, owner: uuid.UUID) -> None:
    """On PostgreSQL the session must be bound to the same verified user JWT subject."""
    if session.sync_session.get_bind().dialect.name != "postgresql":
        return
    info = session.sync_session.info
    if not info.get("callisto_user_context_attached"):
        raise VaultAccessDeniedError("A verified user-JWT RLS session is required.")
    if str(info.get("callisto_user_id")) != str(owner):
        raise VaultAccessDeniedError("Database session owner does not match the Vault owner.")


async def _audit(
    session: AsyncSession,
    *,
    owner: uuid.UUID,
    record_id: uuid.UUID | None,
    action: str,
    outcome: str,
    actor_ref: str,
    authorization_ref: str | None = None,
) -> None:
    await attach_umcs_write_context(session)
    session.add(
        SensitiveVaultAudit(
            user_id=owner,
            tenant_id=str(owner),
            vault_record_id=record_id,
            action=action,
            outcome=outcome,
            actor_ref=actor_ref,
            authorization_ref=authorization_ref,
        )
    )


async def _audit_commit(session: AsyncSession, **kwargs: object) -> None:
    await _audit(session, **kwargs)  # type: ignore[arg-type]
    await session.commit()


async def _authorize(authorizer: AASFVaultAuthorizer | None, **kwargs: str | None) -> bool:
    if authorizer is None or not kwargs.get("permit_ref"):
        return False
    try:
        return (await authorizer.authorize_vault_access(**kwargs)) is True  # type: ignore[arg-type]
    except Exception:  # noqa: BLE001 - any authorizer failure is a denial
        return False


async def store_sensitive_object(
    session: AsyncSession,
    *,
    adapter: SensitiveVaultAdapter | None,
    authorizer: AASFVaultAuthorizer | None,
    owner_user_id: uuid.UUID,
    tenant_id: str,
    classification: Classification,
    plaintext: bytes,
    actor_ref: str,
    permit_ref: str | None,
    consent_confirmed: bool,
    consent_ref: str | None,
    retention_until: datetime | None,
    field_names: tuple[str, ...] = (),
) -> SensitiveVaultRecord:
    _require_enabled()
    owner, tenant = _owner(owner_user_id, tenant_id)
    _require_user_rls_context(session, owner)
    _check_ref(actor_ref, "actor_ref")
    _check_ref(permit_ref, "permit_ref", optional=True)
    _check_ref(consent_ref, "consent_ref", optional=True)
    if classification not in (Classification.CONFIDENTIAL, Classification.SECRET):
        raise ValueError("Sensitive Vault accepts only CONFIDENTIAL or SECRET classifications.")
    if not isinstance(plaintext, bytes) or not plaintext:
        raise ValueError("Vault payload must be non-empty bytes.")
    try:
        payload_text: str | None = plaintext.decode("utf-8")
    except UnicodeDecodeError:
        payload_text = None  # binary: AISL DLP must have screened it; this is only a backstop
    reject_authentication_secrets(field_names=field_names, text=payload_text)
    if not consent_confirmed or not consent_ref:
        raise VaultAccessDeniedError(
            "Explicit user confirmation and a consent reference are required."
        )
    if (
        retention_until is None
        or retention_until.tzinfo is None
        or retention_until <= datetime.now(UTC)
    ):
        raise ValueError("Vault retention expiry must be a future timezone-aware timestamp.")

    if not await _authorize(
        authorizer,
        actor_user_id=str(owner),
        owner_user_id=str(owner),
        tenant_id=tenant,
        object_id="new-object",
        action="STORE",
        classification=classification.value,
        purpose="explicit_user_vault_storage",
        permit_ref=permit_ref,
    ):
        await _audit_commit(
            session,
            owner=owner,
            record_id=None,
            action="STORE",
            outcome="DENIED",
            actor_ref=actor_ref,
            authorization_ref=permit_ref,
        )
        raise VaultAccessDeniedError("AASF authorization is required for Vault storage.")
    if adapter is None:
        await _audit_commit(
            session,
            owner=owner,
            record_id=None,
            action="STORE",
            outcome="ERROR",
            actor_ref=actor_ref,
            authorization_ref=permit_ref,
        )
        raise VaultUnavailableError("Managed encrypted Vault adapter is not configured.")

    ref: VaultObjectRef | None = None
    try:
        ref = await adapter.put(
            owner_user_id=str(owner),
            classification=classification,
            plaintext=plaintext,
            retention_until=retention_until.isoformat(),
        )
        if (
            ref.owner_user_id != str(owner)
            or ref.classification != classification
            or not isinstance(ref.object_id, str)
            or not ref.object_id.strip()
            or len(ref.object_id) > 512
            or not isinstance(ref.key_reference, str)
            or not ref.key_reference.strip()
            or len(ref.key_reference) > 256
        ):
            raise VaultUnavailableError(
                "Vault adapter returned invalid ownership/object/key metadata."
            )
        await attach_umcs_write_context(session)
        row = SensitiveVaultRecord(
            user_id=owner,
            tenant_id=tenant,
            vault_object_ref=ref.object_id,
            classification=classification.value,
            key_reference=ref.key_reference,
            consent_reference=consent_ref,
            retention_until=retention_until,
        )
        session.add(row)
        await session.flush()
        await _audit(
            session,
            owner=owner,
            record_id=row.id,
            action="STORE",
            outcome="SUCCESS",
            actor_ref=actor_ref,
            authorization_ref=permit_ref,
        )
        await session.commit()
        return row
    except Exception:
        await session.rollback()
        if ref is not None:  # best-effort cleanup of an orphaned encrypted object
            try:
                await adapter.delete(owner_user_id=str(owner), object_id=ref.object_id)
            except Exception:  # noqa: BLE001
                pass
        try:
            await _audit_commit(
                session,
                owner=owner,
                record_id=None,
                action="STORE",
                outcome="ERROR",
                actor_ref=actor_ref,
                authorization_ref=permit_ref,
            )
        except Exception:  # noqa: BLE001
            await session.rollback()
        raise


async def retrieve_sensitive_object(
    session: AsyncSession,
    *,
    adapter: SensitiveVaultAdapter | None,
    authorizer: AASFVaultAuthorizer | None,
    actor_user_id: uuid.UUID,
    owner_user_id: uuid.UUID,
    tenant_id: str,
    record_id: uuid.UUID,
    permit_ref: str | None,
    actor_ref: str,
    purpose: str,
) -> bytes:
    """Return decrypted bytes for an operational purpose. Never for LLM context/vector search."""
    _require_enabled()
    owner, tenant = _owner(owner_user_id, tenant_id)
    if actor_user_id != owner:
        # No delegated/cross-user Vault access exists in the MVP tenant model.
        raise VaultAccessDeniedError("Only the Vault owner can retrieve this object.")
    _require_user_rls_context(session, owner)
    _check_ref(actor_ref, "actor_ref")
    _check_ref(permit_ref, "permit_ref", optional=True)
    if purpose not in _ALLOWED_RETRIEVAL_PURPOSES:
        await _audit_commit(
            session,
            owner=owner,
            record_id=None,
            action="RETRIEVE",
            outcome="DENIED",
            actor_ref=actor_ref,
            authorization_ref=permit_ref,
        )
        raise VaultAccessDeniedError(
            "Vault data is not eligible for LLM context or unspecified use."
        )

    now = datetime.now(UTC)
    row = await session.scalar(
        select(SensitiveVaultRecord).where(
            SensitiveVaultRecord.id == record_id,
            SensitiveVaultRecord.user_id == owner,
            SensitiveVaultRecord.tenant_id == tenant,
            SensitiveVaultRecord.deletion_status == "ACTIVE",
            SensitiveVaultRecord.deleted_at.is_(None),
        )
    )
    expired = (
        row is not None and row.retention_until is not None and _aware(row.retention_until) <= now
    )
    if (
        row is None
        or expired
        or row.classification
        not in (Classification.CONFIDENTIAL.value, Classification.SECRET.value)
    ):
        await _audit_commit(
            session,
            owner=owner,
            record_id=None,
            action="RETRIEVE",
            outcome="DENIED",
            actor_ref=actor_ref,
            authorization_ref=permit_ref,
        )
        raise VaultAccessDeniedError("Vault object is unavailable.")
    row_id, object_ref, level = row.id, row.vault_object_ref, row.classification

    if (
        not await _authorize(
            authorizer,
            actor_user_id=str(actor_user_id),
            owner_user_id=str(owner),
            tenant_id=tenant,
            object_id=str(row_id),
            action="RETRIEVE",
            classification=level,
            purpose=purpose,
            permit_ref=permit_ref,
        )
        or adapter is None
    ):
        await _audit_commit(
            session,
            owner=owner,
            record_id=row_id,
            action="RETRIEVE",
            outcome="DENIED",
            actor_ref=actor_ref,
            authorization_ref=permit_ref,
        )
        raise VaultAccessDeniedError(
            "AASF authorization or encrypted Vault adapter is unavailable."
        )
    try:
        data = await adapter.get(
            owner_user_id=str(owner),
            object_id=object_ref,
            permitted_classification=Classification(level),
            aasf_permit_ref=permit_ref or "",
        )
    except Exception:
        await session.rollback()
        try:
            await _audit_commit(
                session,
                owner=owner,
                record_id=row_id,
                action="RETRIEVE",
                outcome="ERROR",
                actor_ref=actor_ref,
                authorization_ref=permit_ref,
            )
        except Exception:  # noqa: BLE001
            await session.rollback()
        raise
    await _audit_commit(
        session,
        owner=owner,
        record_id=row_id,
        action="RETRIEVE",
        outcome="SUCCESS",
        actor_ref=actor_ref,
        authorization_ref=permit_ref,
    )
    return data


async def delete_sensitive_object(
    session: AsyncSession,
    *,
    adapter: SensitiveVaultAdapter | None,
    authorizer: AASFVaultAuthorizer | None,
    actor_user_id: uuid.UUID,
    owner_user_id: uuid.UUID,
    tenant_id: str,
    record_id: uuid.UUID,
    permit_ref: str | None,
    actor_ref: str,
) -> None:
    """Owner-requested deletion: PENDING_DELETE -> adapter erase -> DELETED, all audited."""
    _require_enabled()
    owner, tenant = _owner(owner_user_id, tenant_id)
    if actor_user_id != owner:
        raise VaultAccessDeniedError("Only the Vault owner can delete this object.")
    _require_user_rls_context(session, owner)
    _check_ref(actor_ref, "actor_ref")
    _check_ref(permit_ref, "permit_ref", optional=True)
    await attach_umcs_write_context(session)
    row = await session.scalar(
        select(SensitiveVaultRecord)
        .where(
            SensitiveVaultRecord.id == record_id,
            SensitiveVaultRecord.user_id == owner,
            SensitiveVaultRecord.tenant_id == tenant,
            SensitiveVaultRecord.deletion_status.in_(("ACTIVE", "PENDING_DELETE")),
        )
        .with_for_update()
    )
    allowed = row is not None and await _authorize(
        authorizer,
        actor_user_id=str(owner),
        owner_user_id=str(owner),
        tenant_id=tenant,
        object_id=str(record_id),
        action="DELETE",
        classification=row.classification or "UNRESOLVED",
        purpose="user_requested_deletion",
        permit_ref=permit_ref,
    )
    if row is None or not allowed or adapter is None:
        await session.rollback()
        await _audit_commit(
            session,
            owner=owner,
            record_id=None,
            action="DELETE",
            outcome="DENIED",
            actor_ref=actor_ref,
            authorization_ref=permit_ref,
        )
        raise VaultAccessDeniedError(
            "AASF authorization or encrypted Vault adapter is unavailable."
        )
    row_id, object_ref = row.id, row.vault_object_ref
    row.deletion_status = "PENDING_DELETE"
    await session.commit()  # make the pending state durable BEFORE touching the adapter
    try:
        await adapter.delete(owner_user_id=str(owner), object_id=object_ref)
    except Exception:
        await session.rollback()
        try:
            await _audit_commit(
                session,
                owner=owner,
                record_id=row_id,
                action="DELETE",
                outcome="ERROR",
                actor_ref=actor_ref,
                authorization_ref=permit_ref,
            )
        except Exception:  # noqa: BLE001
            await session.rollback()
        raise  # stays PENDING_DELETE; the retention sweep retries - never reported as deleted
    await attach_umcs_write_context(session)
    row = await session.scalar(
        select(SensitiveVaultRecord)
        .where(
            SensitiveVaultRecord.id == row_id,
            SensitiveVaultRecord.user_id == owner,
            SensitiveVaultRecord.tenant_id == tenant,
        )
        .with_for_update()
    )
    if row is not None:
        row.deletion_status = "DELETED"
        row.deleted_at = datetime.now(UTC)
    await _audit(
        session,
        owner=owner,
        record_id=row_id,
        action="DELETE",
        outcome="SUCCESS",
        actor_ref=actor_ref,
        authorization_ref=permit_ref,
    )
    await session.commit()


def _aware(value: datetime) -> datetime:
    return value if value.tzinfo else value.replace(tzinfo=UTC)
