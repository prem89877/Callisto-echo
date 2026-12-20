"""Ownership-aware UMCS identity, metadata and version-control persistence."""

from __future__ import annotations

import hashlib
import logging
import math
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, TypeVar

from sqlalchemy import delete, func, select, text, update
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models.user_data import MemoryRecord
from app.db.rls import attach_umcs_write_context, attach_user_context
from app.security.data_protection import Classification
from app.umcs.identity import uuid7
from app.umcs.models import (
    ActiveEmbeddingSpace,
    MemoryAuditReference,
    MemoryEmbedding,
    MemoryVersion,
)
from app.umcs.retention_policy import RETENTION_DEADLINE_KEY, temporary_expiry
from app.umcs.schemas import MemoryCreate, MemoryRollback, MemoryUpdate
from app.umcs.secret_guard import reject_authentication_secrets

logger = logging.getLogger("callisto.umcs")

DEFAULT_MAX_MEMORIES_PER_OWNER = 10_000
VALID_TRUST_STATUSES = frozenset({"UNVERIFIED", "VERIFIED", "QUARANTINED"})
# source_trust (Prompt 3) rates the SOURCE/origin; trust_status rates the current content version.
VALID_SOURCE_TRUSTS = frozenset({"UNVERIFIED", "VERIFIED", "BLOCKED"})
EXTRACTION_EMBEDDING_DIMENSIONS = 1536
DEFAULT_MAX_EMBEDDINGS_PER_OWNER_ON_EXTRACTION = 50_000
VALID_SENSITIVITIES = frozenset(level.value for level in Classification)
RESTRICTED_RETRIEVAL_SENSITIVITIES = frozenset(
    {Classification.CONFIDENTIAL.value, Classification.SECRET.value}
)
_PK_CONSTRAINT_NAMES = frozenset({"memory_records_pkey", "pk_memory_records"})


class UMCSRepositoryError(Exception):
    """Safe domain error; does not expose database details."""


class UMCSOwnershipError(UMCSRepositoryError):
    pass


class UMCSNotFoundError(UMCSRepositoryError):
    pass


class UMCSConflictError(UMCSRepositoryError):
    def __init__(
        self, message: str = "Memory operation conflicted.", *, code: str = "umcs_conflict"
    ):
        super().__init__(message)
        self.code = code


class UMCSConcurrencyError(UMCSConflictError):
    """The caller attempted to write from a stale memory version."""

    def __init__(
        self,
        message: str = "Memory version conflict.",
        *,
        code: str = "memory_version_conflict",
    ):
        super().__init__(message, code=code)


class UMCSQuotaExceededError(UMCSRepositoryError):
    def __init__(
        self, message: str = "Owner memory quota exceeded.", *, code: str = "umcs_limit_exceeded"
    ):
        super().__init__(message)
        self.code = code


@dataclass(frozen=True, slots=True)
class MemorySecurityAttributes:
    """Server-side security metadata supplied by AISL/vault contracts; never client input."""

    sensitivity: str | None = None
    trust_status: str = "UNVERIFIED"
    provenance: dict[str, Any] | None = None
    taint: dict[str, Any] | None = None
    vault_record_id: uuid.UUID | None = None
    is_instruction_like: bool = False
    # Reliability of the source; only AISL provenance verification may supply VERIFIED.
    source_trust: str = "UNVERIFIED"

    def validate(self) -> None:
        if self.sensitivity is not None and self.sensitivity not in VALID_SENSITIVITIES:
            raise ValueError("Invalid memory sensitivity classification.")
        if self.trust_status not in VALID_TRUST_STATUSES:
            raise ValueError("Invalid memory trust status.")
        if self.source_trust not in VALID_SOURCE_TRUSTS:
            raise ValueError("Invalid memory source trust.")


def compute_content_sha256(content: str) -> str:
    return hashlib.sha256(content.encode("utf-8")).hexdigest()


_T = TypeVar("_T")


async def safe_post_commit_refresh(
    session: AsyncSession, instance: _T, snapshot: dict[str, Any]
) -> _T:
    """Refresh ORM instance after commit; never turn a post-commit refresh error into a rollback/failure."""  # noqa: E501
    try:
        await session.refresh(instance)
        return instance
    except SQLAlchemyError as exc:
        logger.warning("UMCS post-commit refresh failed after commit (%s)", type(exc).__name__)
        cls = type(instance)
        return cls(**snapshot)


def _snapshot_memory(record: MemoryRecord) -> dict[str, Any]:
    return {
        "memory_id": record.memory_id,
        "user_id": record.user_id,
        "tenant_id": record.tenant_id,
        "kind": record.kind,
        "category": record.category,
        "content": record.content,
        "content_sha256": record.content_sha256,
        "version_number": record.version_number,
        "status": record.status,
        "origin_type": record.origin_type,
        "sensitivity": record.sensitivity,
        "trust_status": record.trust_status,
        "source_trust": record.source_trust,
        "is_instruction_like": record.is_instruction_like,
        "assessed_version": record.assessed_version,
        "provenance": record.provenance,
        "taint": record.taint,
        "idempotency_key": record.idempotency_key,
        "vault_record_id": record.vault_record_id,
        "task_ref": record.task_ref,
        "run_ref": record.run_ref,
        "source_ref": record.source_ref,
        "embedding_ref": record.embedding_ref,
        "embedding_model": record.embedding_model,
        "embedding_version": record.embedding_version,
        "embedding_dimension": record.embedding_dimension,
        "embedded_at": record.embedded_at,
        "embedding_status": record.embedding_status,
        "importance": record.importance,
        "conflict_status": record.conflict_status,
        "metadata_json": dict(record.metadata_json or {}),
        "retention_until": record.retention_until,
        "retention_class": record.retention_class,
        "created_at": record.created_at,
        "updated_at": record.updated_at,
        "deleted_at": record.deleted_at,
    }


def _bind_read_owner(session: AsyncSession, owner_user_id: uuid.UUID | None) -> uuid.UUID:
    if owner_user_id is None:
        raise UMCSOwnershipError("Verified memory ownership is required.")
    if not session.sync_session.info.get("callisto_user_context_attached"):
        attach_user_context(session, owner_user_id)
    return owner_user_id


async def _bind_write_owner(session: AsyncSession, owner_user_id: uuid.UUID | None) -> uuid.UUID:
    owner = _bind_read_owner(session, owner_user_id)
    await attach_umcs_write_context(session)
    return owner


async def lock_owner_quota(session: AsyncSession, owner: uuid.UUID) -> None:
    """Serialize quota check + insert per owner (PostgreSQL advisory lock; no-op elsewhere)."""
    if session.sync_session.get_bind().dialect.name == "postgresql":
        await session.execute(
            text("SELECT pg_advisory_xact_lock(hashtextextended(:key, 0))"),
            {"key": f"umcs-quota:{owner}"},
        )


def _is_memory_pk_collision(exc: IntegrityError) -> bool:
    """Recognize only a memory_records primary-key collision, never other constraints."""
    original = getattr(exc, "orig", None)
    if original is None:
        return False
    cause = getattr(original, "__cause__", None)
    for err in (original, cause):
        if err is None:
            continue
        diag = getattr(err, "diag", None)
        constraint = getattr(err, "constraint_name", None) or getattr(diag, "constraint_name", None)
        if constraint is not None:
            return constraint in _PK_CONSTRAINT_NAMES
    for err in (original, cause):
        if err is None:
            continue
        sqlstate = getattr(err, "sqlstate", None) or getattr(err, "pgcode", None)
        if sqlstate == "23505":
            message = str(err).lower()
            return any(name in message for name in _PK_CONSTRAINT_NAMES)
    message = str(original).lower()
    return (
        "unique constraint failed: memory_records.memory_id" in message
        or "unique constraint failed: memory_records.id" in message
    )


def _append_version(
    session: AsyncSession,
    record: MemoryRecord,
    *,
    previous_content: str | None,
    reason: str | None,
    now: datetime,
    source_ref: str | None = None,
) -> MemoryVersion:
    """Append one immutable version snapshot matching ``record.version_number``."""
    version_row = MemoryVersion(
        id=uuid7(),
        memory_id=record.memory_id,
        user_id=record.user_id,
        tenant_id=record.tenant_id,
        version_number=record.version_number,
        content=record.content,
        previous_content=previous_content,
        source_ref=source_ref if source_ref is not None else record.source_ref,
        change_reason=reason,
        current_status=record.status,
        embedding_version=None,
        updated_at=now,
        created_at=now,
    )
    session.add(version_row)
    return version_row


def _clear_embedding_fields(record: MemoryRecord) -> None:
    record.embedding_ref = None
    record.embedding_model = None
    record.embedding_version = None
    record.embedding_dimension = None
    record.embedded_at = None
    record.embedding_status = "PENDING"


def _invalidate_assessment_on_content_change(record: MemoryRecord) -> None:
    """Invalidate trust/taint/instruction signals on content change; never downgrade sensitivity."""
    record.trust_status = "UNVERIFIED"
    record.source_trust = "UNVERIFIED"
    record.taint = None
    record.assessed_version = None
    record.is_instruction_like = False


def _apply_server_provenance(
    record: MemoryRecord, security: MemorySecurityAttributes | None
) -> None:
    """Content changed: the old provenance no longer describes it, so replace or drop it."""
    if security is None:
        record.provenance = None
        return
    security.validate()
    record.provenance = security.provenance
    record.is_instruction_like = security.is_instruction_like


def _initial_retention_until(payload: MemoryCreate, now: datetime) -> datetime | None:
    """TEMPORARY is capped at 30 days but honours a shorter caller deadline."""
    if payload.retention_class != "TEMPORARY":
        return payload.retention_until
    policy = temporary_expiry(last_relevant_use_at=now)
    if payload.retention_until is None:
        return policy
    return min(policy, payload.retention_until.astimezone(UTC))


def _initial_metadata(payload: MemoryCreate, now: datetime) -> dict[str, Any]:
    """Caller metadata plus the server-owned short deadline; callers cannot set that key."""
    metadata = {k: v for k, v in payload.metadata.items() if k != RETENTION_DEADLINE_KEY}
    if (
        payload.retention_class == "TEMPORARY"
        and payload.retention_until is not None
        and payload.retention_until < temporary_expiry(last_relevant_use_at=now)
    ):
        metadata[RETENTION_DEADLINE_KEY] = payload.retention_until.astimezone(UTC).isoformat()
    return metadata


def _check_idempotent_replay(existing: MemoryRecord, payload: MemoryCreate) -> MemoryRecord:
    """Same idempotency key + same request returns the record; a different request is a conflict."""
    same = (
        existing.kind == payload.memory_type
        and existing.content_sha256 == compute_content_sha256(payload.content)
        and existing.task_ref == payload.task_ref
        and existing.run_ref == payload.run_ref
        and existing.retention_class == payload.retention_class
    )
    if not same:
        raise UMCSConflictError(
            "Idempotency key was already used for a different memory request.",
            code="idempotency_key_reuse",
        )
    return existing


async def create_memory(
    session: AsyncSession,
    *,
    owner_user_id: uuid.UUID | None,
    payload: MemoryCreate,
    security: MemorySecurityAttributes | None = None,
    max_memories: int = DEFAULT_MAX_MEMORIES_PER_OWNER,
) -> MemoryRecord:
    return await create_memory_with_security(
        session,
        owner_user_id=owner_user_id,
        payload=payload,
        security=security,
        max_memories=max_memories,
    )


async def create_memory_with_security(
    session: AsyncSession,
    *,
    owner_user_id: uuid.UUID | None,
    payload: MemoryCreate,
    security: MemorySecurityAttributes | None = None,
    max_memories: int = DEFAULT_MAX_MEMORIES_PER_OWNER,
) -> MemoryRecord:
    """Create a canonical memory record; security attributes are server-side only."""
    owner = await _bind_write_owner(session, owner_user_id)
    reject_authentication_secrets(field_names=tuple(payload.metadata), text=payload.content)
    sec = security or MemorySecurityAttributes()
    sec.validate()
    has_security_assessment = security is not None and (
        sec.trust_status != "UNVERIFIED"
        or sec.source_trust != "UNVERIFIED"
        or sec.sensitivity is not None
        or sec.taint is not None
        or sec.is_instruction_like
    )

    try:
        if payload.idempotency_key is not None:
            existing = await session.scalar(
                select(MemoryRecord).where(
                    MemoryRecord.user_id == owner,
                    MemoryRecord.tenant_id == str(owner),
                    MemoryRecord.idempotency_key == payload.idempotency_key,
                )
            )
            if existing is not None:
                return _check_idempotent_replay(existing, payload)

        # A rejected UUID is never reused; generate a fresh UUIDv7 for at most three attempts.
        for attempt in range(3):
            await attach_umcs_write_context(session)
            await lock_owner_quota(session, owner)
            current_count = await session.scalar(
                select(func.count())
                .select_from(MemoryRecord)
                .where(
                    MemoryRecord.user_id == owner,
                    MemoryRecord.tenant_id == str(owner),
                    MemoryRecord.status.in_(("ACTIVE", "OUTDATED", "ARCHIVED", "CONFLICTED")),
                )
            )
            if (current_count or 0) >= max_memories:
                raise UMCSQuotaExceededError("Owner memory limit reached.")

            now = datetime.now(UTC)
            record = MemoryRecord(
                memory_id=uuid7(),
                user_id=owner,
                tenant_id=str(owner),
                kind=payload.memory_type,
                category=payload.category,
                content=payload.content,
                content_sha256=compute_content_sha256(payload.content),
                version_number=1,
                status="ACTIVE",
                origin_type=payload.origin_type,
                sensitivity=sec.sensitivity,
                trust_status=sec.trust_status,
                source_trust=sec.source_trust,
                is_instruction_like=sec.is_instruction_like,
                assessed_version=1 if has_security_assessment else None,
                provenance=sec.provenance,
                taint=sec.taint,
                idempotency_key=payload.idempotency_key,
                vault_record_id=sec.vault_record_id,
                task_ref=payload.task_ref,
                run_ref=payload.run_ref,
                source_ref=payload.source_ref,
                embedding_status="PENDING",
                importance=payload.importance,
                conflict_status="NONE",
                metadata_json=_initial_metadata(payload, now),
                retention_until=_initial_retention_until(payload, now),
                retention_class=payload.retention_class,
                created_at=now,
                updated_at=now,
            )
            try:
                session.add(record)
                await session.flush()
                _append_version(
                    session,
                    record,
                    previous_content=None,
                    reason="initial",
                    now=now,
                )
                session.add(
                    MemoryAuditReference(
                        id=uuid7(),
                        user_id=owner,
                        tenant_id=str(owner),
                        memory_id=record.memory_id,
                        action="CREATE",
                    )
                )
                snapshot = _snapshot_memory(record)
                await session.commit()
                return await safe_post_commit_refresh(session, record, snapshot)
            except IntegrityError as exc:
                await session.rollback()
                if _is_memory_pk_collision(exc):
                    if attempt < 2:
                        logger.warning(
                            "UMCS UUIDv7 primary-key collision; retrying with a new identity"
                        )
                        continue
                    logger.error("UMCS UUIDv7 collision retry budget exhausted")
                    raise UMCSRepositoryError("Memory identity could not be allocated.") from None
                if payload.idempotency_key is not None:
                    existing = await session.scalar(
                        select(MemoryRecord).where(
                            MemoryRecord.user_id == owner,
                            MemoryRecord.tenant_id == str(owner),
                            MemoryRecord.idempotency_key == payload.idempotency_key,
                        )
                    )
                    if existing is not None:
                        return _check_idempotent_replay(existing, payload)
                raise UMCSConflictError(
                    "Memory persistence conflicted with an existing record."
                ) from None
    except (UMCSQuotaExceededError, UMCSConflictError, UMCSRepositoryError):
        await session.rollback()
        raise
    except SQLAlchemyError as exc:
        await session.rollback()
        logger.error("UMCS persistence failed (%s)", type(exc).__name__)
        raise UMCSRepositoryError("Memory could not be persisted.") from None
    raise UMCSRepositoryError("Memory identity could not be allocated.")


async def get_memory(
    session: AsyncSession,
    *,
    owner_user_id: uuid.UUID | None,
    memory_id: uuid.UUID,
    include_archived: bool = True,
    include_non_active: bool | None = None,
) -> MemoryRecord:
    owner = _bind_read_owner(session, owner_user_id)
    allow_non_active = include_archived if include_non_active is None else include_non_active
    allowed_statuses = (
        ("ACTIVE", "OUTDATED", "ARCHIVED", "CONFLICTED") if allow_non_active else ("ACTIVE",)
    )
    try:
        result = await session.execute(
            select(MemoryRecord).where(
                MemoryRecord.memory_id == memory_id,
                MemoryRecord.user_id == owner,
                MemoryRecord.tenant_id == str(owner),
                MemoryRecord.status.in_(allowed_statuses),
            )
        )
        record = result.scalar_one_or_none()
        if record is None:
            raise UMCSNotFoundError("Memory was not found.")
        return record
    except UMCSNotFoundError:
        raise
    except SQLAlchemyError as exc:
        logger.error("UMCS read failed (%s)", type(exc).__name__)
        raise UMCSRepositoryError("Memory could not be retrieved.") from None


async def list_memories(
    session: AsyncSession,
    *,
    owner_user_id: uuid.UUID | None,
    status: str | None = None,
    limit: int = 50,
    offset: int = 0,
) -> list[MemoryRecord]:
    owner = _bind_read_owner(session, owner_user_id)
    if not 1 <= limit <= 100 or offset < 0:
        raise ValueError("Invalid pagination parameters.")
    valid_statuses = {"ACTIVE", "OUTDATED", "ARCHIVED", "CONFLICTED", "DELETED", "EXPIRED"}
    if status is not None and status not in valid_statuses:
        raise ValueError("Invalid memory status filter.")
    try:
        query = select(MemoryRecord).where(
            MemoryRecord.user_id == owner,
            MemoryRecord.tenant_id == str(owner),
        )
        if status is not None:
            query = query.where(MemoryRecord.status == status)
        else:
            query = query.where(
                MemoryRecord.status.in_(("ACTIVE", "OUTDATED", "ARCHIVED", "CONFLICTED"))
            )
        rows = await session.scalars(
            query.order_by(MemoryRecord.updated_at.desc()).offset(offset).limit(limit)
        )
        return list(rows.all())
    except SQLAlchemyError as exc:
        logger.error("UMCS list failed (%s)", type(exc).__name__)
        raise UMCSRepositoryError("Memories could not be listed.") from None


async def update_memory(
    session: AsyncSession,
    *,
    owner_user_id: uuid.UUID | None,
    memory_id: uuid.UUID,
    payload: MemoryUpdate,
    security: MemorySecurityAttributes | None = None,
) -> MemoryRecord:
    owner = await _bind_write_owner(session, owner_user_id)
    reject_authentication_secrets(text=payload.content)
    try:
        record = await session.scalar(
            select(MemoryRecord)
            .where(
                MemoryRecord.memory_id == memory_id,
                MemoryRecord.user_id == owner,
                MemoryRecord.tenant_id == str(owner),
            )
            .with_for_update()
        )
        if record is None or record.status in ("DELETED", "EXPIRED"):
            raise UMCSNotFoundError("Memory was not found.")
        if record.status != "ACTIVE":
            raise UMCSConflictError(
                "Only active memories can be updated.",
                code="memory_state_conflict",
            )
        if record.version_number != payload.expected_version:
            raise UMCSConcurrencyError(
                "Memory version is stale; reload before updating.",
                code="memory_version_conflict",
            )

        normalized_content = payload.content.strip()
        if normalized_content == record.content:
            raise UMCSConflictError(
                "Updated content is identical to current memory content.",
                code="memory_content_unchanged",
            )

        previous_content = record.content
        next_version = record.version_number + 1
        now = datetime.now(UTC)

        await session.execute(
            update(MemoryEmbedding)
            .where(
                MemoryEmbedding.memory_id == memory_id,
                MemoryEmbedding.user_id == owner,
                MemoryEmbedding.tenant_id == str(owner),
                MemoryEmbedding.status == "READY",
            )
            .values(status="STALE")
        )

        record.content = normalized_content
        record.content_sha256 = compute_content_sha256(normalized_content)
        if payload.source_ref is not None:
            record.source_ref = payload.source_ref
        record.version_number = next_version
        record.updated_at = now
        _clear_embedding_fields(record)
        _invalidate_assessment_on_content_change(record)
        _apply_server_provenance(record, security)

        _append_version(
            session,
            record,
            previous_content=previous_content,
            reason=payload.change_reason,
            now=now,
        )
        session.add(
            MemoryAuditReference(
                id=uuid7(),
                user_id=owner,
                tenant_id=str(owner),
                memory_id=record.memory_id,
                action="UPDATE",
            )
        )
        await session.flush()
        snapshot = _snapshot_memory(record)
        await session.commit()
        return await safe_post_commit_refresh(session, record, snapshot)
    except UMCSRepositoryError:
        await session.rollback()
        raise
    except IntegrityError:
        await session.rollback()
        raise UMCSConcurrencyError(
            "Concurrent memory update detected; reload before retrying."
        ) from None
    except SQLAlchemyError as exc:
        await session.rollback()
        logger.error("UMCS update failed (%s)", type(exc).__name__)
        raise UMCSRepositoryError("Memory could not be updated.") from None


async def rollback_memory(
    session: AsyncSession,
    *,
    owner_user_id: uuid.UUID | None,
    memory_id: uuid.UUID,
    payload: MemoryRollback,
    security_for_content: Callable[[str], Awaitable[MemorySecurityAttributes]] | None = None,
) -> MemoryRecord:
    owner = await _bind_write_owner(session, owner_user_id)
    try:
        record = await session.scalar(
            select(MemoryRecord)
            .where(
                MemoryRecord.memory_id == memory_id,
                MemoryRecord.user_id == owner,
                MemoryRecord.tenant_id == str(owner),
            )
            .with_for_update()
        )
        if record is None or record.status in ("DELETED", "EXPIRED"):
            raise UMCSNotFoundError("Memory was not found.")
        if record.status != "ACTIVE":
            raise UMCSConflictError(
                "Only active memories can be rolled back.",
                code="memory_state_conflict",
            )
        if record.version_number != payload.expected_version:
            raise UMCSConcurrencyError(
                "Memory version is stale; reload before restoring.",
                code="memory_version_conflict",
            )
        target = await session.scalar(
            select(MemoryVersion).where(
                MemoryVersion.memory_id == memory_id,
                MemoryVersion.user_id == owner,
                MemoryVersion.tenant_id == str(owner),
                MemoryVersion.version_number == payload.target_version,
            )
        )
        if target is None:
            raise UMCSNotFoundError("Target memory version was not found.")
        if target.content == record.content:
            raise UMCSConflictError(
                "Target version content is identical to current memory content.",
                code="memory_content_unchanged",
            )

        previous_content = record.content
        next_version = record.version_number + 1
        now = datetime.now(UTC)

        await session.execute(
            update(MemoryEmbedding)
            .where(
                MemoryEmbedding.memory_id == memory_id,
                MemoryEmbedding.user_id == owner,
                MemoryEmbedding.tenant_id == str(owner),
                MemoryEmbedding.status == "READY",
            )
            .values(status="STALE")
        )

        # The restored text is screened again and gets fresh server-side provenance.
        rollback_security = (
            await security_for_content(target.content) if security_for_content else None
        )
        record.content = target.content
        record.content_sha256 = compute_content_sha256(target.content)
        record.version_number = next_version
        record.updated_at = now
        _clear_embedding_fields(record)
        _invalidate_assessment_on_content_change(record)
        _apply_server_provenance(record, rollback_security)

        _append_version(
            session,
            record,
            previous_content=previous_content,
            reason=f"rollback to v{payload.target_version}: {payload.reason}",
            now=now,
            source_ref=target.source_ref,
        )
        session.add(
            MemoryAuditReference(
                id=uuid7(),
                user_id=owner,
                tenant_id=str(owner),
                memory_id=memory_id,
                action="UPDATE",
                audit_ref=f"rollback:{payload.target_version}",
            )
        )
        await session.flush()
        snapshot = _snapshot_memory(record)
        await session.commit()
        return await safe_post_commit_refresh(session, record, snapshot)
    except UMCSRepositoryError:
        await session.rollback()
        raise
    except IntegrityError:
        await session.rollback()
        raise UMCSConcurrencyError(
            "Concurrent memory rollback detected; reload before retrying."
        ) from None
    except SQLAlchemyError as exc:
        await session.rollback()
        logger.error("UMCS rollback failed (%s)", type(exc).__name__)
        raise UMCSRepositoryError("Memory version could not be restored.") from None


async def find_duplicate_memories(
    session: AsyncSession,
    *,
    owner_user_id: uuid.UUID | None,
    memory_id: uuid.UUID,
    limit: int = 20,
) -> list[MemoryRecord]:
    """Find exact-content duplicates by hash without merging or overwriting identities."""
    owner = _bind_read_owner(session, owner_user_id)
    if not 1 <= limit <= 50:
        raise ValueError("Duplicate lookup limit must be between 1 and 50.")
    try:
        source = await session.scalar(
            select(MemoryRecord).where(
                MemoryRecord.memory_id == memory_id,
                MemoryRecord.user_id == owner,
                MemoryRecord.tenant_id == str(owner),
                MemoryRecord.status == "ACTIVE",
            )
        )
        if source is None:
            raise UMCSNotFoundError("Memory was not found.")
        rows = await session.scalars(
            select(MemoryRecord)
            .where(
                MemoryRecord.user_id == owner,
                MemoryRecord.tenant_id == str(owner),
                MemoryRecord.status == "ACTIVE",
                MemoryRecord.content_sha256 == source.content_sha256,
                MemoryRecord.content == source.content,
                MemoryRecord.memory_id != memory_id,
            )
            .order_by(MemoryRecord.created_at.desc())
            .limit(limit)
        )
        return list(rows.all())
    except UMCSNotFoundError:
        raise
    except SQLAlchemyError as exc:
        logger.error("UMCS duplicate lookup failed (%s)", type(exc).__name__)
        raise UMCSRepositoryError("Duplicate memories could not be checked.") from None


async def apply_aisl_memory_assessment(
    session: AsyncSession,
    *,
    owner_user_id: uuid.UUID | None,
    memory_id: uuid.UUID,
    assessed_version: int,
    trust_status: str,
    sensitivity: str,
    is_instruction_like: bool,
    taint: dict[str, Any] | None = None,
    provenance: dict[str, Any] | None = None,
    source_trust: str | None = None,
) -> MemoryRecord:
    """Persist AISL-owned screening metadata bound to the assessed version."""
    owner = await _bind_write_owner(session, owner_user_id)
    if assessed_version < 1:
        raise ValueError("assessed_version must be >= 1.")
    if source_trust is not None and source_trust not in VALID_SOURCE_TRUSTS:
        raise ValueError("Invalid AISL source_trust result.")
    if trust_status not in VALID_TRUST_STATUSES:
        raise ValueError("Invalid AISL trust_status result.")
    if sensitivity not in VALID_SENSITIVITIES:
        raise ValueError("Invalid AISL sensitivity classification.")
    try:
        record = await session.scalar(
            select(MemoryRecord)
            .where(
                MemoryRecord.memory_id == memory_id,
                MemoryRecord.user_id == owner,
                MemoryRecord.tenant_id == str(owner),
                MemoryRecord.status.in_(("ACTIVE", "ARCHIVED", "OUTDATED", "CONFLICTED")),
            )
            .with_for_update()
        )
        if record is None:
            raise UMCSNotFoundError("Memory was not found.")
        if record.version_number != assessed_version:
            raise UMCSConcurrencyError(
                "Memory version changed since AISL assessment; re-screen current version.",
                code="memory_version_conflict",
            )
        record.trust_status = trust_status
        if source_trust is not None:
            record.source_trust = source_trust
        record.sensitivity = sensitivity
        record.is_instruction_like = is_instruction_like
        record.assessed_version = record.version_number
        if taint is not None:
            record.taint = taint
        if provenance is not None:
            record.provenance = provenance
        record.updated_at = datetime.now(UTC)

        if (
            record.vault_record_id is not None
            or record.sensitivity in RESTRICTED_RETRIEVAL_SENSITIVITIES
            or record.trust_status == "QUARANTINED"
        ):
            await session.execute(
                delete(MemoryEmbedding).where(
                    MemoryEmbedding.memory_id == memory_id,
                    MemoryEmbedding.user_id == owner,
                    MemoryEmbedding.tenant_id == str(owner),
                )
            )
            _clear_embedding_fields(record)

        session.add(
            MemoryAuditReference(
                id=uuid7(),
                user_id=owner,
                tenant_id=str(owner),
                memory_id=memory_id,
                action="UPDATE",
                audit_ref="aisl_assessment",
            )
        )
        await session.flush()
        snapshot = _snapshot_memory(record)
        await session.commit()
        return await safe_post_commit_refresh(session, record, snapshot)
    except UMCSRepositoryError:
        await session.rollback()
        raise
    except SQLAlchemyError as exc:
        await session.rollback()
        logger.error("UMCS AISL assessment persistence failed (%s)", type(exc).__name__)
        raise UMCSRepositoryError("AISL assessment could not be persisted.") from None


async def set_memory_security_attributes(
    session: AsyncSession,
    *,
    owner_user_id: uuid.UUID | None,
    memory_id: uuid.UUID,
    security: MemorySecurityAttributes,
    expected_version: int | None = None,
) -> MemoryRecord:
    """Server-only method for AISL/AASF/Vault wiring to attach security metadata."""
    owner = await _bind_write_owner(session, owner_user_id)
    security.validate()
    try:
        record = await session.scalar(
            select(MemoryRecord)
            .where(
                MemoryRecord.memory_id == memory_id,
                MemoryRecord.user_id == owner,
                MemoryRecord.tenant_id == str(owner),
                MemoryRecord.status.in_(("ACTIVE", "ARCHIVED", "OUTDATED", "CONFLICTED")),
            )
            .with_for_update()
        )
        if record is None:
            raise UMCSNotFoundError("Memory was not found.")
        if expected_version is not None and record.version_number != expected_version:
            raise UMCSConcurrencyError(
                "Memory version changed since security assessment.",
                code="memory_version_conflict",
            )
        record.sensitivity = security.sensitivity
        record.trust_status = security.trust_status
        record.source_trust = security.source_trust
        record.provenance = security.provenance
        record.taint = security.taint
        record.vault_record_id = security.vault_record_id
        record.is_instruction_like = security.is_instruction_like
        record.assessed_version = record.version_number
        record.updated_at = datetime.now(UTC)

        if (
            record.vault_record_id is not None
            or record.sensitivity in RESTRICTED_RETRIEVAL_SENSITIVITIES
            or record.trust_status == "QUARANTINED"
        ):
            await session.execute(
                delete(MemoryEmbedding).where(
                    MemoryEmbedding.memory_id == memory_id,
                    MemoryEmbedding.user_id == owner,
                    MemoryEmbedding.tenant_id == str(owner),
                )
            )
            _clear_embedding_fields(record)
        await session.flush()
        snapshot = _snapshot_memory(record)
        await session.commit()
        return await safe_post_commit_refresh(session, record, snapshot)
    except UMCSRepositoryError:
        await session.rollback()
        raise
    except IntegrityError:
        await session.rollback()
        raise UMCSConflictError("Vault or security reference conflict.") from None
    except SQLAlchemyError as exc:
        await session.rollback()
        logger.error("UMCS security attribute update failed (%s)", type(exc).__name__)
        raise UMCSRepositoryError("Memory security attributes could not be updated.") from None


# ---------------------------------------------------------------------------------------------
# Prompt 3: selective extraction persistence (one transaction: memory + embedding + version + audit)
# ---------------------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class MemoryEmbeddingInput:
    """Server-generated embedding handed to the repository; never client input."""

    embedding_model: str
    embedding_version: str
    embedding: tuple[float, ...] | list[float]

    def validate(self) -> None:
        if (
            not isinstance(self.embedding_model, str)
            or not self.embedding_model.strip()
            or len(self.embedding_model) > 160
            or not isinstance(self.embedding_version, str)
            or not self.embedding_version.strip()
            or len(self.embedding_version) > 80
        ):
            raise ValueError("Embedding model/version are required.")
        if not isinstance(self.embedding, (list, tuple)):
            raise ValueError("Embedding must be a list of numbers.")
        if len(self.embedding) != EXTRACTION_EMBEDDING_DIMENSIONS:
            raise ValueError("Embedding dimension must be 1536.")
        for item in self.embedding:
            if isinstance(item, bool) or not isinstance(item, (int, float)):
                raise ValueError("Embedding values must be numbers.")
            val = float(item)
            if not math.isfinite(val) or abs(val) >= 1e38:
                raise ValueError("Embedding values must be finite and within range.")


async def find_active_duplicate_by_content(
    session: AsyncSession,
    *,
    owner_user_id: uuid.UUID | None,
    content: str,
) -> MemoryRecord | None:
    """Exact duplicate lookup: ACTIVE only, owner+tenant scoped, hash AND exact content match."""
    owner = _bind_read_owner(session, owner_user_id)
    digest = compute_content_sha256(content)
    try:
        _ret: MemoryRecord | None = await session.scalar(
            select(MemoryRecord)
            .where(
                MemoryRecord.user_id == owner,
                MemoryRecord.tenant_id == str(owner),
                MemoryRecord.status == "ACTIVE",
                MemoryRecord.content_sha256 == digest,
                MemoryRecord.content == content,
            )
            .order_by(MemoryRecord.created_at.asc())
            .limit(1)
        )
        return _ret
    except SQLAlchemyError as exc:
        logger.error("UMCS exact duplicate lookup failed (%s)", type(exc).__name__)
        raise UMCSRepositoryError("Duplicate memories could not be checked.") from None


async def create_extracted_memory_with_embedding(
    session: AsyncSession,
    *,
    owner_user_id: uuid.UUID | None,
    memory_id: uuid.UUID,
    payload: MemoryCreate,
    security: MemorySecurityAttributes,
    embedding: MemoryEmbeddingInput | None = None,
    max_memories: int = DEFAULT_MAX_MEMORIES_PER_OWNER,
    max_embeddings: int = DEFAULT_MAX_EMBEDDINGS_PER_OWNER_ON_EXTRACTION,
    change_reason: str = "selective_extraction",
    audit_ref: str = "selective_extraction",
) -> MemoryRecord:
    """Persist an extracted memory (and optionally its embedding) in ONE transaction."""
    owner = await _bind_write_owner(session, owner_user_id)
    reject_authentication_secrets(field_names=tuple(payload.metadata), text=payload.content)
    security.validate()
    if embedding is not None:
        embedding.validate()
        if (
            security.sensitivity in RESTRICTED_RETRIEVAL_SENSITIVITIES
            or security.vault_record_id is not None
        ):
            raise UMCSConflictError(
                "Sensitive or vault-linked memories cannot be indexed for vector retrieval.",
                code="sensitive_memory_not_indexable",
            )
    digest = compute_content_sha256(payload.content)

    try:
        if payload.idempotency_key is not None:
            existing = await session.scalar(
                select(MemoryRecord).where(
                    MemoryRecord.user_id == owner,
                    MemoryRecord.tenant_id == str(owner),
                    MemoryRecord.idempotency_key == payload.idempotency_key,
                )
            )
            if existing is not None:
                return _check_idempotent_replay(existing, payload)

        candidate_id = memory_id
        for attempt in range(3):
            await attach_umcs_write_context(session)
            await lock_owner_quota(session, owner)
            current_count = await session.scalar(
                select(func.count())
                .select_from(MemoryRecord)
                .where(
                    MemoryRecord.user_id == owner,
                    MemoryRecord.tenant_id == str(owner),
                    MemoryRecord.status.in_(("ACTIVE", "OUTDATED", "ARCHIVED", "CONFLICTED")),
                )
            )
            if (current_count or 0) >= max_memories:
                raise UMCSQuotaExceededError("Owner memory limit reached.")

            now = datetime.now(UTC)
            if embedding is not None:
                embedding_count = await session.scalar(
                    select(func.count())
                    .select_from(MemoryEmbedding)
                    .where(
                        MemoryEmbedding.user_id == owner,
                        MemoryEmbedding.tenant_id == str(owner),
                    )
                )
                if (embedding_count or 0) >= max_embeddings:
                    raise UMCSQuotaExceededError("Owner embedding limit reached.")

                active_space = await session.scalar(
                    select(ActiveEmbeddingSpace)
                    .where(
                        ActiveEmbeddingSpace.user_id == owner,
                        ActiveEmbeddingSpace.tenant_id == str(owner),
                    )
                    .with_for_update()
                )
                if active_space is None:
                    session.add(
                        ActiveEmbeddingSpace(
                            id=uuid7(),
                            user_id=owner,
                            tenant_id=str(owner),
                            active_model=embedding.embedding_model,
                            active_version=embedding.embedding_version,
                            active_dimensions=EXTRACTION_EMBEDDING_DIMENSIONS,
                            updated_at=now,
                        )
                    )
                elif (
                    active_space.active_model,
                    active_space.active_version,
                    active_space.active_dimensions,
                ) != (
                    embedding.embedding_model,
                    embedding.embedding_version,
                    EXTRACTION_EMBEDDING_DIMENSIONS,
                ):
                    raise UMCSConflictError(
                        "Embedding model/version does not match active embedding space.",
                        code="embedding_space_mismatch",
                    )

            record = MemoryRecord(
                memory_id=candidate_id,
                user_id=owner,
                tenant_id=str(owner),
                kind=payload.memory_type,
                category=payload.category,
                content=payload.content,
                content_sha256=digest,
                version_number=1,
                status="ACTIVE",
                origin_type=payload.origin_type,
                sensitivity=security.sensitivity,
                trust_status=security.trust_status,
                source_trust=security.source_trust,
                is_instruction_like=security.is_instruction_like,
                assessed_version=1,
                provenance=security.provenance,
                taint=security.taint,
                idempotency_key=payload.idempotency_key,
                vault_record_id=security.vault_record_id,
                task_ref=payload.task_ref,
                run_ref=payload.run_ref,
                source_ref=payload.source_ref,
                embedding_status="PENDING",
                importance=payload.importance,
                conflict_status="NONE",
                metadata_json=_initial_metadata(payload, now),
                retention_until=_initial_retention_until(payload, now),
                retention_class=payload.retention_class,
                created_at=now,
                updated_at=now,
            )
            try:
                session.add(record)
                await session.flush()
                version_row = _append_version(
                    session, record, previous_content=None, reason=change_reason, now=now
                )
                if embedding is not None:
                    # Set before INSERT: authenticated has no UPDATE on version snapshots.
                    version_row.embedding_version = embedding.embedding_version
                # No ORM relationship orders these inserts; the version row must exist before the
                # embedding that references it (fk_umcs_embedding_memory_version).
                await session.flush()
                if embedding is not None:
                    embedding_row = MemoryEmbedding(
                        id=uuid7(),
                        memory_id=record.memory_id,
                        user_id=owner,
                        tenant_id=str(owner),
                        embedding_model=embedding.embedding_model,
                        embedding_version=embedding.embedding_version,
                        dimensions=EXTRACTION_EMBEDDING_DIMENSIONS,
                        embedding_dimension=EXTRACTION_EMBEDDING_DIMENSIONS,
                        source_version_number=record.version_number,
                        status="READY",
                        content_sha256=digest,
                        embedded_at=now,
                        embedding=[float(item) for item in embedding.embedding],
                    )
                    session.add(embedding_row)
                    record.embedding_ref = embedding_row.id
                    record.embedding_model = embedding.embedding_model
                    record.embedding_version = embedding.embedding_version
                    record.embedding_dimension = EXTRACTION_EMBEDDING_DIMENSIONS
                    record.embedded_at = now
                    record.embedding_status = "READY"
                session.add(
                    MemoryAuditReference(
                        id=uuid7(),
                        user_id=owner,
                        tenant_id=str(owner),
                        memory_id=record.memory_id,
                        action="CREATE",
                        audit_ref=audit_ref,
                    )
                )
                await session.flush()
                snapshot = _snapshot_memory(record)
                await session.commit()
                return await safe_post_commit_refresh(session, record, snapshot)
            except IntegrityError as exc:
                await session.rollback()
                if _is_memory_pk_collision(exc):
                    if attempt < 2:
                        logger.warning("UMCS UUIDv7 primary-key collision; retrying")
                        candidate_id = uuid7()
                        continue
                    logger.error("UMCS UUIDv7 collision retry budget exhausted")
                    raise UMCSRepositoryError("Memory identity could not be allocated.") from None
                if payload.idempotency_key is not None:
                    existing = await session.scalar(
                        select(MemoryRecord).where(
                            MemoryRecord.user_id == owner,
                            MemoryRecord.tenant_id == str(owner),
                            MemoryRecord.idempotency_key == payload.idempotency_key,
                        )
                    )
                    if existing is not None:
                        return _check_idempotent_replay(existing, payload)
                raise UMCSConflictError(
                    "Memory persistence conflicted with an existing record."
                ) from None
    except (UMCSQuotaExceededError, UMCSConflictError, UMCSRepositoryError):
        await session.rollback()
        raise
    except SQLAlchemyError as exc:
        await session.rollback()
        logger.error("UMCS extraction persistence failed (%s)", type(exc).__name__)
        raise UMCSRepositoryError("Memory could not be persisted.") from None
    raise UMCSRepositoryError("Memory identity could not be allocated.")


async def verify_extracted_memory(
    session: AsyncSession,
    *,
    owner_user_id: uuid.UUID | None,
    memory_id: uuid.UUID,
    expected_content_sha256: str,
    expect_embedding: bool,
) -> MemoryRecord:
    """Re-read by memory_id + owner + tenant and verify what the extraction transaction wrote."""
    owner = _bind_read_owner(session, owner_user_id)
    failure = UMCSRepositoryError("Persisted memory could not be verified.")
    try:
        record = await session.scalar(
            select(MemoryRecord)
            .where(
                MemoryRecord.memory_id == memory_id,
                MemoryRecord.user_id == owner,
                MemoryRecord.tenant_id == str(owner),
            )
            .execution_options(populate_existing=True)
        )
        if record is None:
            raise failure
        if (
            record.content_sha256 != expected_content_sha256
            or compute_content_sha256(record.content) != expected_content_sha256
            or record.status != "ACTIVE"
            or record.version_number != 1
        ):
            raise failure
        embedding_rows = list(
            (
                await session.scalars(
                    select(MemoryEmbedding)
                    .where(
                        MemoryEmbedding.memory_id == memory_id,
                        MemoryEmbedding.user_id == owner,
                        MemoryEmbedding.tenant_id == str(owner),
                    )
                    .execution_options(populate_existing=True)
                )
            ).all()
        )
        if expect_embedding:
            if len(embedding_rows) != 1:
                raise failure
            emb = embedding_rows[0]
            if (
                emb.source_version_number != 1
                or emb.status != "READY"
                or emb.embedding_dimension != EXTRACTION_EMBEDDING_DIMENSIONS
                or emb.dimensions != EXTRACTION_EMBEDDING_DIMENSIONS
                or emb.content_sha256 != expected_content_sha256
                or emb.embedded_at is None
                or record.embedding_ref != emb.id
                or record.embedding_dimension != emb.embedding_dimension
                or record.embedding_model != emb.embedding_model
                or record.embedding_version != emb.embedding_version
                or record.embedded_at is None
                or record.embedding_status != "READY"
            ):
                raise failure
        elif (
            embedding_rows or record.embedding_ref is not None or record.embedding_status == "READY"
        ):
            raise failure
        return record
    except UMCSRepositoryError:
        raise
    except SQLAlchemyError as exc:
        logger.error("UMCS extraction verification failed (%s)", type(exc).__name__)
        raise UMCSRepositoryError("Persisted memory could not be verified.") from None
