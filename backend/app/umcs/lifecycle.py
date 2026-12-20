"""UMCS-owned memory/context lifecycle operations.

All operations require a verified owner and retain an audit reference. This module does not
own task execution, scheduling, authorization decisions, or threat screening.
"""

from __future__ import annotations

import logging
import math
import uuid
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime, timedelta
from typing import Any, cast

from sqlalchemy import CursorResult, delete, func, select, text, update
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession

from app.aisl.content_checks import injection_findings, minimize_sensitive, normalize_text
from app.db.models.user_data import MemoryRecord
from app.db.rls import attach_umcs_write_context, attach_user_context
from app.security.data_protection import Classification
from app.umcs.embedding_engine import EmbeddingError, screen_embedding_text
from app.umcs.identity import uuid7
from app.umcs.models import (
    ActiveEmbeddingSpace,
    ConversationContext,
    MemoryAuditReference,
    MemoryConflict,
    MemoryEmbedding,
    MemoryVersion,
    SensitiveVaultAudit,
    SensitiveVaultRecord,
)
from app.umcs.repository import (
    RESTRICTED_RETRIEVAL_SENSITIVITIES,
    UMCSConcurrencyError,
    UMCSConflictError,
    UMCSNotFoundError,
    UMCSOwnershipError,
    UMCSQuotaExceededError,
    UMCSRepositoryError,
    _append_version,
    _clear_embedding_fields,
    _snapshot_memory,
    compute_content_sha256,
    lock_owner_quota,
    safe_post_commit_refresh,
)
from app.umcs.retention_policy import (
    capped_expiry,
    task_context_is_protected,
    temporary_expiry,
)
from app.umcs.schemas import ConflictCreate, ContextCreate, EmbeddingCreate, MemoryRestore
from app.umcs.secret_guard import reject_authentication_secrets
from app.umcs.sensitive_vault import SensitiveVaultAdapter, VaultObjectRef

logger = logging.getLogger("callisto.umcs.lifecycle")

DEFAULT_MAX_CONTEXT_TTL_SECONDS = 60 * 60 * 24 * 30
DEFAULT_MAX_CONTEXTS_PER_OWNER = 5_000
DEFAULT_MAX_EMBEDDINGS_PER_OWNER = 50_000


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


_RETENTION_ACTOR = "umcs_retention_sweep"


def _vault_audit(
    owner: uuid.UUID, vault_id: uuid.UUID, outcome: str, *, action: str = "DELETE"
) -> SensitiveVaultAudit:
    """Append-only Vault trail row; opaque references only, never payload or key material."""
    return SensitiveVaultAudit(
        id=uuid7(),
        user_id=owner,
        tenant_id=str(owner),
        vault_record_id=vault_id,
        action=action,
        outcome=outcome,
        actor_ref=_RETENTION_ACTOR,
    )


TaskStatusResolver = Callable[[str | None, str | None], Awaitable[tuple[str | None, str | None]]]


async def _task_context_is_protected(
    resolver: TaskStatusResolver | None,
    *,
    task_ref: str | None,
    run_ref: str | None,
) -> bool:
    """Consume TOME/WORE status; UMCS never decides lifecycle and fails closed when unknown."""
    if not (task_ref or run_ref):
        return False
    if resolver is None:
        logger.warning("UMCS preserving task-linked record: TOME/WORE resolver unavailable")
        return True
    try:
        task_state, run_state = await resolver(task_ref, run_ref)
    except Exception as exc:
        logger.warning("UMCS task lifecycle lookup unavailable (%s)", type(exc).__name__)
        return True
    return task_context_is_protected(task_state, run_state, task_ref=task_ref, run_ref=run_ref)


def _as_utc(value: datetime) -> datetime:
    """SQLite returns naive datetimes; every stored UMCS timestamp is UTC."""
    return value if value.tzinfo is not None else value.replace(tzinfo=UTC)


def _audit(
    owner: uuid.UUID,
    action: str,
    memory_id: uuid.UUID | None = None,
    *,
    audit_ref: str | None = None,
) -> MemoryAuditReference:
    return MemoryAuditReference(
        id=uuid7(),
        user_id=owner,
        tenant_id=str(owner),
        memory_id=memory_id,
        action=action,
        audit_ref=audit_ref,
    )


async def _enable_version_purge(session: AsyncSession) -> None:
    """Permit version erasure only inside an authenticated UMCS lifecycle transaction."""
    if session.sync_session.get_bind().dialect.name == "postgresql":
        await session.execute(text("SELECT set_config('app.umcs_lifecycle_delete', 'on', true)"))


def _is_vault_or_sensitive(record: MemoryRecord) -> bool:
    return (
        record.vault_record_id is not None
        or record.sensitivity in RESTRICTED_RETRIEVAL_SENSITIVITIES
    )


async def _release_vault_pointer(
    session: AsyncSession, *, owner: uuid.UUID, record: MemoryRecord
) -> int:
    """Queue the linked vault object for deletion; never marks it DELETED (adapter confirms that)."""  # noqa: E501
    if record.vault_record_id is None:
        return 0
    vault = await session.scalar(
        select(SensitiveVaultRecord)
        .where(
            SensitiveVaultRecord.id == record.vault_record_id,
            SensitiveVaultRecord.user_id == owner,
            SensitiveVaultRecord.tenant_id == str(owner),
        )
        .with_for_update()
    )
    if vault is not None and vault.deletion_status == "ACTIVE":
        vault.deletion_status = "PENDING_DELETE"
        return 1
    return 0


def _apply_tombstone(
    record: MemoryRecord, *, status: str, content_marker: str, now: datetime
) -> None:
    record.content = content_marker
    record.content_sha256 = None
    record.category = None
    record.assessed_version = None
    record.is_instruction_like = False
    record.provenance = None
    record.taint = None
    record.idempotency_key = None
    record.source_ref = None
    record.retention_until = None
    record.task_ref = None
    record.run_ref = None
    record.importance = None
    record.conflict_status = "NONE"
    record.metadata_json = {}
    record.sensitivity = None
    record.trust_status = "UNVERIFIED"
    record.source_trust = "UNVERIFIED"
    record.vault_record_id = None
    _clear_embedding_fields(record)
    record.status = status
    record.updated_at = now
    if status == "DELETED":
        record.deleted_at = now


async def _erase_conflict_payloads(
    session: AsyncSession, *, owner: uuid.UUID, memory_id: uuid.UUID
) -> None:
    """Remove conflict payloads about a memory and redact copies that became its content."""
    await session.execute(
        delete(MemoryConflict).where(
            MemoryConflict.memory_id == memory_id,
            MemoryConflict.user_id == owner,
            MemoryConflict.tenant_id == str(owner),
        )
    )
    await session.execute(
        update(MemoryConflict)
        .where(
            MemoryConflict.resulting_memory_id == memory_id,
            MemoryConflict.user_id == owner,
            MemoryConflict.tenant_id == str(owner),
        )
        .values(conflicting_content="[deleted]")
    )


async def _rebind_matching_embeddings(
    session: AsyncSession,
    *,
    owner: uuid.UUID,
    memory: MemoryRecord,
    previous_version: int,
    new_version: int,
) -> None:
    """Advance hash-matching READY embeddings on non-content bumps; mark mismatches STALE."""
    expected_hash = memory.content_sha256 or compute_content_sha256(memory.content)
    await session.execute(
        update(MemoryEmbedding)
        .where(
            MemoryEmbedding.memory_id == memory.memory_id,
            MemoryEmbedding.user_id == owner,
            MemoryEmbedding.tenant_id == str(owner),
            MemoryEmbedding.status == "READY",
            (
                (MemoryEmbedding.source_version_number != previous_version)
                | (MemoryEmbedding.content_sha256 != expected_hash)
                | (MemoryEmbedding.embedding_dimension != 1536)
            ),
        )
        .values(status="STALE")
    )
    res = await session.execute(
        update(MemoryEmbedding)
        .where(
            MemoryEmbedding.memory_id == memory.memory_id,
            MemoryEmbedding.user_id == owner,
            MemoryEmbedding.tenant_id == str(owner),
            MemoryEmbedding.source_version_number == previous_version,
            MemoryEmbedding.content_sha256 == expected_hash,
            MemoryEmbedding.embedding_dimension == 1536,
            MemoryEmbedding.status == "READY",
        )
        .values(source_version_number=new_version)
    )
    if (cast(CursorResult[Any], res).rowcount or 0) == 0:
        _clear_embedding_fields(memory)
        return

    active_emb = None
    if memory.embedding_ref is not None:
        active_emb = await session.scalar(
            select(MemoryEmbedding).where(
                MemoryEmbedding.id == memory.embedding_ref,
                MemoryEmbedding.memory_id == memory.memory_id,
                MemoryEmbedding.user_id == owner,
                MemoryEmbedding.tenant_id == str(owner),
                MemoryEmbedding.source_version_number == new_version,
                MemoryEmbedding.content_sha256 == expected_hash,
                MemoryEmbedding.embedding_dimension == 1536,
                MemoryEmbedding.status == "READY",
            )
        )
    if active_emb is not None:
        memory.embedding_status = "READY"
    else:
        _clear_embedding_fields(memory)


async def archive_memory(
    session: AsyncSession,
    *,
    owner_user_id: uuid.UUID | None,
    memory_id: uuid.UUID,
) -> MemoryRecord:
    owner = await _bind_write_owner(session, owner_user_id)
    try:
        record = await session.scalar(
            select(MemoryRecord)
            .where(
                MemoryRecord.memory_id == memory_id,
                MemoryRecord.user_id == owner,
                MemoryRecord.tenant_id == str(owner),
                MemoryRecord.status == "ACTIVE",
            )
            .with_for_update()
        )
        if record is None:
            raise UMCSNotFoundError("Memory was not found.")
        previous_version = record.version_number
        now = datetime.now(UTC)
        record.status = "ARCHIVED"
        record.version_number = previous_version + 1
        record.updated_at = now
        if record.assessed_version == previous_version:
            record.assessed_version = record.version_number
        _append_version(
            session,
            record,
            previous_content=record.content,
            reason=f"archive from version {previous_version}",
            now=now,
        )
        # FK (memory_id, source_version_number) -> umcs_memory_versions: the new version row
        # must exist before embeddings are advanced to it (PostgreSQL checks FKs immediately).
        await session.flush()
        await _rebind_matching_embeddings(
            session,
            owner=owner,
            memory=record,
            previous_version=previous_version,
            new_version=record.version_number,
        )
        session.add(_audit(owner, "ARCHIVE", memory_id))
        await session.flush()
        snapshot = _snapshot_memory(record)
        await session.commit()
        return await safe_post_commit_refresh(session, record, snapshot)
    except UMCSNotFoundError:
        await session.rollback()
        raise
    except IntegrityError:
        await session.rollback()
        raise UMCSConcurrencyError("Concurrent archive conflicted with another update.") from None
    except SQLAlchemyError as exc:
        await session.rollback()
        logger.error("UMCS archive failed (%s)", type(exc).__name__)
        raise UMCSRepositoryError("Memory could not be archived.") from None


async def restore_memory(
    session: AsyncSession,
    *,
    owner_user_id: uuid.UUID | None,
    memory_id: uuid.UUID,
    payload: MemoryRestore,
    content_guard: Callable[[str], Awaitable[Any]] | None = None,
) -> MemoryRecord:
    """Restore an ARCHIVED or OUTDATED memory back to ACTIVE as a new version."""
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
        if record is None:
            raise UMCSNotFoundError("Memory was not found.")
        if record.status in ("DELETED", "EXPIRED"):
            raise UMCSConflictError(
                "Deleted or expired memories cannot be restored.",
                code="memory_not_restorable",
            )
        if record.status not in ("ARCHIVED", "OUTDATED"):
            raise UMCSConflictError(
                "Only archived or outdated memories can be restored.",
                code="memory_state_conflict",
            )
        if record.version_number != payload.expected_version:
            raise UMCSConcurrencyError(
                "Memory version is stale; reload before restoring.",
                code="memory_version_conflict",
            )

        if content_guard is not None:
            # Text that is about to become active again is screened first (raises to refuse).
            await content_guard(record.content)
        previous_status = record.status
        previous_version = record.version_number
        now = datetime.now(UTC)
        record.status = "ACTIVE"
        record.version_number = previous_version + 1
        record.updated_at = now
        if record.assessed_version == previous_version:
            record.assessed_version = record.version_number
        reason = payload.reason or f"restore from {previous_status}"
        _append_version(
            session,
            record,
            previous_content=record.content,
            reason=reason,
            now=now,
        )
        # FK (memory_id, source_version_number) -> umcs_memory_versions: the new version row
        # must exist before embeddings are advanced to it (PostgreSQL checks FKs immediately).
        await session.flush()
        await _rebind_matching_embeddings(
            session,
            owner=owner,
            memory=record,
            previous_version=previous_version,
            new_version=record.version_number,
        )
        session.add(_audit(owner, "UPDATE", memory_id, audit_ref="restore"))
        await session.flush()
        snapshot = _snapshot_memory(record)
        await session.commit()
        return await safe_post_commit_refresh(session, record, snapshot)
    except UMCSRepositoryError:
        await session.rollback()
        raise
    except IntegrityError:
        await session.rollback()
        raise UMCSConcurrencyError("Concurrent restore conflicted with another update.") from None
    except SQLAlchemyError as exc:
        await session.rollback()
        logger.error("UMCS restore failed (%s)", type(exc).__name__)
        raise UMCSRepositoryError("Memory could not be restored.") from None


async def delete_memory(
    session: AsyncSession,
    *,
    owner_user_id: uuid.UUID | None,
    memory_id: uuid.UUID,
) -> None:
    """Soft-delete content, remove ALL derived embeddings/history, retain non-content audit ref."""
    owner = await _bind_write_owner(session, owner_user_id)
    try:
        record = await session.scalar(
            select(MemoryRecord)
            .where(
                MemoryRecord.memory_id == memory_id,
                MemoryRecord.user_id == owner,
                MemoryRecord.tenant_id == str(owner),
                MemoryRecord.status.in_(
                    ("ACTIVE", "OUTDATED", "ARCHIVED", "CONFLICTED", "DELETED", "EXPIRED")
                ),
            )
            .with_for_update()
        )
        if record is None:
            raise UMCSNotFoundError("Memory was not found.")
        # Repeated delete requests are successful no-ops. The first transaction already
        # removed content/embeddings/history and emitted its audit reference.
        if record.status in ("DELETED", "EXPIRED"):
            await session.rollback()
            return
        await session.execute(
            delete(MemoryEmbedding).where(
                MemoryEmbedding.memory_id == memory_id,
                MemoryEmbedding.user_id == owner,
                MemoryEmbedding.tenant_id == str(owner),
            )
        )
        # Erase historical plaintext and conflict payloads too; audit refs retain only IDs/actions.
        await _enable_version_purge(session)
        await session.execute(
            delete(MemoryVersion).where(
                MemoryVersion.memory_id == memory_id,
                MemoryVersion.user_id == owner,
                MemoryVersion.tenant_id == str(owner),
            )
        )
        await _erase_conflict_payloads(session, owner=owner, memory_id=memory_id)
        await _release_vault_pointer(session, owner=owner, record=record)
        _apply_tombstone(
            record, status="DELETED", content_marker="[deleted]", now=datetime.now(UTC)
        )
        session.add(_audit(owner, "DELETE", memory_id))
        await session.commit()
    except UMCSNotFoundError:
        await session.rollback()
        raise
    except SQLAlchemyError as exc:
        await session.rollback()
        logger.error("UMCS delete failed (%s)", type(exc).__name__)
        raise UMCSRepositoryError("Memory could not be deleted.") from None


async def mark_temporary_memory_completed(
    session: AsyncSession,
    *,
    owner_user_id: uuid.UUID | None,
    memory_id: uuid.UUID,
    completed_at: datetime | None = None,
) -> MemoryRecord:
    """Start the 30-day retention clock when the owning workflow reports completion."""
    owner = await _bind_write_owner(session, owner_user_id)
    instant = completed_at or datetime.now(UTC)
    expiry = temporary_expiry(completed_at=instant)
    try:
        record = await session.scalar(
            select(MemoryRecord)
            .where(
                MemoryRecord.memory_id == memory_id,
                MemoryRecord.user_id == owner,
                MemoryRecord.tenant_id == str(owner),
                MemoryRecord.status == "ACTIVE",
            )
            .with_for_update()
        )
        if record is None:
            raise UMCSNotFoundError("Active memory was not found.")
        if record.retention_class != "TEMPORARY":
            raise UMCSConflictError("Only temporary memory can receive a completion expiry.")
        record.retention_until = capped_expiry(expiry, record.metadata_json)
        record.updated_at = instant
        session.add(_audit(owner, "UPDATE", memory_id, audit_ref="temporary_completed"))
        await session.commit()
        return record
    except (UMCSNotFoundError, UMCSConflictError):
        await session.rollback()
        raise
    except SQLAlchemyError as exc:
        await session.rollback()
        logger.error("UMCS temporary completion update failed (%s)", type(exc).__name__)
        raise UMCSRepositoryError("Temporary memory completion could not be recorded.") from None


async def store_context(
    session: AsyncSession,
    *,
    owner_user_id: uuid.UUID | None,
    payload: ContextCreate,
    max_ttl_seconds: int = DEFAULT_MAX_CONTEXT_TTL_SECONDS,
    max_contexts: int = DEFAULT_MAX_CONTEXTS_PER_OWNER,
) -> ConversationContext:
    owner = await _bind_write_owner(session, owner_user_id)
    reject_authentication_secrets(field_names=tuple(payload.metadata), text=payload.content)
    now = datetime.now(UTC)
    if (
        payload.expires_at.tzinfo is None
        or payload.expires_at.utcoffset() is None
        or payload.expires_at <= now
    ):
        raise ValueError("Context expiry must be a future timezone-aware timestamp.")
    if (payload.expires_at - now).total_seconds() > max_ttl_seconds:
        raise ValueError("Context expiry exceeds maximum allowed TTL.")
    try:
        await lock_owner_quota(session, owner)
        active_count = await session.scalar(
            select(func.count())
            .select_from(ConversationContext)
            .where(
                ConversationContext.user_id == owner,
                ConversationContext.tenant_id == str(owner),
                (
                    (ConversationContext.expires_at > now)
                    | ConversationContext.task_ref.is_not(None)
                    | ConversationContext.run_ref.is_not(None)
                ),
            )
        )
        if (active_count or 0) >= max_contexts:
            raise UMCSQuotaExceededError("Owner context limit reached.")

        row = ConversationContext(
            id=uuid7(),
            user_id=owner,
            tenant_id=str(owner),
            conversation_ref=payload.conversation_ref,
            context_type=payload.context_type,
            content=payload.content,
            task_ref=payload.task_ref,
            run_ref=payload.run_ref,
            source_ref=payload.source_ref,
            metadata_json=payload.metadata,
            created_at=now,
            expires_at=payload.expires_at,
            last_relevant_use_at=now,
        )
        session.add(row)
        await session.flush()
        snapshot = {
            "id": row.id,
            "user_id": row.user_id,
            "tenant_id": row.tenant_id,
            "conversation_ref": row.conversation_ref,
            "context_type": row.context_type,
            "content": row.content,
            "task_ref": row.task_ref,
            "run_ref": row.run_ref,
            "source_ref": row.source_ref,
            "metadata_json": dict(row.metadata_json or {}),
            "created_at": row.created_at,
            "expires_at": row.expires_at,
            "last_relevant_use_at": row.last_relevant_use_at,
        }
        await session.commit()
        return await safe_post_commit_refresh(session, row, snapshot)
    except UMCSQuotaExceededError:
        await session.rollback()
        raise
    except SQLAlchemyError as exc:
        await session.rollback()
        logger.error("UMCS context persistence failed (%s)", type(exc).__name__)
        raise UMCSRepositoryError("Conversation context could not be persisted.") from None


async def _drop_unsafe_for_bundle(memories: list[MemoryRecord]) -> list[MemoryRecord]:
    """Keep secret-like and injection-like text out of the context bundle.

    Such memories are already refused for embeddings. The bundle is handed to a model, so the
    same two checks apply here, whatever classification the memory carries. Personal data
    (level PERSONAL) is NOT dropped. Only a count is logged, never the content.
    """
    kept: list[MemoryRecord] = []
    dropped = 0
    for memory in memories:
        content = memory.content or ""
        if minimize_sensitive(normalize_text(content))[1] == "SECRET":
            dropped += 1
            continue
        findings = await injection_findings(
            content, source_kind="umcs_context", content_ref=str(memory.memory_id)
        )
        if findings:
            dropped += 1
            continue
        kept.append(memory)
    if dropped:
        logger.info(
            "UMCS context bundle excluded %d secret-like or injection-like memories", dropped
        )
    return kept


async def assemble_context(
    session: AsyncSession,
    *,
    owner_user_id: uuid.UUID | None,
    conversation_ref: str,
    limit: int = 50,
    task_status_resolver: TaskStatusResolver | None = None,
) -> dict[str, Any]:
    """Return scoped short-term context and eligible non-vault memory; TOME/WORE own status."""
    owner = _bind_read_owner(session, owner_user_id)
    if not conversation_ref.strip() or not 1 <= limit <= 100:
        raise ValueError("Invalid conversation reference or context limit.")
    now = datetime.now(UTC)
    try:
        contexts = (
            await session.scalars(
                select(ConversationContext)
                .where(
                    ConversationContext.user_id == owner,
                    ConversationContext.tenant_id == str(owner),
                    ConversationContext.conversation_ref == conversation_ref,
                    (
                        (ConversationContext.expires_at > now)
                        | ConversationContext.task_ref.is_not(None)
                        | ConversationContext.run_ref.is_not(None)
                    ),
                )
                .order_by(ConversationContext.created_at.desc())
                .limit(limit * 2)
            )
        ).all()
        # A relevant retrieval refreshes the temporary-context inactivity window. This is
        # deliberately scoped to the selected conversation and never loads all history.
        refreshed_until = now + timedelta(days=30)
        eligible_contexts: list[ConversationContext] = []
        write_bound = False
        for context in contexts:
            if _as_utc(context.expires_at) <= now:
                protected = await _task_context_is_protected(
                    task_status_resolver, task_ref=context.task_ref, run_ref=context.run_ref
                )
                if not protected:
                    continue
            if not write_bound:
                # The refresh below is a trusted backend write: under PostgreSQL RLS the UPDATE
                # is rejected (0 rows -> StaleDataError) without the transaction-local marker.
                await attach_umcs_write_context(session)
                write_bound = True
            context.last_relevant_use_at = now
            context.expires_at = refreshed_until
            eligible_contexts.append(context)
        contexts = eligible_contexts[:limit]
        if contexts:
            await session.commit()
        memories = (
            await session.scalars(
                select(MemoryRecord)
                .where(
                    MemoryRecord.user_id == owner,
                    MemoryRecord.tenant_id == str(owner),
                    MemoryRecord.status == "ACTIVE",
                    (
                        (MemoryRecord.retention_class == "LONG_TERM")
                        | (
                            (MemoryRecord.retention_class == "TEMPORARY")
                            & (MemoryRecord.retention_until.is_not(None))
                            & (
                                (MemoryRecord.retention_until > now)
                                | MemoryRecord.task_ref.is_not(None)
                                | MemoryRecord.run_ref.is_not(None)
                            )
                        )
                    ),
                    MemoryRecord.vault_record_id.is_(None),
                    (
                        MemoryRecord.sensitivity.is_(None)
                        | MemoryRecord.sensitivity.notin_(tuple(RESTRICTED_RETRIEVAL_SENSITIVITIES))
                    ),
                    (
                        MemoryRecord.trust_status.is_(None)
                        | (MemoryRecord.trust_status != "QUARANTINED")
                    ),
                    (
                        MemoryRecord.source_trust.is_(None)
                        | (MemoryRecord.source_trust != "BLOCKED")
                    ),
                )
                .order_by(MemoryRecord.updated_at.desc())
                .limit(limit)
            )
        ).all()
        safe_memories = [m for m in memories if not _is_vault_or_sensitive(m)]
        safe_memories = await _drop_unsafe_for_bundle(safe_memories)
        eligible_memories: list[MemoryRecord] = []
        memory_write_bound = False
        for memory in safe_memories:
            if (
                memory.retention_class == "TEMPORARY"
                and memory.retention_until is not None
                and _as_utc(memory.retention_until) <= now
            ):
                protected = await _task_context_is_protected(
                    task_status_resolver, task_ref=memory.task_ref, run_ref=memory.run_ref
                )
                if not protected:
                    continue
            if memory.retention_class == "TEMPORARY":
                if not memory_write_bound:
                    # The marker set for the context refresh was cleared by that commit.
                    await attach_umcs_write_context(session)
                    memory_write_bound = True
                memory.retention_until = capped_expiry(
                    temporary_expiry(last_relevant_use_at=now), memory.metadata_json
                )
                memory.updated_at = now
            eligible_memories.append(memory)
        safe_memories = eligible_memories[:limit]
        if any(m.retention_class == "TEMPORARY" for m in safe_memories):
            await session.commit()
        return {
            "short_term": [
                {
                    "id": str(x.id),
                    "type": x.context_type,
                    "content": x.content,
                    "task_ref": x.task_ref,
                    "run_ref": x.run_ref,
                    "source_ref": x.source_ref,
                    "metadata": x.metadata_json,
                    "created_at": x.created_at,
                    "last_relevant_use_at": x.last_relevant_use_at,
                }
                for x in reversed(contexts)
            ],
            "long_term": [
                {
                    "memory_id": str(x.memory_id),
                    "type": x.kind,
                    "memory_type": x.kind,
                    "category": x.category,
                    "content": x.content,
                    "content_sha256": x.content_sha256,
                    "version_number": x.version_number,
                    "sensitivity": x.sensitivity,
                    "trust_status": x.trust_status,
                    "source_trust": x.source_trust,
                    "origin_type": x.origin_type,
                    "assessed_version": x.assessed_version,
                    "provenance": x.provenance,
                    "taint": x.taint,
                    "task_ref": x.task_ref,
                    "run_ref": x.run_ref,
                    "source_ref": x.source_ref,
                    "retention_class": x.retention_class,
                    "retention_until": x.retention_until,
                    "metadata": x.metadata_json,
                    "updated_at": x.updated_at,
                }
                for x in safe_memories
            ],
        }
    except SQLAlchemyError as exc:
        logger.error("UMCS context assembly failed (%s)", type(exc).__name__)
        raise UMCSRepositoryError("Context could not be assembled.") from None


async def store_embedding(
    session: AsyncSession,
    *,
    owner_user_id: uuid.UUID | None,
    memory_id: uuid.UUID,
    payload: EmbeddingCreate,
    max_embeddings: int = DEFAULT_MAX_EMBEDDINGS_PER_OWNER,
) -> MemoryEmbedding:
    """Internal-only embedding persistence (HTTP client vector uploads are removed in Prompt 5)."""
    owner = await _bind_write_owner(session, owner_user_id)
    try:
        memory = await session.scalar(
            select(MemoryRecord)
            .where(
                MemoryRecord.memory_id == memory_id,
                MemoryRecord.user_id == owner,
                MemoryRecord.tenant_id == str(owner),
                MemoryRecord.status == "ACTIVE",
            )
            .with_for_update()
        )
        if memory is None:
            raise UMCSNotFoundError("Active memory was not found.")
        if _is_vault_or_sensitive(memory) or memory.trust_status == "QUARANTINED":
            raise UMCSConflictError(
                "Sensitive or vault-linked memories cannot be indexed for vector retrieval.",
                code="sensitive_memory_not_indexable",
            )
        if payload.source_version_number != memory.version_number:
            raise UMCSConcurrencyError(
                "Embedding source version does not match current memory version.",
                code="memory_version_conflict",
            )
        try:
            await screen_embedding_text(memory.content, content_ref=str(memory_id))
        except EmbeddingError as exc:
            raise UMCSConflictError(
                "Memory content failed embedding safety screening.",
                code=str(exc),
            ) from exc

        await lock_owner_quota(session, owner)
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

        now = datetime.now(UTC)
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
                    active_model=payload.embedding_model,
                    active_version=payload.embedding_version,
                    active_dimensions=payload.dimensions,
                    updated_at=now,
                )
            )
        elif (
            active_space.active_model,
            active_space.active_version,
            active_space.active_dimensions,
        ) != (payload.embedding_model, payload.embedding_version, payload.dimensions):
            raise UMCSConflictError(
                "Embedding model/version does not match active embedding space.",
                code="embedding_space_mismatch",
            )

        digest = memory.content_sha256 or compute_content_sha256(memory.content)
        row = MemoryEmbedding(
            id=uuid7(),
            memory_id=memory_id,
            user_id=owner,
            tenant_id=str(owner),
            embedding_model=payload.embedding_model,
            embedding_version=payload.embedding_version,
            dimensions=payload.dimensions,
            embedding_dimension=payload.dimensions,
            source_version_number=payload.source_version_number,
            status="READY",
            content_sha256=digest,
            embedded_at=now,
            embedding=payload.embedding,
        )
        session.add(row)
        memory.embedding_ref = row.id
        memory.embedding_model = payload.embedding_model
        memory.embedding_version = payload.embedding_version
        memory.embedding_dimension = payload.dimensions
        memory.embedded_at = now
        memory.embedding_status = "READY"
        await session.flush()
        snapshot = {
            "id": row.id,
            "memory_id": row.memory_id,
            "user_id": row.user_id,
            "tenant_id": row.tenant_id,
            "embedding_model": row.embedding_model,
            "embedding_version": row.embedding_version,
            "dimensions": row.dimensions,
            "embedding_dimension": row.embedding_dimension,
            "source_version_number": row.source_version_number,
            "status": row.status,
            "content_sha256": row.content_sha256,
            "embedded_at": row.embedded_at,
            "embedding": list(row.embedding),
            "created_at": row.created_at,
        }
        await session.commit()
        return await safe_post_commit_refresh(session, row, snapshot)
    except (UMCSNotFoundError, UMCSConflictError, UMCSQuotaExceededError):
        await session.rollback()
        raise
    except IntegrityError:
        await session.rollback()
        raise UMCSConflictError(
            "Embedding already exists for this model version.",
            code="embedding_already_exists",
        ) from None
    except SQLAlchemyError as exc:
        await session.rollback()
        logger.error("UMCS embedding persistence failed (%s)", type(exc).__name__)
        raise UMCSRepositoryError("Embedding could not be persisted.") from None


async def retrieve_similar_memories(
    session: AsyncSession,
    *,
    owner_user_id: uuid.UUID | None,
    query_embedding: list[float],
    limit: int = 10,
    model: str | None = None,
    version: str | None = None,
) -> list[dict[str, Any]]:
    owner = _bind_read_owner(session, owner_user_id)
    if len(query_embedding) != 1536 or any(
        isinstance(v, bool)
        or not isinstance(v, (int, float))
        or not math.isfinite(float(v))
        or abs(float(v)) >= 1e38
        for v in query_embedding
    ):
        raise ValueError("Query embedding must contain 1536 finite numeric values.")
    if not 1 <= limit <= 50:
        raise ValueError("Retrieval limit must be between 1 and 50.")
    if session.sync_session.get_bind().dialect.name != "postgresql":
        raise UMCSRepositoryError("Vector similarity retrieval requires PostgreSQL with pgvector.")

    active_space = await session.scalar(
        select(ActiveEmbeddingSpace).where(
            ActiveEmbeddingSpace.user_id == owner,
            ActiveEmbeddingSpace.tenant_id == str(owner),
        )
    )
    if active_space is None:
        raise UMCSConflictError(
            "No active embedding space is configured for this owner.",
            code="active_embedding_space_missing",
        )
    if model is not None and model != active_space.active_model:
        raise UMCSConflictError(
            "Requested embedding model does not match active embedding space.",
            code="embedding_space_mismatch",
        )
    if version is not None and version != active_space.active_version:
        raise UMCSConflictError(
            "Requested embedding version does not match active embedding space.",
            code="embedding_space_mismatch",
        )
    if len(query_embedding) != active_space.active_dimensions:
        raise UMCSConflictError(
            "Query vector dimension does not match active embedding space.",
            code="embedding_space_mismatch",
        )

    vector = "[" + ",".join(str(float(v)) for v in query_embedding) + "]"
    try:
        sql = text(
            """
            SELECT m.memory_id, m.kind, m.category, m.content, m.content_sha256, m.version_number,
                   m.sensitivity, m.trust_status, m.source_trust, m.origin_type,
                   m.assessed_version, m.provenance, m.taint,
                   m.task_ref, m.run_ref, m.retention_until, m.metadata,
                   (1 - (e.embedding <=> CAST(:query AS vector))) AS similarity
            FROM umcs_memory_embeddings e
            JOIN memory_records m
              ON m.memory_id = e.memory_id
             AND m.user_id = e.user_id
             AND m.tenant_id = e.tenant_id
             AND e.source_version_number = m.version_number
             AND e.content_sha256 = m.content_sha256
            WHERE e.user_id = :owner
              AND e.tenant_id = :tenant
              AND e.status = 'READY'
              AND e.embedding_dimension = :dimensions
              AND e.embedding_model = :model
              AND e.embedding_version = :version
              AND m.status = 'ACTIVE'
              AND m.embedding_status = 'READY'
              AND m.vault_record_id IS NULL
              AND (m.sensitivity IS NULL OR m.sensitivity NOT IN ('CONFIDENTIAL', 'SECRET'))
              AND (m.trust_status IS NULL OR m.trust_status <> 'QUARANTINED')
              AND (m.source_trust IS NULL OR m.source_trust <> 'BLOCKED')
              AND (m.retention_until IS NULL OR m.retention_until > now())
            ORDER BY e.embedding <=> CAST(:query AS vector) ASC
            LIMIT :limit
            """
        )
        result = await session.execute(
            sql,
            {
                "query": vector,
                "owner": owner,
                "tenant": str(owner),
                "model": active_space.active_model,
                "version": active_space.active_version,
                "dimensions": active_space.active_dimensions,
                "limit": limit,
            },
        )
        rows = [
            r
            for r in result.mappings().all()
            if r["sensitivity"] not in RESTRICTED_RETRIEVAL_SENSITIVITIES
        ]
        if rows:
            await attach_umcs_write_context(session)
            session.add(_audit(owner, "RETRIEVE"))
            await session.commit()
        return [
            {
                "memory_id": str(r["memory_id"]),
                "memory_type": r["kind"],
                "category": r["category"],
                "content": r["content"],
                "content_sha256": r["content_sha256"],
                "version_number": r["version_number"],
                "sensitivity": r["sensitivity"],
                "trust_status": r["trust_status"],
                "source_trust": r["source_trust"],
                "origin_type": r["origin_type"],
                "assessed_version": r["assessed_version"],
                "provenance": r["provenance"],
                "taint": r["taint"],
                "task_ref": r["task_ref"],
                "run_ref": r["run_ref"],
                "retention_until": r["retention_until"],
                "metadata": r["metadata"],
                "similarity": float(r["similarity"]),
            }
            for r in rows
        ]
    except SQLAlchemyError as exc:
        await session.rollback()
        logger.error("UMCS vector retrieval failed (%s)", type(exc).__name__)
        raise UMCSRepositoryError("Similar memories could not be retrieved.") from None


async def create_conflict(
    session: AsyncSession,
    *,
    owner_user_id: uuid.UUID | None,
    memory_id: uuid.UUID,
    payload: ConflictCreate,
) -> MemoryConflict:
    owner = await _bind_write_owner(session, owner_user_id)
    reject_authentication_secrets(text=payload.conflicting_content)
    try:
        memory = await session.scalar(
            select(MemoryRecord)
            .where(
                MemoryRecord.memory_id == memory_id,
                MemoryRecord.user_id == owner,
                MemoryRecord.tenant_id == str(owner),
            )
            .with_for_update()
        )
        if memory is None or memory.status in ("DELETED", "EXPIRED"):
            raise UMCSNotFoundError("Active memory was not found.")
        if memory.status == "CONFLICTED":
            raise UMCSConflictError(
                "Memory already has an open conflict.",
                code="memory_already_in_conflict",
            )
        if memory.status != "ACTIVE":
            raise UMCSConflictError(
                "Only active memories can enter conflict.",
                code="memory_state_conflict",
            )

        now = datetime.now(UTC)
        row = MemoryConflict(
            id=uuid7(),
            memory_id=memory_id,
            user_id=owner,
            tenant_id=str(owner),
            conflicting_content=payload.conflicting_content,
            status="OPEN",
            source_ref=payload.source_ref,
            origin_type=payload.origin_type,
            information_freshness=payload.information_freshness,
            requires_user_clarification=payload.requires_user_clarification,
            user_clarification_status=(
                "PENDING" if payload.requires_user_clarification else "NOT_REQUIRED"
            ),
        )
        previous_version = memory.version_number
        memory.status = "CONFLICTED"
        memory.conflict_status = "OPEN"
        memory.version_number = previous_version + 1
        memory.updated_at = now
        if memory.assessed_version == previous_version:
            memory.assessed_version = memory.version_number
        _append_version(
            session,
            memory,
            previous_content=memory.content,
            reason="conflict detected",
            now=now,
        )
        # FK (memory_id, source_version_number) -> umcs_memory_versions: the new version row
        # must exist before embeddings are advanced to it (PostgreSQL checks FKs immediately).
        await session.flush()
        await _rebind_matching_embeddings(
            session,
            owner=owner,
            memory=memory,
            previous_version=previous_version,
            new_version=memory.version_number,
        )
        session.add_all([row, _audit(owner, "CONFLICT", memory_id)])
        await session.flush()
        snapshot = {
            "id": row.id,
            "memory_id": row.memory_id,
            "user_id": row.user_id,
            "tenant_id": row.tenant_id,
            "conflicting_content": row.conflicting_content,
            "status": row.status,
            "resolution": row.resolution,
            "source_ref": row.source_ref,
            "origin_type": row.origin_type,
            "information_freshness": row.information_freshness,
            "requires_user_clarification": row.requires_user_clarification,
            "user_clarification_status": row.user_clarification_status,
            "resulting_memory_id": row.resulting_memory_id,
            "created_at": row.created_at,
            "resolved_at": row.resolved_at,
        }
        await session.commit()
        return await safe_post_commit_refresh(session, row, snapshot)
    except (UMCSNotFoundError, UMCSConflictError):
        await session.rollback()
        raise
    except IntegrityError:
        await session.rollback()
        raise UMCSConflictError(
            "Memory already has an open conflict.",
            code="memory_already_in_conflict",
        ) from None
    except SQLAlchemyError as exc:
        await session.rollback()
        logger.error("UMCS conflict creation failed (%s)", type(exc).__name__)
        raise UMCSRepositoryError("Memory conflict could not be recorded.") from None


async def resolve_conflict(
    session: AsyncSession,
    *,
    owner_user_id: uuid.UUID | None,
    conflict_id: uuid.UUID,
    resolution: str,
    dismiss: bool = False,
    decision: str = "accept_conflicting",
) -> MemoryConflict:
    owner = await _bind_write_owner(session, owner_user_id)
    if dismiss:
        decision = "keep_existing"
    if not resolution.strip() or len(resolution) > 500:
        raise ValueError("A resolution of 1 to 500 characters is required.")
    if decision not in {
        "keep_existing",
        "accept_conflicting",
        "retain_both",
        "needs_clarification",
    }:
        raise ValueError("Unsupported conflict decision.")
    try:
        conflict = await session.scalar(
            select(MemoryConflict)
            .where(
                MemoryConflict.id == conflict_id,
                MemoryConflict.user_id == owner,
                MemoryConflict.tenant_id == str(owner),
                MemoryConflict.status == "OPEN",
            )
            .with_for_update()
        )
        if conflict is None:
            raise UMCSNotFoundError("Open conflict was not found.")

        memory = await session.scalar(
            select(MemoryRecord)
            .where(
                MemoryRecord.memory_id == conflict.memory_id,
                MemoryRecord.user_id == owner,
                MemoryRecord.tenant_id == str(owner),
            )
            .with_for_update()
        )
        if memory is None or memory.status != "CONFLICTED":
            raise UMCSConflictError(
                "Conflict cannot be resolved because the memory is missing or not in CONFLICTED state.",  # noqa: E501
                code="conflict_memory_state_mismatch",
            )

        now = datetime.now(UTC)
        if decision == "needs_clarification":
            conflict.requires_user_clarification = True
            conflict.user_clarification_status = "REQUESTED"
            conflict.resolution = resolution.strip()
            conflict.resolved_at = None
        else:
            conflict.status = "DISMISSED" if dismiss else "RESOLVED"
            conflict.resolution = resolution.strip()
            conflict.resolved_at = now
            conflict.user_clarification_status = "CONFIRMED"

            previous = memory.content
            previous_version = memory.version_number

            if decision in {"accept_conflicting", "retain_both"} and not dismiss:
                # Conflicting facts receive a distinct UID; sibling starts unassessed.
                sibling = MemoryRecord(
                    memory_id=uuid7(),
                    user_id=owner,
                    tenant_id=str(owner),
                    kind=memory.kind,
                    category=memory.category,
                    content=conflict.conflicting_content,
                    content_sha256=compute_content_sha256(conflict.conflicting_content),
                    version_number=1,
                    status="ACTIVE",
                    origin_type=conflict.origin_type,
                    sensitivity=memory.sensitivity,
                    trust_status="UNVERIFIED",
                    source_trust="UNVERIFIED",
                    is_instruction_like=False,
                    assessed_version=None,
                    provenance=None,
                    taint=None,
                    source_ref=conflict.source_ref,
                    embedding_status="PENDING",
                    importance=memory.importance,
                    conflict_status="NONE",
                    metadata_json=dict(memory.metadata_json or {}),
                    retention_until=memory.retention_until,
                    retention_class=memory.retention_class,
                    created_at=now,
                    updated_at=now,
                )
                session.add(sibling)
                await session.flush()
                conflict.resulting_memory_id = sibling.memory_id
                _append_version(
                    session,
                    sibling,
                    previous_content=None,
                    reason=f"conflict decision: {decision}",
                    now=now,
                )

            if decision == "accept_conflicting" and not dismiss:
                memory.status = "OUTDATED"
                memory.conflict_status = "RESOLVED"
            else:
                memory.status = "ACTIVE"
                memory.conflict_status = "DISMISSED" if dismiss else "RESOLVED"

            memory.version_number = previous_version + 1
            memory.updated_at = now
            if memory.assessed_version == previous_version:
                memory.assessed_version = memory.version_number
            _append_version(
                session,
                memory,
                previous_content=previous,
                reason=f"conflict decision: {decision}",
                now=now,
            )
            # FK (memory_id, source_version_number) -> umcs_memory_versions: the new version row
            # must exist before embeddings are advanced to it (PostgreSQL checks FKs immediately).
            await session.flush()
            await _rebind_matching_embeddings(
                session,
                owner=owner,
                memory=memory,
                previous_version=previous_version,
                new_version=memory.version_number,
            )

        session.add(_audit(owner, "CONFLICT", conflict.memory_id))
        await session.flush()
        snapshot = {
            "id": conflict.id,
            "memory_id": conflict.memory_id,
            "user_id": conflict.user_id,
            "tenant_id": conflict.tenant_id,
            "conflicting_content": conflict.conflicting_content,
            "status": conflict.status,
            "resolution": conflict.resolution,
            "source_ref": conflict.source_ref,
            "origin_type": conflict.origin_type,
            "information_freshness": conflict.information_freshness,
            "requires_user_clarification": conflict.requires_user_clarification,
            "user_clarification_status": conflict.user_clarification_status,
            "resulting_memory_id": conflict.resulting_memory_id,
            "created_at": conflict.created_at,
            "resolved_at": conflict.resolved_at,
        }
        await session.commit()
        return await safe_post_commit_refresh(session, conflict, snapshot)
    except (UMCSNotFoundError, UMCSConflictError):
        await session.rollback()
        raise
    except IntegrityError:
        await session.rollback()
        raise UMCSConcurrencyError(
            "Conflict resolution collided with a concurrent update."
        ) from None
    except SQLAlchemyError as exc:
        await session.rollback()
        logger.error("UMCS conflict resolution failed (%s)", type(exc).__name__)
        raise UMCSRepositoryError("Memory conflict could not be resolved.") from None


async def register_vault_pointer(
    session: AsyncSession,
    *,
    owner_user_id: uuid.UUID | None,
    object_ref: VaultObjectRef,
    retention_until: datetime | None = None,
) -> SensitiveVaultRecord:
    """Store pointer metadata for a vault object. No plaintext/bytes/keys are stored here."""
    owner = await _bind_write_owner(session, owner_user_id)
    if object_ref.owner_user_id != str(owner):
        raise UMCSOwnershipError("Vault object owner does not match the verified owner.")
    classification = Classification(object_ref.classification)
    if classification not in (Classification.CONFIDENTIAL, Classification.SECRET):
        raise ValueError("Vault pointers require CONFIDENTIAL or SECRET classification.")
    if not object_ref.object_id.strip() or not object_ref.key_reference.strip():
        raise ValueError("Vault object reference and key reference are required.")
    if retention_until is not None and (
        retention_until.tzinfo is None or retention_until.utcoffset() is None
    ):
        raise ValueError("retention_until must be timezone-aware.")
    try:
        row = SensitiveVaultRecord(
            id=uuid7(),
            user_id=owner,
            tenant_id=str(owner),
            vault_object_ref=object_ref.object_id,
            classification=classification.value,
            key_reference=object_ref.key_reference,
            retention_until=retention_until,
        )
        session.add(row)
        await session.flush()
        snapshot = {
            "id": row.id,
            "user_id": row.user_id,
            "tenant_id": row.tenant_id,
            "vault_object_ref": row.vault_object_ref,
            "classification": row.classification,
            "key_reference": row.key_reference,
            "deletion_status": "ACTIVE",
            "retention_until": row.retention_until,
            "deleted_at": None,
            "created_at": datetime.now(UTC),
        }
        await session.commit()
        return await safe_post_commit_refresh(session, row, snapshot)
    except IntegrityError:
        await session.rollback()
        raise UMCSConflictError(
            "Vault object reference is already registered.", code="vault_pointer_exists"
        ) from None
    except SQLAlchemyError as exc:
        await session.rollback()
        logger.error("UMCS vault pointer persistence failed (%s)", type(exc).__name__)
        raise UMCSRepositoryError("Vault pointer could not be persisted.") from None


async def run_retention_sweep(
    session: AsyncSession,
    *,
    owner_user_id: uuid.UUID | None,
    batch_size: int = 200,
    now: datetime | None = None,
    vault_adapter: SensitiveVaultAdapter | None = None,
    task_status_resolver: TaskStatusResolver | None = None,
) -> dict[str, int]:
    """Bounded, idempotent expiry executor; caller (SREM/ops) owns scheduling.

    TOME/WORE status is consumed through the optional resolver; unknown task/run state fails
    closed and protects referenced context rather than inventing a lifecycle decision.
    """
    owner = await _bind_write_owner(session, owner_user_id)
    if not 1 <= batch_size <= 1000:
        raise ValueError("Retention batch size must be between 1 and 1000.")
    instant = now or datetime.now(UTC)
    vault_pending = 0
    try:
        expired = (
            await session.scalars(
                select(MemoryRecord)
                .where(
                    MemoryRecord.user_id == owner,
                    MemoryRecord.tenant_id == str(owner),
                    MemoryRecord.status.in_(("ACTIVE", "OUTDATED", "ARCHIVED", "CONFLICTED")),
                    MemoryRecord.retention_class == "TEMPORARY",
                    MemoryRecord.retention_until.is_not(None),
                    MemoryRecord.retention_until <= instant,
                )
                .order_by(MemoryRecord.retention_until)
                .limit(min(batch_size * 10, 10000))
                .with_for_update(skip_locked=True)
            )
        ).all()
        expired_memory_count = 0
        for memory in expired:
            if expired_memory_count >= batch_size:
                break
            if await _task_context_is_protected(
                task_status_resolver, task_ref=memory.task_ref, run_ref=memory.run_ref
            ):
                continue
            await session.execute(
                delete(MemoryEmbedding).where(
                    MemoryEmbedding.memory_id == memory.memory_id,
                    MemoryEmbedding.user_id == owner,
                    MemoryEmbedding.tenant_id == str(owner),
                )
            )
            await _enable_version_purge(session)
            await session.execute(
                delete(MemoryVersion).where(
                    MemoryVersion.memory_id == memory.memory_id,
                    MemoryVersion.user_id == owner,
                    MemoryVersion.tenant_id == str(owner),
                )
            )
            await _erase_conflict_payloads(session, owner=owner, memory_id=memory.memory_id)
            vault_pending += await _release_vault_pointer(session, owner=owner, record=memory)
            _apply_tombstone(memory, status="EXPIRED", content_marker="[expired]", now=instant)
            session.add(_audit(owner, "EXPIRE", memory.memory_id))
            expired_memory_count += 1

        due_contexts = (
            await session.scalars(
                select(ConversationContext)
                .where(
                    ConversationContext.user_id == owner,
                    ConversationContext.tenant_id == str(owner),
                    ConversationContext.expires_at <= instant,
                )
                .order_by(ConversationContext.expires_at)
                .limit(min(batch_size * 10, 10000))
                .with_for_update(skip_locked=True)
            )
        ).all()
        expired_context_count = 0
        for context in due_contexts:
            if expired_context_count >= batch_size:
                break
            if await _task_context_is_protected(
                task_status_resolver, task_ref=context.task_ref, run_ref=context.run_ref
            ):
                continue
            session.add(_audit(owner, "EXPIRE", audit_ref=f"context:{context.id}"))
            await session.delete(context)
            expired_context_count += 1

        due_vaults = (
            await session.scalars(
                select(SensitiveVaultRecord)
                .where(
                    SensitiveVaultRecord.user_id == owner,
                    SensitiveVaultRecord.tenant_id == str(owner),
                    SensitiveVaultRecord.deletion_status == "ACTIVE",
                    SensitiveVaultRecord.retention_until.is_not(None),
                    SensitiveVaultRecord.retention_until <= instant,
                )
                .order_by(SensitiveVaultRecord.retention_until)
                .limit(batch_size)
                .with_for_update(skip_locked=True)
            )
        ).all()
        for vault in due_vaults:
            vault.deletion_status = "PENDING_DELETE"
            vault_pending += 1

        await session.commit()
        memories_expired = expired_memory_count
        contexts_expired = expired_context_count
    except SQLAlchemyError as exc:
        await session.rollback()
        logger.error("UMCS retention sweep failed (%s)", type(exc).__name__)
        raise UMCSRepositoryError("Retention processing failed.") from None

    vault_deleted = 0
    if vault_adapter is not None:
        try:
            pending = (
                await session.execute(
                    select(SensitiveVaultRecord.id, SensitiveVaultRecord.vault_object_ref)
                    .where(
                        SensitiveVaultRecord.user_id == owner,
                        SensitiveVaultRecord.tenant_id == str(owner),
                        SensitiveVaultRecord.deletion_status == "PENDING_DELETE",
                    )
                    .order_by(SensitiveVaultRecord.created_at)
                    .limit(batch_size)
                )
            ).all()
            await session.rollback()
        except SQLAlchemyError as exc:
            await session.rollback()
            logger.error("UMCS vault pending lookup failed (%s)", type(exc).__name__)
            pending = []
        for vault_id, object_ref in pending:
            try:
                await vault_adapter.delete(owner_user_id=str(owner), object_id=object_ref)
            except Exception as exc:
                logger.error("UMCS vault adapter delete failed (%s)", type(exc).__name__)
                try:
                    await attach_umcs_write_context(session)
                    session.add(_vault_audit(owner, vault_id, "ERROR"))
                    await session.commit()
                except SQLAlchemyError:
                    await session.rollback()
                continue
            try:
                await attach_umcs_write_context(session)
                vault_row = await session.scalar(
                    select(SensitiveVaultRecord)
                    .where(
                        SensitiveVaultRecord.id == vault_id,
                        SensitiveVaultRecord.user_id == owner,
                        SensitiveVaultRecord.tenant_id == str(owner),
                    )
                    .with_for_update()
                )
                if vault_row is not None:
                    vault_row.deletion_status = "DELETED"
                    vault_row.deleted_at = instant
                    session.add(_vault_audit(owner, vault_id, "SUCCESS"))
                await session.commit()
                vault_deleted += 1
            except SQLAlchemyError as exc:
                await session.rollback()
                logger.error("UMCS vault delete confirmation failed (%s)", type(exc).__name__)

    return {
        "memories_expired": memories_expired,
        "contexts_expired": contexts_expired,
        "vault_records_pending_delete": vault_pending,
        "vault_records_deleted": vault_deleted,
    }


async def list_open_conflicts(
    session: AsyncSession,
    *,
    owner_user_id: uuid.UUID | None,
    memory_id: uuid.UUID | None = None,
    limit: int = 50,
) -> list[MemoryConflict]:
    owner = _bind_read_owner(session, owner_user_id)
    if not 1 <= limit <= 100:
        raise ValueError("Conflict limit must be between 1 and 100.")
    try:
        query = select(MemoryConflict).where(
            MemoryConflict.user_id == owner,
            MemoryConflict.tenant_id == str(owner),
            MemoryConflict.status == "OPEN",
        )
        if memory_id is not None:
            query = query.where(MemoryConflict.memory_id == memory_id)
        return list(
            (
                await session.scalars(query.order_by(MemoryConflict.created_at.desc()).limit(limit))
            ).all()
        )
    except SQLAlchemyError as exc:
        logger.error("UMCS conflict listing failed (%s)", type(exc).__name__)
        raise UMCSRepositoryError("Memory conflicts could not be listed.") from None


async def list_memory_versions(
    session: AsyncSession,
    *,
    owner_user_id: uuid.UUID | None,
    memory_id: uuid.UUID,
    limit: int = 100,
) -> list[MemoryVersion]:
    owner = _bind_read_owner(session, owner_user_id)
    if not 1 <= limit <= 200:
        raise ValueError("Version limit must be between 1 and 200.")
    try:
        exists = await session.scalar(
            select(MemoryRecord.memory_id).where(
                MemoryRecord.memory_id == memory_id,
                MemoryRecord.user_id == owner,
                MemoryRecord.tenant_id == str(owner),
            )
        )
        if exists is None:
            raise UMCSNotFoundError("Memory was not found.")
        emb_subquery = (
            select(MemoryEmbedding.embedding_version)
            .where(
                MemoryEmbedding.memory_id == MemoryVersion.memory_id,
                MemoryEmbedding.user_id == MemoryVersion.user_id,
                MemoryEmbedding.tenant_id == MemoryVersion.tenant_id,
                MemoryEmbedding.source_version_number == MemoryVersion.version_number,
                MemoryEmbedding.status == "READY",
            )
            .order_by(MemoryEmbedding.created_at.desc())
            .limit(1)
            .scalar_subquery()
        )
        rows = (
            await session.execute(
                select(MemoryVersion, emb_subquery.label("derived_embedding_version"))
                .where(
                    MemoryVersion.memory_id == memory_id,
                    MemoryVersion.user_id == owner,
                    MemoryVersion.tenant_id == str(owner),
                )
                .order_by(MemoryVersion.version_number.desc())
                .limit(limit)
            )
        ).all()
        result: list[MemoryVersion] = []
        for version_row, derived_emb_version in rows:
            session.expunge(version_row)
            version_row.embedding_version = derived_emb_version
            result.append(version_row)
        return result
    except UMCSNotFoundError:
        raise
    except SQLAlchemyError as exc:
        logger.error("UMCS version history read failed (%s)", type(exc).__name__)
        raise UMCSRepositoryError("Memory version history could not be retrieved.") from None


async def assemble_full_context(session: AsyncSession, **kwargs: Any) -> Any:
    """Prompt 8 entry point: token-budgeted context assembly.

    Thin delegate to `app.umcs.context_assembly.assemble_full_context`; imported
    lazily because that module itself builds on `assemble_context` above.
    """
    from app.umcs.context_assembly import assemble_full_context as _impl

    return await _impl(session, **kwargs)
