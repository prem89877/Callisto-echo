"""UMCS embedding orchestration; CIMS remains the sole model/provider owner.

This module deliberately defines only a port. It contains no provider SDK, credentials,
registry, routing table, gateway or network implementation.
"""

from __future__ import annotations

import asyncio
import logging
import math
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, Protocol, cast

from sqlalchemy import CursorResult, delete, func, or_, select, update
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession

from app.aisl.content_checks import injection_findings, minimize_sensitive, normalize_text
from app.db.models.user_data import MemoryRecord
from app.db.rls import attach_umcs_write_context, attach_user_context
from app.umcs.identity import uuid7
from app.umcs.models import (
    ActiveEmbeddingSpace,
    EmbeddingMigration,
    EmbeddingMigrationItem,
    MemoryEmbedding,
)
from app.umcs.repository import (
    RESTRICTED_RETRIEVAL_SENSITIVITIES,
    _clear_embedding_fields,
    compute_content_sha256,
)
from app.umcs.secret_guard import reject_authentication_secrets

logger = logging.getLogger("callisto.umcs.embedding")
SUPPORTED_DIMENSIONS = frozenset({1536})
CIMS_TIMEOUT_SECONDS = 30.0
MAX_RETRY_ATTEMPTS = 3
EMBEDDING_ITEM_LEASE_SECONDS = 300
DEFAULT_STALE_RETENTION_DAYS = 30
DEFAULT_STALE_MAX_VERSIONS_PER_MEMORY = 3


class EmbeddingError(RuntimeError):
    """Safe embedding orchestration error; provider details are not exposed."""


@dataclass(frozen=True, slots=True)
class CIMSVector:
    model: str
    version: str
    dimensions: int
    vector: list[float]


@dataclass(frozen=True, slots=True)
class SupersededEmbedding:
    """Returned when a memory changes while the CIMS call is in flight (no lock held)."""

    status: str
    memory_id: uuid.UUID
    snapshot_version: int
    current_version: int | None = None


class CIMSEmbeddingPort(Protocol):
    """Contract CIMS must implement; UMCS does not call providers directly.

    CIMS must authenticate the internal caller, apply its own provider/model policy and
    return the exact model/version/dimension used. `request_id` is an idempotency key.
    No credentials or provider-specific fields cross this interface.
    """

    async def generate_embedding(
        self,
        *,
        text: str,
        purpose: str,
        request_id: str,
        user_id: str,
        tenant_id: str,
        expected_dimensions: int = 1536,
        target_model: str | None = None,
        target_version: str | None = None,
    ) -> CIMSVector: ...


def _owner_read(session: AsyncSession, owner_user_id: uuid.UUID | None) -> uuid.UUID:
    if owner_user_id is None:
        raise EmbeddingError("verified_memory_owner_required")
    if not session.sync_session.info.get("callisto_user_context_attached"):
        attach_user_context(session, owner_user_id)
    return owner_user_id


def _as_utc(value: datetime) -> datetime:
    """Treat naive datetimes (e.g. returned by SQLite) as UTC so comparisons never raise."""
    return value if value.tzinfo is not None else value.replace(tzinfo=UTC)


async def _owner_write(session: AsyncSession, owner_user_id: uuid.UUID | None) -> uuid.UUID:
    owner = _owner_read(session, owner_user_id)
    await attach_umcs_write_context(session)
    return owner


def _is_memory_eligible(memory: MemoryRecord, now: datetime) -> bool:
    if memory.status != "ACTIVE":
        return False
    if memory.vault_record_id is not None:
        return False
    if memory.sensitivity in RESTRICTED_RETRIEVAL_SENSITIVITIES:
        return False
    if memory.trust_status == "QUARANTINED":
        return False
    if memory.retention_until is not None and _as_utc(memory.retention_until) <= _as_utc(now):
        return False
    return True


def _eligible_memory_filter(owner: uuid.UUID, now: datetime) -> tuple[Any, ...]:
    return (
        MemoryRecord.user_id == owner,
        MemoryRecord.tenant_id == str(owner),
        MemoryRecord.status == "ACTIVE",
        MemoryRecord.vault_record_id.is_(None),
        (
            MemoryRecord.sensitivity.is_(None)
            | MemoryRecord.sensitivity.notin_(tuple(RESTRICTED_RETRIEVAL_SENSITIVITIES))
        ),
        MemoryRecord.trust_status != "QUARANTINED",
        (MemoryRecord.retention_until.is_(None) | (MemoryRecord.retention_until > now)),
    )


async def screen_embedding_text(content: str, *, content_ref: str) -> str:
    """Reject empty, secret-like, sensitive, or injection-flagged content before calling CIMS."""
    if not isinstance(content, str) or not content.strip():
        raise EmbeddingError("memory_content_invalid")
    try:
        reject_authentication_secrets(text=content)
    except Exception:
        raise EmbeddingError("sensitive_or_unresolved_content_excluded_from_embeddings") from None
    normalized = normalize_text(content)
    minimized, sensitivity = minimize_sensitive(normalized)
    if sensitivity != "LOW" or minimized != content:
        raise EmbeddingError("sensitive_or_unresolved_content_excluded_from_embeddings")
    findings = await injection_findings(
        content, source_kind="umcs_embedding", content_ref=content_ref
    )
    if findings:
        raise EmbeddingError("aisl_embedding_screen_rejected")
    return content


_screen_content = screen_embedding_text


def validate_cims_vector(
    result: CIMSVector,
    *,
    model: str | None = None,
    version: str | None = None,
    dimensions: int = 1536,
) -> list[float]:
    if not isinstance(result, CIMSVector):
        raise EmbeddingError("cims_embedding_response_invalid")
    if (
        not isinstance(result.model, str)
        or not result.model.strip()
        or not isinstance(result.version, str)
        or not result.version.strip()
    ):
        raise EmbeddingError("cims_embedding_model_version_missing")
    if model is not None and result.model != model:
        raise EmbeddingError("cims_embedding_model_mismatch")
    if version is not None and result.version != version:
        raise EmbeddingError("cims_embedding_version_mismatch")
    if dimensions not in SUPPORTED_DIMENSIONS or result.dimensions != dimensions:
        raise EmbeddingError("cims_embedding_dimension_mismatch")
    if not isinstance(result.vector, list) or len(result.vector) != dimensions:
        raise EmbeddingError("cims_embedding_vector_length_invalid")
    if any(
        isinstance(value, bool)
        or not isinstance(value, (int, float))
        or not math.isfinite(float(value))
        for value in result.vector
    ):
        raise EmbeddingError("cims_embedding_vector_non_finite")
    if any(abs(float(value)) >= 1e38 for value in result.vector):
        raise EmbeddingError("cims_embedding_vector_value_out_of_range")
    return [float(value) for value in result.vector]


_validate_vector = validate_cims_vector


async def get_active_embedding_space(
    session: AsyncSession, *, owner: uuid.UUID
) -> ActiveEmbeddingSpace | None:
    _owner_read(session, owner)
    _ret: ActiveEmbeddingSpace | None = await session.scalar(
        select(ActiveEmbeddingSpace).where(
            ActiveEmbeddingSpace.user_id == owner,
            ActiveEmbeddingSpace.tenant_id == str(owner),
        )
    )
    return _ret


async def _mark_unindexed_memory_failed(
    session: AsyncSession, *, owner: uuid.UUID, memory_id: uuid.UUID
) -> None:
    """Only mark FAILED when no valid current-version, active-space READY embedding exists."""
    try:
        await attach_umcs_write_context(session)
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
            await session.rollback()
            return
        active_space = await session.scalar(
            select(ActiveEmbeddingSpace).where(
                ActiveEmbeddingSpace.user_id == owner,
                ActiveEmbeddingSpace.tenant_id == str(owner),
            )
        )
        filters: list[Any] = [
            MemoryEmbedding.memory_id == memory_id,
            MemoryEmbedding.user_id == owner,
            MemoryEmbedding.tenant_id == str(owner),
            MemoryEmbedding.source_version_number == memory.version_number,
            MemoryEmbedding.status == "READY",
            MemoryEmbedding.content_sha256 == memory.content_sha256,
        ]
        if active_space is not None:
            filters.extend(
                [
                    MemoryEmbedding.embedding_model == active_space.active_model,
                    MemoryEmbedding.embedding_version == active_space.active_version,
                    MemoryEmbedding.embedding_dimension == active_space.active_dimensions,
                ]
            )
        current = await session.scalar(select(MemoryEmbedding.id).where(*filters).limit(1))
        if current is None:
            memory.embedding_ref = None
            memory.embedding_model = None
            memory.embedding_version = None
            memory.embedding_dimension = None
            memory.embedded_at = None
            memory.embedding_status = "FAILED"
        await session.commit()
    except SQLAlchemyError:
        await session.rollback()


async def generate_and_store_embedding(
    session: AsyncSession,
    *,
    owner_user_id: uuid.UUID | None,
    memory_id: uuid.UUID,
    cims: CIMSEmbeddingPort | None,
    model: str | None = None,
    version: str | None = None,
    dimensions: int = 1536,
    migration_id: uuid.UUID | None = None,
) -> MemoryEmbedding | SupersededEmbedding:
    """Orchestrate CIMS embedding generation without holding a DB lock during the external call."""
    owner = _owner_read(session, owner_user_id)
    if cims is None:
        await _mark_unindexed_memory_failed(session, owner=owner, memory_id=memory_id)
        raise EmbeddingError("cims_embedding_adapter_unavailable")
    if (
        (model is None) != (version is None)
        or (
            model is not None and version is not None and (not model.strip() or not version.strip())
        )
        or dimensions not in SUPPORTED_DIMENSIONS
    ):
        raise EmbeddingError("embedding_target_invalid")

    # ------------------------------------------------------------------ Phase 1: Read snapshot
    try:
        now = datetime.now(UTC)
        memory = await session.scalar(
            select(MemoryRecord).where(
                MemoryRecord.memory_id == memory_id,
                *_eligible_memory_filter(owner, now),
            )
        )
        if memory is None:
            raise EmbeddingError("eligible_memory_not_found")

        snapshot_version = memory.version_number
        snapshot_content = memory.content
        snapshot_hash = memory.content_sha256 or compute_content_sha256(snapshot_content)
        active_space = await session.scalar(
            select(ActiveEmbeddingSpace).where(
                ActiveEmbeddingSpace.user_id == owner,
                ActiveEmbeddingSpace.tenant_id == str(owner),
            )
        )

        if migration_id is None and model is None and version is None:
            target_m = (
                active_space.active_model if active_space is not None else memory.embedding_model
            )
            target_v = (
                active_space.active_version
                if active_space is not None
                else memory.embedding_version
            )
            if memory.embedding_status == "READY" and target_m and target_v:
                existing_ready = await session.scalar(
                    select(MemoryEmbedding).where(
                        MemoryEmbedding.memory_id == memory_id,
                        MemoryEmbedding.user_id == owner,
                        MemoryEmbedding.tenant_id == str(owner),
                        MemoryEmbedding.source_version_number == snapshot_version,
                        MemoryEmbedding.embedding_model == target_m,
                        MemoryEmbedding.embedding_version == target_v,
                        MemoryEmbedding.status == "READY",
                        MemoryEmbedding.content_sha256 == snapshot_hash,
                        MemoryEmbedding.embedding_dimension == dimensions,
                    )
                )
                if existing_ready is not None:
                    return existing_ready

        if model is not None and version is not None:
            existing_target = await session.scalar(
                select(MemoryEmbedding).where(
                    MemoryEmbedding.memory_id == memory_id,
                    MemoryEmbedding.user_id == owner,
                    MemoryEmbedding.tenant_id == str(owner),
                    MemoryEmbedding.source_version_number == snapshot_version,
                    MemoryEmbedding.embedding_model == model,
                    MemoryEmbedding.embedding_version == version,
                    MemoryEmbedding.status == "READY",
                    MemoryEmbedding.content_sha256 == snapshot_hash,
                    MemoryEmbedding.embedding_dimension == dimensions,
                )
            )
            if existing_target is not None:
                if migration_id is None:
                    if active_space is not None and (
                        active_space.active_model != model
                        or active_space.active_version != version
                        or active_space.active_dimensions != dimensions
                    ):
                        raise EmbeddingError("cims_embedding_space_mismatch")
                    if (
                        memory.embedding_ref != existing_target.id
                        or memory.embedding_status != "READY"
                    ):
                        await attach_umcs_write_context(session)
                        locked = await session.scalar(
                            select(MemoryRecord)
                            .where(
                                MemoryRecord.memory_id == memory_id,
                                MemoryRecord.user_id == owner,
                                MemoryRecord.tenant_id == str(owner),
                            )
                            .with_for_update()
                        )
                        if locked is not None and locked.version_number == snapshot_version:
                            if active_space is None:
                                session.add(
                                    ActiveEmbeddingSpace(
                                        id=uuid7(),
                                        user_id=owner,
                                        tenant_id=str(owner),
                                        active_model=model,
                                        active_version=version,
                                        active_dimensions=dimensions,
                                        updated_at=now,
                                    )
                                )
                            locked.embedding_ref = existing_target.id
                            locked.embedding_model = model
                            locked.embedding_version = version
                            locked.embedding_dimension = dimensions
                            locked.embedded_at = existing_target.embedded_at
                            locked.embedding_status = "READY"
                            await session.commit()
                return existing_target

        # Release the read transaction/snapshot before screening & external CIMS call (D1).
        await session.rollback()
    except EmbeddingError:
        await session.rollback()
        raise
    except SQLAlchemyError as exc:
        await session.rollback()
        logger.error("UMCS embedding snapshot read failed (%s)", type(exc).__name__)
        raise EmbeddingError("embedding_persistence_failed") from None

    # ------------------------------------------------- Phase 2: Screen + CIMS (NO DB lock held)
    try:
        content = await screen_embedding_text(snapshot_content, content_ref=str(memory_id))
        content_hash = compute_content_sha256(content)
        if content_hash != snapshot_hash:
            return SupersededEmbedding(
                status="SUPERSEDED",
                memory_id=memory_id,
                snapshot_version=snapshot_version,
                current_version=snapshot_version,
            )
        request_id = (
            f"umcs:{memory_id}:v{snapshot_version}:"
            f"{model or 'cims-default'}:{version or 'active'}:{dimensions}"
        )
        result = await asyncio.wait_for(
            cims.generate_embedding(
                text=content,
                purpose="memory_write",
                request_id=request_id,
                user_id=str(owner),
                tenant_id=str(owner),
                expected_dimensions=dimensions,
                target_model=model,
                target_version=version,
            ),
            timeout=CIMS_TIMEOUT_SECONDS,
        )
        vector = validate_cims_vector(result, model=model, version=version, dimensions=dimensions)
        used_model, used_version = result.model, result.version
    except EmbeddingError as exc:
        if str(exc).startswith(("cims_", "sensitive_", "aisl_")):
            await _mark_unindexed_memory_failed(session, owner=owner, memory_id=memory_id)
        raise
    except TimeoutError:
        await _mark_unindexed_memory_failed(session, owner=owner, memory_id=memory_id)
        logger.warning("CIMS embedding request timed out")
        raise EmbeddingError("cims_embedding_timeout") from None
    except Exception as exc:
        await _mark_unindexed_memory_failed(session, owner=owner, memory_id=memory_id)
        logger.warning("CIMS embedding request failed (%s)", type(exc).__name__)
        raise EmbeddingError("cims_embedding_request_failed") from None

    # ---------------------------------------------- Phase 3: Re-lock, re-verify, and persist
    try:
        await attach_umcs_write_context(session)
        now = datetime.now(UTC)
        memory = await session.scalar(
            select(MemoryRecord)
            .where(
                MemoryRecord.memory_id == memory_id,
                MemoryRecord.user_id == owner,
                MemoryRecord.tenant_id == str(owner),
            )
            .with_for_update()
        )
        if (
            memory is None
            or not _is_memory_eligible(memory, now)
            or memory.version_number != snapshot_version
            or memory.content_sha256 != content_hash
        ):
            current_ver = memory.version_number if memory is not None else None
            await session.rollback()
            return SupersededEmbedding(
                status="SUPERSEDED",
                memory_id=memory_id,
                snapshot_version=snapshot_version,
                current_version=current_ver,
            )

        if migration_id is None:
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
                        active_model=used_model,
                        active_version=used_version,
                        active_dimensions=dimensions,
                        updated_at=now,
                    )
                )
            elif (
                active_space.active_model,
                active_space.active_version,
                active_space.active_dimensions,
            ) != (used_model, used_version, dimensions):
                raise EmbeddingError("cims_embedding_space_mismatch")

        existing = await session.scalar(
            select(MemoryEmbedding)
            .where(
                MemoryEmbedding.memory_id == memory_id,
                MemoryEmbedding.user_id == owner,
                MemoryEmbedding.tenant_id == str(owner),
                MemoryEmbedding.source_version_number == snapshot_version,
                MemoryEmbedding.embedding_model == used_model,
                MemoryEmbedding.embedding_version == used_version,
            )
            .with_for_update()
        )
        if (
            existing is not None
            and existing.status == "READY"
            and existing.content_sha256 == content_hash
            and existing.embedding_dimension == dimensions
        ):
            if migration_id is None and (
                memory.embedding_ref != existing.id or memory.embedding_status != "READY"
            ):
                memory.embedding_ref = existing.id
                memory.embedding_model = used_model
                memory.embedding_version = used_version
                memory.embedding_dimension = dimensions
                memory.embedded_at = existing.embedded_at
                memory.embedding_status = "READY"
                await session.commit()
            else:
                await session.rollback()
            # rollback() expires loaded rows; never return an expired instance to async callers.
            await session.refresh(existing)
            return existing

        if existing is None:
            row = MemoryEmbedding(
                id=uuid7(),
                memory_id=memory_id,
                user_id=owner,
                tenant_id=str(owner),
                embedding_model=used_model,
                embedding_version=used_version,
                source_version_number=snapshot_version,
                dimensions=dimensions,
                embedding_dimension=dimensions,
                embedding=vector,
                status="READY",
                content_sha256=content_hash,
                embedded_at=now,
                migration_id=migration_id,
            )
            session.add(row)
        else:
            existing.embedding = vector
            existing.dimensions = dimensions
            existing.embedding_dimension = dimensions
            existing.content_sha256 = content_hash
            existing.status = "READY"
            existing.embedded_at = now
            existing.migration_id = migration_id
            row = existing

        # D2: Batches NEVER switch live memory pointers; only direct writes or activation do.
        if migration_id is None:
            memory.embedding_ref = row.id
            memory.embedding_model = used_model
            memory.embedding_version = used_version
            memory.embedding_dimension = dimensions
            memory.embedded_at = now
            memory.embedding_status = "READY"

        await session.commit()
        await session.refresh(row)

        verified = await session.scalar(
            select(MemoryEmbedding).where(
                MemoryEmbedding.id == row.id,
                MemoryEmbedding.memory_id == memory_id,
                MemoryEmbedding.source_version_number == snapshot_version,
                MemoryEmbedding.user_id == owner,
                MemoryEmbedding.tenant_id == str(owner),
                MemoryEmbedding.status == "READY",
                MemoryEmbedding.content_sha256 == content_hash,
                MemoryEmbedding.embedding_dimension == dimensions,
            )
        )
        if verified is None:
            raise EmbeddingError("embedding_persistence_verification_failed")
        return verified
    except EmbeddingError as exc:
        await session.rollback()
        if str(exc).startswith(
            ("cims_embedding_", "cims_", "embedding_persistence_verification_failed")
        ):
            await _mark_unindexed_memory_failed(session, owner=owner, memory_id=memory_id)
        raise
    except IntegrityError:
        await session.rollback()
        winner = await session.scalar(
            select(MemoryEmbedding).where(
                MemoryEmbedding.memory_id == memory_id,
                MemoryEmbedding.user_id == owner,
                MemoryEmbedding.tenant_id == str(owner),
                MemoryEmbedding.source_version_number == snapshot_version,
                MemoryEmbedding.embedding_model == used_model,
                MemoryEmbedding.embedding_version == used_version,
                MemoryEmbedding.status == "READY",
                MemoryEmbedding.content_sha256 == content_hash,
                MemoryEmbedding.embedding_dimension == dimensions,
            )
        )
        if winner is not None:
            if migration_id is None:
                await attach_umcs_write_context(session)
                mem = await session.scalar(
                    select(MemoryRecord)
                    .where(
                        MemoryRecord.memory_id == memory_id,
                        MemoryRecord.user_id == owner,
                        MemoryRecord.tenant_id == str(owner),
                    )
                    .with_for_update()
                )
                if (
                    mem is not None
                    and mem.version_number == snapshot_version
                    and mem.content_sha256 == content_hash
                    and (mem.embedding_ref != winner.id or mem.embedding_status != "READY")
                ):
                    mem.embedding_ref = winner.id
                    mem.embedding_model = used_model
                    mem.embedding_version = used_version
                    mem.embedding_dimension = dimensions
                    mem.embedded_at = winner.embedded_at
                    mem.embedding_status = "READY"
                    await session.commit()
            # Never hand back an expired instance: callers read its attributes in async code.
            await session.refresh(winner)
            return winner
        raise EmbeddingError("embedding_duplicate_conflict") from None
    except SQLAlchemyError as exc:
        await session.rollback()
        logger.error("UMCS embedding persistence failed (%s)", type(exc).__name__)
        raise EmbeddingError("embedding_persistence_failed") from None


async def generate_query_vector(
    *,
    cims: CIMSEmbeddingPort | None,
    query: str,
    owner: uuid.UUID,
    dimensions: int = 1536,
    active_space: ActiveEmbeddingSpace | None = None,
) -> CIMSVector:
    if cims is None:
        raise EmbeddingError("cims_embedding_adapter_unavailable")
    if dimensions not in SUPPORTED_DIMENSIONS:
        raise EmbeddingError("cims_embedding_dimension_mismatch")
    content = await screen_embedding_text(query, content_ref="query")
    try:
        result = await asyncio.wait_for(
            cims.generate_embedding(
                text=content,
                purpose="memory_query",
                expected_dimensions=dimensions,
                request_id=f"umcs-query:{uuid7()}",
                user_id=str(owner),
                tenant_id=str(owner),
            ),
            timeout=CIMS_TIMEOUT_SECONDS,
        )
        validate_cims_vector(result, dimensions=dimensions)
        if active_space is not None and (
            result.model != active_space.active_model
            or result.version != active_space.active_version
            or result.dimensions != active_space.active_dimensions
        ):
            raise EmbeddingError("cims_embedding_space_mismatch")
        return result
    except TimeoutError:
        raise EmbeddingError("cims_embedding_timeout") from None
    except EmbeddingError:
        raise
    except Exception as exc:
        logger.warning("CIMS query embedding failed (%s)", type(exc).__name__)
        raise EmbeddingError("cims_embedding_request_failed") from None


async def start_embedding_migration(
    session: AsyncSession,
    *,
    owner_user_id: uuid.UUID | None,
    model: str,
    version: str,
    dimensions: int = 1536,
) -> EmbeddingMigration:
    owner = await _owner_write(session, owner_user_id)
    if not model.strip() or not version.strip() or dimensions not in SUPPORTED_DIMENSIONS:
        raise EmbeddingError("embedding_migration_target_invalid")
    now = datetime.now(UTC)
    job = EmbeddingMigration(
        id=uuid7(),
        user_id=owner,
        tenant_id=str(owner),
        target_model=model,
        target_version=version,
        target_dimensions=dimensions,
        status="PLANNED",
        created_at=now,
    )
    try:
        memories = (
            await session.scalars(
                select(MemoryRecord)
                .where(*_eligible_memory_filter(owner, now))
                .order_by(MemoryRecord.updated_at)
            )
        ).all()
        job.total_items = len(memories)
        session.add(job)
        for memory in memories:
            session.add(
                EmbeddingMigrationItem(
                    id=uuid7(),
                    migration_id=job.id,
                    user_id=owner,
                    tenant_id=str(owner),
                    memory_id=memory.memory_id,
                    memory_version=memory.version_number,
                    status="PENDING",
                    updated_at=now,
                )
            )
        if not memories:
            job.status = "COMPLETED"
            job.finished_at = now
        await session.commit()
        await session.refresh(job)
        return job
    except SQLAlchemyError as exc:
        await session.rollback()
        logger.error("UMCS embedding migration plan failed (%s)", type(exc).__name__)
        raise EmbeddingError("embedding_migration_plan_failed") from None


async def _reconcile_migration_items(
    session: AsyncSession,
    *,
    owner: uuid.UUID,
    job: EmbeddingMigration,
    now: datetime,
) -> int:
    """Ensure memories created/updated after planning are queued before COMPLETED/activation."""
    eligible = (
        await session.scalars(select(MemoryRecord).where(*_eligible_memory_filter(owner, now)))
    ).all()
    eligible_by_id = {m.memory_id: m for m in eligible}

    existing_items = (
        await session.scalars(
            select(EmbeddingMigrationItem).where(
                EmbeddingMigrationItem.migration_id == job.id,
                EmbeddingMigrationItem.user_id == owner,
                EmbeddingMigrationItem.tenant_id == str(owner),
            )
        )
    ).all()
    item_by_key = {(it.memory_id, it.memory_version): it for it in existing_items}

    for item in existing_items:
        mem = eligible_by_id.get(item.memory_id)
        if item.status in ("PENDING", "FAILED") and (
            mem is None or mem.version_number != item.memory_version
        ):
            item.status = "SUPERSEDED"
            item.error_code = "memory_version_superseded"
            item.updated_at = now

    uncovered = 0
    for mem in eligible:
        mem_hash = mem.content_sha256 or compute_content_sha256(mem.content)
        ready_target = await session.scalar(
            select(MemoryEmbedding.id).where(
                MemoryEmbedding.memory_id == mem.memory_id,
                MemoryEmbedding.user_id == owner,
                MemoryEmbedding.tenant_id == str(owner),
                MemoryEmbedding.source_version_number == mem.version_number,
                MemoryEmbedding.content_sha256 == mem_hash,
                MemoryEmbedding.embedding_model == job.target_model,
                MemoryEmbedding.embedding_version == job.target_version,
                MemoryEmbedding.embedding_dimension == job.target_dimensions,
                MemoryEmbedding.status == "READY",
            )
        )
        if ready_target is None:
            uncovered += 1
            key = (mem.memory_id, mem.version_number)
            if key not in item_by_key:
                new_item = EmbeddingMigrationItem(
                    id=uuid7(),
                    migration_id=job.id,
                    user_id=owner,
                    tenant_id=str(owner),
                    memory_id=mem.memory_id,
                    memory_version=mem.version_number,
                    status="PENDING",
                    updated_at=now,
                )
                session.add(new_item)
                item_by_key[key] = new_item
    job.total_items = len(item_by_key)
    return uncovered


async def process_embedding_migration_batch(
    session: AsyncSession,
    *,
    owner_user_id: uuid.UUID | None,
    migration_id: uuid.UUID,
    cims: CIMSEmbeddingPort | None,
    batch_size: int = 25,
) -> dict[str, int | str]:
    owner = await _owner_write(session, owner_user_id)
    if not 1 <= batch_size <= 100:
        raise EmbeddingError("embedding_migration_batch_size_invalid")
    job = await session.scalar(
        select(EmbeddingMigration)
        .where(
            EmbeddingMigration.id == migration_id,
            EmbeddingMigration.user_id == owner,
            EmbeddingMigration.tenant_id == str(owner),
            EmbeddingMigration.status.in_(("PLANNED", "RUNNING", "PARTIAL")),
        )
        .with_for_update()
    )
    if job is None:
        raise EmbeddingError("embedding_migration_not_found")
    now = datetime.now(UTC)
    target_model = job.target_model
    target_version = job.target_version
    target_dimensions = job.target_dimensions
    job.status = "RUNNING"
    job.started_at = job.started_at or now
    await session.commit()

    lease_cutoff = now - timedelta(seconds=EMBEDDING_ITEM_LEASE_SECONDS)
    await attach_umcs_write_context(session)
    await session.execute(
        update(EmbeddingMigrationItem)
        .where(
            EmbeddingMigrationItem.migration_id == migration_id,
            EmbeddingMigrationItem.user_id == owner,
            EmbeddingMigrationItem.tenant_id == str(owner),
            EmbeddingMigrationItem.status == "PROCESSING",
            EmbeddingMigrationItem.attempts >= MAX_RETRY_ATTEMPTS,
            EmbeddingMigrationItem.updated_at <= lease_cutoff,
        )
        .values(status="FAILED", error_code="embedding_retry_exhausted", updated_at=now)
    )
    await session.commit()

    # The commit above cleared the transaction-local write marker; FOR UPDATE under RLS
    # returns no rows without it.
    await attach_umcs_write_context(session)
    items = (
        await session.scalars(
            select(EmbeddingMigrationItem)
            .where(
                EmbeddingMigrationItem.migration_id == migration_id,
                EmbeddingMigrationItem.user_id == owner,
                EmbeddingMigrationItem.tenant_id == str(owner),
                EmbeddingMigrationItem.attempts < MAX_RETRY_ATTEMPTS,
                (
                    EmbeddingMigrationItem.status.in_(("PENDING", "FAILED"))
                    | (
                        (EmbeddingMigrationItem.status == "PROCESSING")
                        & (EmbeddingMigrationItem.updated_at <= lease_cutoff)
                    )
                ),
            )
            .order_by(EmbeddingMigrationItem.updated_at)
            .limit(batch_size)
            .with_for_update(skip_locked=True)
        )
    ).all()

    succeeded = failed = 0
    # A rollback in an earlier iteration expires every loaded row; snapshot ids first and
    # reload each item so attribute access never triggers implicit (sync) IO.
    item_ids = [row.id for row in items]
    for item_id in item_ids:
        item = await session.get(EmbeddingMigrationItem, item_id, populate_existing=True)
        if item is None:
            continue
        current_item_id = item.id
        await attach_umcs_write_context(session)
        item.attempts += 1
        item.status = "PROCESSING"
        item.error_code = None
        item.updated_at = datetime.now(UTC)
        await session.commit()

        try:
            check_now = datetime.now(UTC)
            memory = await session.scalar(
                select(MemoryRecord).where(
                    MemoryRecord.memory_id == item.memory_id,
                    MemoryRecord.version_number == item.memory_version,
                    *_eligible_memory_filter(owner, check_now),
                )
            )
            if memory is None:
                await attach_umcs_write_context(session)
                locked_item = await session.scalar(
                    select(EmbeddingMigrationItem)
                    .where(
                        EmbeddingMigrationItem.id == current_item_id,
                        EmbeddingMigrationItem.user_id == owner,
                        EmbeddingMigrationItem.tenant_id == str(owner),
                    )
                    .with_for_update()
                )
                if locked_item is not None:
                    locked_item.status = "SUPERSEDED"
                    locked_item.error_code = "memory_version_no_longer_eligible"
                    locked_item.updated_at = datetime.now(UTC)
                    await session.commit()
                continue

            outcome = await generate_and_store_embedding(
                session,
                owner_user_id=owner,
                memory_id=item.memory_id,
                cims=cims,
                model=target_model,
                version=target_version,
                dimensions=target_dimensions,
                migration_id=migration_id,
            )
            await attach_umcs_write_context(session)
            locked_item = await session.scalar(
                select(EmbeddingMigrationItem)
                .where(
                    EmbeddingMigrationItem.id == current_item_id,
                    EmbeddingMigrationItem.user_id == owner,
                    EmbeddingMigrationItem.tenant_id == str(owner),
                )
                .with_for_update()
            )
            if locked_item is None:
                raise EmbeddingError("embedding_migration_item_disappeared")
            if isinstance(outcome, SupersededEmbedding):
                locked_item.status = "SUPERSEDED"
                locked_item.error_code = "memory_changed_in_flight"
            else:
                locked_item.embedding_id = outcome.id
                locked_item.status = "READY"
                locked_item.error_code = None
                succeeded += 1
            locked_item.updated_at = datetime.now(UTC)
            await session.commit()
        except Exception as exc:
            await session.rollback()
            await attach_umcs_write_context(session)
            locked_item = await session.scalar(
                select(EmbeddingMigrationItem)
                .where(
                    EmbeddingMigrationItem.id == current_item_id,
                    EmbeddingMigrationItem.user_id == owner,
                    EmbeddingMigrationItem.tenant_id == str(owner),
                )
                .with_for_update()
            )
            if locked_item is not None:
                locked_item.status = "FAILED"
                locked_item.error_code = (
                    str(exc)[:80] if isinstance(exc, EmbeddingError) else "embedding_request_failed"
                )
                locked_item.updated_at = datetime.now(UTC)
                job_row = await session.scalar(
                    select(EmbeddingMigration)
                    .where(
                        EmbeddingMigration.id == migration_id,
                        EmbeddingMigration.user_id == owner,
                        EmbeddingMigration.tenant_id == str(owner),
                    )
                    .with_for_update()
                )
                if job_row is not None:
                    job_row.last_error_code = locked_item.error_code
                failed += 1
            await session.commit()

    await attach_umcs_write_context(session)
    reconcile_now = datetime.now(UTC)
    job = await session.scalar(
        select(EmbeddingMigration)
        .where(
            EmbeddingMigration.id == migration_id,
            EmbeddingMigration.user_id == owner,
            EmbeddingMigration.tenant_id == str(owner),
        )
        .with_for_update()
    )
    assert job is not None
    uncovered = await _reconcile_migration_items(session, owner=owner, job=job, now=reconcile_now)
    await session.flush()

    remaining = await session.scalar(
        select(EmbeddingMigrationItem.id)
        .where(
            EmbeddingMigrationItem.migration_id == migration_id,
            EmbeddingMigrationItem.user_id == owner,
            EmbeddingMigrationItem.tenant_id == str(owner),
            (
                (EmbeddingMigrationItem.status == "PENDING")
                | (
                    (EmbeddingMigrationItem.status == "FAILED")
                    & (EmbeddingMigrationItem.attempts < MAX_RETRY_ATTEMPTS)
                )
                | (EmbeddingMigrationItem.status == "PROCESSING")
            ),
        )
        .limit(1)
    )
    failed_count = (
        await session.scalar(
            select(func.count())
            .select_from(EmbeddingMigrationItem)
            .where(
                EmbeddingMigrationItem.migration_id == migration_id,
                EmbeddingMigrationItem.user_id == owner,
                EmbeddingMigrationItem.tenant_id == str(owner),
                EmbeddingMigrationItem.status == "FAILED",
            )
        )
        or 0
    )
    job.processed_items = (
        await session.scalar(
            select(func.count())
            .select_from(EmbeddingMigrationItem)
            .where(
                EmbeddingMigrationItem.migration_id == migration_id,
                EmbeddingMigrationItem.user_id == owner,
                EmbeddingMigrationItem.tenant_id == str(owner),
                EmbeddingMigrationItem.status == "READY",
            )
        )
        or 0
    )
    job.failed_items = failed_count
    if remaining is None and uncovered == 0:
        job.status = "PARTIAL" if failed_count else "COMPLETED"
        job.finished_at = reconcile_now
    elif remaining is None and failed_count > 0:
        job.status = "PARTIAL"
        job.finished_at = reconcile_now
    else:
        job.status = "RUNNING"
        job.finished_at = None
    await session.commit()
    return {
        "status": job.status,
        "processed": succeeded,
        "failed_this_batch": failed,
        "total_processed": job.processed_items,
        "total_failed": job.failed_items,
        "total_items": job.total_items,
    }


async def activate_embedding_migration(
    session: AsyncSession,
    *,
    owner_user_id: uuid.UUID | None,
    migration_id: uuid.UUID,
) -> dict[str, int | str]:
    """Atomically switch live memory pointers and the active embedding space after COMPLETED."""
    owner = await _owner_write(session, owner_user_id)
    now = datetime.now(UTC)
    job = await session.scalar(
        select(EmbeddingMigration)
        .where(
            EmbeddingMigration.id == migration_id,
            EmbeddingMigration.user_id == owner,
            EmbeddingMigration.tenant_id == str(owner),
        )
        .with_for_update()
    )
    if job is None:
        raise EmbeddingError("embedding_migration_not_found")
    if job.status != "COMPLETED":
        raise EmbeddingError("embedding_migration_not_ready_for_activation")

    active_claim = await session.scalar(
        select(EmbeddingMigrationItem.id)
        .where(
            EmbeddingMigrationItem.migration_id == migration_id,
            EmbeddingMigrationItem.user_id == owner,
            EmbeddingMigrationItem.tenant_id == str(owner),
            EmbeddingMigrationItem.status == "PROCESSING",
        )
        .limit(1)
    )
    failed_item = await session.scalar(
        select(EmbeddingMigrationItem.id)
        .where(
            EmbeddingMigrationItem.migration_id == migration_id,
            EmbeddingMigrationItem.user_id == owner,
            EmbeddingMigrationItem.tenant_id == str(owner),
            EmbeddingMigrationItem.status == "FAILED",
        )
        .limit(1)
    )
    if active_claim is not None or failed_item is not None or job.failed_items > 0:
        raise EmbeddingError("embedding_migration_not_ready_for_activation")

    uncovered = await _reconcile_migration_items(session, owner=owner, job=job, now=now)
    if uncovered > 0:
        job.status = "RUNNING"
        job.finished_at = None
        await session.commit()
        raise EmbeddingError("embedding_migration_incomplete_for_activation")

    active_space = await session.scalar(
        select(ActiveEmbeddingSpace)
        .where(
            ActiveEmbeddingSpace.user_id == owner,
            ActiveEmbeddingSpace.tenant_id == str(owner),
        )
        .with_for_update()
    )
    if active_space is not None:
        job.previous_active_model = active_space.active_model
        job.previous_active_version = active_space.active_version
        job.previous_active_dimensions = active_space.active_dimensions
        job.previous_active_migration_id = active_space.migration_id
        active_space.active_model = job.target_model
        active_space.active_version = job.target_version
        active_space.active_dimensions = job.target_dimensions
        active_space.migration_id = job.id
        active_space.updated_at = now
    else:
        job.previous_active_model = None
        job.previous_active_version = None
        job.previous_active_dimensions = None
        job.previous_active_migration_id = None
        session.add(
            ActiveEmbeddingSpace(
                id=uuid7(),
                user_id=owner,
                tenant_id=str(owner),
                active_model=job.target_model,
                active_version=job.target_version,
                active_dimensions=job.target_dimensions,
                migration_id=job.id,
                updated_at=now,
            )
        )

    eligible_memories = (
        await session.scalars(
            select(MemoryRecord).where(*_eligible_memory_filter(owner, now)).with_for_update()
        )
    ).all()

    activated_count = 0
    for memory in eligible_memories:
        mem_hash = memory.content_sha256 or compute_content_sha256(memory.content)
        target_emb = await session.scalar(
            select(MemoryEmbedding)
            .where(
                MemoryEmbedding.memory_id == memory.memory_id,
                MemoryEmbedding.user_id == owner,
                MemoryEmbedding.tenant_id == str(owner),
                MemoryEmbedding.source_version_number == memory.version_number,
                MemoryEmbedding.content_sha256 == mem_hash,
                MemoryEmbedding.embedding_model == job.target_model,
                MemoryEmbedding.embedding_version == job.target_version,
                MemoryEmbedding.embedding_dimension == job.target_dimensions,
                MemoryEmbedding.status == "READY",
            )
            .with_for_update()
        )
        if target_emb is None:
            # A memory appeared/changed after reconciliation: discard every pending pointer and
            # active-space change made above so activation stays all-or-nothing.
            await session.rollback()
            raise EmbeddingError("embedding_migration_incomplete_for_activation")

        item = await session.scalar(
            select(EmbeddingMigrationItem)
            .where(
                EmbeddingMigrationItem.migration_id == job.id,
                EmbeddingMigrationItem.user_id == owner,
                EmbeddingMigrationItem.tenant_id == str(owner),
                EmbeddingMigrationItem.memory_id == memory.memory_id,
                EmbeddingMigrationItem.memory_version == memory.version_number,
            )
            .with_for_update()
        )
        if item is None:
            item = EmbeddingMigrationItem(
                id=uuid7(),
                migration_id=job.id,
                user_id=owner,
                tenant_id=str(owner),
                memory_id=memory.memory_id,
                memory_version=memory.version_number,
                status="READY",
                embedding_id=target_emb.id,
                updated_at=now,
            )
            session.add(item)
        item.previous_embedding_id = memory.embedding_ref
        item.previous_embedding_model = memory.embedding_model
        item.previous_embedding_version = memory.embedding_version
        item.previous_embedding_dimension = memory.embedding_dimension
        item.previous_embedded_at = memory.embedded_at
        item.previous_embedding_status = memory.embedding_status
        item.embedding_id = target_emb.id
        item.updated_at = now

        memory.embedding_ref = target_emb.id
        memory.embedding_model = target_emb.embedding_model
        memory.embedding_version = target_emb.embedding_version
        memory.embedding_dimension = target_emb.embedding_dimension
        memory.embedded_at = target_emb.embedded_at
        memory.embedding_status = "READY"
        activated_count += 1

    job.status = "ACTIVATED"
    job.activated_at = now
    await session.commit()
    return {
        "status": "ACTIVATED",
        "activated_memories": activated_count,
        "active_model": job.target_model,
        "active_version": job.target_version,
    }


async def rollback_embedding_migration(
    session: AsyncSession,
    *,
    owner_user_id: uuid.UUID | None,
    migration_id: uuid.UUID,
) -> dict[str, int | str]:
    owner = await _owner_write(session, owner_user_id)
    now = datetime.now(UTC)
    job = await session.scalar(
        select(EmbeddingMigration)
        .where(
            EmbeddingMigration.id == migration_id,
            EmbeddingMigration.user_id == owner,
            EmbeddingMigration.tenant_id == str(owner),
            EmbeddingMigration.status.in_(
                ("PLANNED", "RUNNING", "PARTIAL", "COMPLETED", "ACTIVATED", "FAILED")
            ),
        )
        .with_for_update()
    )
    if job is None:
        raise EmbeddingError("embedding_migration_not_found")
    active_claim = await session.scalar(
        select(EmbeddingMigrationItem.id)
        .where(
            EmbeddingMigrationItem.migration_id == migration_id,
            EmbeddingMigrationItem.user_id == owner,
            EmbeddingMigrationItem.tenant_id == str(owner),
            EmbeddingMigrationItem.status == "PROCESSING",
            EmbeddingMigrationItem.updated_at
            > now - timedelta(seconds=EMBEDDING_ITEM_LEASE_SECONDS),
        )
        .limit(1)
    )
    if active_claim is not None:
        raise EmbeddingError("embedding_migration_batch_in_progress")

    restored = 0
    if job.status == "ACTIVATED":
        active_space = await session.scalar(
            select(ActiveEmbeddingSpace)
            .where(
                ActiveEmbeddingSpace.user_id == owner,
                ActiveEmbeddingSpace.tenant_id == str(owner),
            )
            .with_for_update()
        )
        if active_space is not None and active_space.migration_id == job.id:
            if job.previous_active_model and job.previous_active_version:
                active_space.active_model = job.previous_active_model
                active_space.active_version = job.previous_active_version
                active_space.active_dimensions = job.previous_active_dimensions or 1536
                active_space.migration_id = job.previous_active_migration_id
                active_space.updated_at = now
            else:
                await session.delete(active_space)

        items = (
            await session.scalars(
                select(EmbeddingMigrationItem)
                .where(
                    EmbeddingMigrationItem.migration_id == migration_id,
                    EmbeddingMigrationItem.user_id == owner,
                    EmbeddingMigrationItem.tenant_id == str(owner),
                )
                .with_for_update()
            )
        ).all()
        for item in items:
            if item.embedding_id is None:
                continue
            memory = await session.scalar(
                select(MemoryRecord)
                .where(
                    MemoryRecord.memory_id == item.memory_id,
                    MemoryRecord.user_id == owner,
                    MemoryRecord.tenant_id == str(owner),
                )
                .with_for_update()
            )
            if memory is None or memory.embedding_ref != item.embedding_id:
                continue

            previous = None
            if item.previous_embedding_id is not None:
                previous = await session.scalar(
                    select(MemoryEmbedding).where(
                        MemoryEmbedding.id == item.previous_embedding_id,
                        MemoryEmbedding.memory_id == memory.memory_id,
                        MemoryEmbedding.user_id == owner,
                        MemoryEmbedding.tenant_id == str(owner),
                        MemoryEmbedding.source_version_number == memory.version_number,
                        MemoryEmbedding.content_sha256 == memory.content_sha256,
                        MemoryEmbedding.status == "READY",
                        MemoryEmbedding.migration_id.is_distinct_from(migration_id),
                    )
                )
            if previous is not None:
                memory.embedding_ref = previous.id
                memory.embedding_model = previous.embedding_model
                memory.embedding_version = previous.embedding_version
                memory.embedding_dimension = previous.embedding_dimension
                memory.embedded_at = previous.embedded_at
                memory.embedding_status = item.previous_embedding_status or "READY"
            else:
                _clear_embedding_fields(memory)
            restored += 1

        # Memories (re)embedded directly in the migrated space AFTER activation are not covered by
        # any migration item. Once the previous space is restored they would claim READY for a
        # space that is no longer active (silently un-retrievable), so they go back to PENDING.
        await session.flush()
        restored_space = await session.scalar(
            select(ActiveEmbeddingSpace).where(
                ActiveEmbeddingSpace.user_id == owner,
                ActiveEmbeddingSpace.tenant_id == str(owner),
            )
        )
        mismatch_filters: list[Any] = [
            MemoryRecord.user_id == owner,
            MemoryRecord.tenant_id == str(owner),
            MemoryRecord.embedding_status == "READY",
        ]
        if restored_space is not None:
            mismatch_filters.append(
                or_(
                    MemoryRecord.embedding_model.is_(None),
                    MemoryRecord.embedding_model != restored_space.active_model,
                    MemoryRecord.embedding_version != restored_space.active_version,
                    MemoryRecord.embedding_dimension != restored_space.active_dimensions,
                )
            )
        mismatched = (
            await session.scalars(select(MemoryRecord).where(*mismatch_filters).with_for_update())
        ).all()
        for memory in mismatched:
            _clear_embedding_fields(memory)
            restored += 1

    created = (
        await session.scalars(
            select(MemoryEmbedding)
            .where(
                MemoryEmbedding.migration_id == migration_id,
                MemoryEmbedding.user_id == owner,
                MemoryEmbedding.tenant_id == str(owner),
            )
            .with_for_update()
        )
    ).all()
    removed_count = len(created)
    await session.execute(
        delete(MemoryEmbedding).where(
            MemoryEmbedding.migration_id == migration_id,
            MemoryEmbedding.user_id == owner,
            MemoryEmbedding.tenant_id == str(owner),
        )
    )
    await session.execute(
        update(EmbeddingMigrationItem)
        .where(
            EmbeddingMigrationItem.migration_id == migration_id,
            EmbeddingMigrationItem.user_id == owner,
            EmbeddingMigrationItem.tenant_id == str(owner),
        )
        .values(
            status="ROLLED_BACK",
            embedding_id=None,
            error_code="migration_rolled_back",
            updated_at=now,
        )
    )
    job.status = "ROLLED_BACK"
    job.rolled_back_at = now
    job.finished_at = now
    await session.commit()
    return {
        "status": "ROLLED_BACK",
        "embeddings_removed": removed_count,
        "memory_pointers_restored": restored,
    }


async def purge_stale_embeddings(
    session: AsyncSession,
    *,
    owner_user_id: uuid.UUID | None,
    max_age_days: int = DEFAULT_STALE_RETENTION_DAYS,
    keep_latest_versions: int = DEFAULT_STALE_MAX_VERSIONS_PER_MEMORY,
    batch_size: int = 500,
    now: datetime | None = None,
) -> dict[str, int]:
    """Bounded retention sweep for STALE embeddings (never touches READY embeddings)."""
    owner = await _owner_write(session, owner_user_id)
    if max_age_days < 0 or keep_latest_versions < 0 or not 1 <= batch_size <= 5000:
        raise EmbeddingError("stale_retention_parameters_invalid")
    instant = now or datetime.now(UTC)
    cutoff = instant - timedelta(days=max_age_days)

    stale_rows = (
        await session.scalars(
            select(MemoryEmbedding)
            .where(
                MemoryEmbedding.user_id == owner,
                MemoryEmbedding.tenant_id == str(owner),
                MemoryEmbedding.status == "STALE",
            )
            .order_by(
                MemoryEmbedding.memory_id,
                MemoryEmbedding.source_version_number.desc(),
                MemoryEmbedding.embedded_at.desc(),
                MemoryEmbedding.id.desc(),
            )
        )
    ).all()

    seen_versions: dict[uuid.UUID, list[int]] = {}
    purge_ids: list[uuid.UUID] = []
    for row in stale_rows:
        versions_for_mem = seen_versions.setdefault(row.memory_id, [])
        if row.source_version_number not in versions_for_mem:
            versions_for_mem.append(row.source_version_number)
        version_rank = versions_for_mem.index(row.source_version_number) + 1
        if _as_utc(row.embedded_at) <= _as_utc(cutoff) or version_rank > keep_latest_versions:
            purge_ids.append(row.id)
            if len(purge_ids) >= batch_size:
                break

    if not purge_ids:
        return {"stale_embeddings_purged": 0}

    res = await session.execute(
        delete(MemoryEmbedding).where(
            MemoryEmbedding.id.in_(purge_ids),
            MemoryEmbedding.user_id == owner,
            MemoryEmbedding.tenant_id == str(owner),
            MemoryEmbedding.status == "STALE",
        )
    )
    await session.commit()
    return {"stale_embeddings_purged": int(cast(CursorResult[Any], res).rowcount or 0)}
