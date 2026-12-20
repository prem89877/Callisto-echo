"""UMCS Prompt 9 — database-bound adapters for save recovery and context recovery.

These bind the pure ``save_recovery`` / ``task_recovery`` ports to the existing UMCS
repository. They use a FRESH session per operation (a failed or half-finished transaction can
never leak into a retry) and map every repository/database failure to a safe code; database
messages and memory content are never logged or returned.

TOME, WORE and SREM adapters are NOT here: no concrete contract for them exists in this
repository (see PROMPT9_TASK_CONTINUITY_CONTRACT.md).
"""

from __future__ import annotations

import logging
import uuid
from collections.abc import Awaitable, Callable, Sequence
from typing import Any

from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.exc import DBAPIError, IntegrityError, OperationalError, SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models.user_data import MemoryRecord
from app.db.rls import attach_user_context
from app.umcs.lifecycle import assemble_context
from app.umcs.models import MemoryEmbedding
from app.umcs.repository import (
    RESTRICTED_RETRIEVAL_SENSITIVITIES,
    UMCSConcurrencyError,
    UMCSConflictError,
    UMCSNotFoundError,
    UMCSOwnershipError,
    UMCSQuotaExceededError,
    UMCSRepositoryError,
    compute_content_sha256,
    create_memory,
    get_memory,
)
from app.umcs.save_recovery import (
    CONCURRENT_WRITE,
    DB_UNAVAILABLE,
    IDEMPOTENCY_KEY_REUSE,
    INVALID_DATA,
    INVALID_DB_RESPONSE,
    OWNERSHIP_REQUIRED,
    SECRET_REJECTED,
    STORAGE_LIMIT,
    TRANSACTION_FAILED,
    UNIQUE_VIOLATION,
    MemorySaveCoordinator,
    PersistedRef,
    SaveError,
    SaveRequest,
    derive_idempotency_key,
)
from app.umcs.schemas import MemoryCreate
from app.umcs.secret_guard import AuthenticationSecretRejected
from app.umcs.task_recovery import MemoryRetrievalError, UMCSContext

logger = logging.getLogger("callisto.umcs.recovery_adapters")

SessionFactory = Callable[[], AsyncSession]
EmbedHook = Callable[[uuid.UUID, uuid.UUID], Awaitable[None]]  # (owner, memory_id)

_SENSITIVE_FIELDS = frozenset(
    {"vault_record_id", "sensitivity", "key_reference", "vault_object_ref"}
)


def map_save_exception(exc: Exception) -> SaveError:
    """Translate repository/database failures into safe, classified SaveErrors."""
    if isinstance(exc, SaveError):
        return exc
    if isinstance(exc, AuthenticationSecretRejected):  # a ValueError: check before it
        return SaveError(SECRET_REJECTED, retryable=False)
    if isinstance(exc, UMCSOwnershipError):
        return SaveError(OWNERSHIP_REQUIRED, retryable=False)
    if isinstance(exc, UMCSQuotaExceededError):
        return SaveError(STORAGE_LIMIT, retryable=False)
    if isinstance(exc, UMCSConcurrencyError):  # subclass of UMCSConflictError: check first
        return SaveError(CONCURRENT_WRITE, retryable=True)
    if isinstance(exc, UMCSConflictError):
        if getattr(exc, "code", None) == "idempotency_key_reuse":
            return SaveError(IDEMPOTENCY_KEY_REUSE, retryable=False)
        return SaveError(UNIQUE_VIOLATION, retryable=True)  # replay lookup resolves races
    if isinstance(exc, IntegrityError):
        return SaveError(UNIQUE_VIOLATION, retryable=True)
    if isinstance(exc, OperationalError | DBAPIError):
        return SaveError(DB_UNAVAILABLE, retryable=True)
    if isinstance(exc, SQLAlchemyError | UMCSRepositoryError):
        return SaveError(TRANSACTION_FAILED, retryable=True)
    if isinstance(exc, ValidationError | ValueError):
        return SaveError(INVALID_DATA, retryable=False)
    return SaveError(TRANSACTION_FAILED, retryable=False)


def build_save_request(owner_user_id: uuid.UUID, payload: MemoryCreate) -> SaveRequest:
    """Attach a stable idempotency key so every retry maps to the same memory."""
    digest = compute_content_sha256(payload.content)
    key = payload.idempotency_key or derive_idempotency_key(
        str(owner_user_id),
        digest,
        scope=(
            f"{payload.memory_type}|{payload.task_ref or ''}|{payload.run_ref or ''}"
            f"|{payload.retention_class}"
        ),
    )
    keyed = (
        payload
        if payload.idempotency_key == key
        else payload.model_copy(update={"idempotency_key": key})
    )
    return SaveRequest(
        owner_user_id=str(owner_user_id),
        idempotency_key=key,
        content_sha256=digest,
        payload=keyed,
        memory_type=payload.memory_type,
    )


class DbMemoryPersistPort:
    """Writes through ``create_memory`` (owner scope, quota, secret guard, idempotent replay)."""

    def __init__(
        self,
        session_factory: SessionFactory,
        *,
        max_memories: int,
        embed: EmbedHook | None = None,
    ) -> None:
        self._factory = session_factory
        self._max_memories = max_memories
        self._embed = embed

    async def persist(self, request: SaveRequest) -> PersistedRef:
        payload = request.payload
        if (
            not isinstance(payload, MemoryCreate)
            or payload.idempotency_key != request.idempotency_key
        ):
            raise SaveError(INVALID_DATA, retryable=False)
        try:
            owner = uuid.UUID(request.owner_user_id)
            async with self._factory() as session:
                record = await create_memory(
                    session,
                    owner_user_id=owner,
                    payload=payload,
                    security=request.security,
                    max_memories=self._max_memories,
                )
                memory_id = getattr(record, "memory_id", None)
                digest = getattr(record, "content_sha256", None)
        except Exception as exc:
            raise map_save_exception(exc) from None
        if not isinstance(memory_id, uuid.UUID) or not isinstance(digest, str):
            raise SaveError(INVALID_DB_RESPONSE, retryable=True)
        embedding_pending = False
        if self._embed is not None:  # embedding failure never fails (or hides) a saved memory
            try:
                await self._embed(owner, memory_id)
            except Exception as exc:
                logger.warning("UMCS embedding generation failed (%s)", type(exc).__name__)
                embedding_pending = True
        return PersistedRef(
            memory_id=str(memory_id),
            owner_user_id=request.owner_user_id,
            content_sha256=digest,
            embedding_pending=embedding_pending,
        )


class DbMemoryVerifyPort:
    """Persistence verification: re-read the row in a new session and compare the hash."""

    def __init__(self, session_factory: SessionFactory) -> None:
        self._factory = session_factory

    async def verify(self, request: SaveRequest, ref: PersistedRef) -> bool:
        try:
            owner = uuid.UUID(request.owner_user_id)
            memory_id = uuid.UUID(ref.memory_id)
        except ValueError:
            return False
        try:
            async with self._factory() as session:
                record = await get_memory(
                    session, owner_user_id=owner, memory_id=memory_id, include_archived=True
                )
                return bool(record.content_sha256 == request.content_sha256)
        except UMCSNotFoundError:
            return False
        except Exception as exc:
            raise map_save_exception(exc) from None


def make_memory_save_coordinator(
    session_factory: SessionFactory,
    *,
    max_memories: int,
    embed: EmbedHook | None = None,
    **coordinator_kwargs: Any,
) -> MemorySaveCoordinator:
    return MemorySaveCoordinator(
        DbMemoryPersistPort(session_factory, max_memories=max_memories, embed=embed),
        DbMemoryVerifyPort(session_factory),
        **coordinator_kwargs,
    )


def _memory_view(record: MemoryRecord) -> dict[str, Any]:
    view = {
        "memory_id": str(record.memory_id),
        "memory_type": record.kind,
        "content": record.content,
        "content_sha256": record.content_sha256,
        "version_number": record.version_number,
        "trust_status": record.trust_status,
        "task_ref": record.task_ref,
        "run_ref": record.run_ref,
        "updated_at": record.updated_at,
    }
    return {k: v for k, v in view.items() if k not in _SENSITIVE_FIELDS}


def _is_restricted(record: MemoryRecord) -> bool:
    return record.vault_record_id is not None or (
        record.sensitivity is not None and record.sensitivity in RESTRICTED_RETRIEVAL_SENSITIVITIES
    )


class UMCSDbContextPort:
    """UMCS-owned context loader for recovery (task-linked memory, preferences, history)."""

    def __init__(self, session_factory: SessionFactory, *, limit: int = 50) -> None:
        self._factory = session_factory
        self._limit = limit

    async def load_context(
        self,
        *,
        owner_user_id: str,
        user_task_id: str,
        run_id: str | None,
        conversation_ref: str,
        memory_refs: Sequence[str],
    ) -> UMCSContext:
        # A fresh session per step: RLS context must be attached before a session is first
        # used, so one session can never be reused across several repository calls.
        try:
            owner = uuid.UUID(owner_user_id)
            async with self._factory() as session:
                base = await assemble_context(
                    session,
                    owner_user_id=owner,
                    conversation_ref=conversation_ref,
                    limit=self._limit,
                )
            memories: dict[str, dict[str, Any]] = {}
            preferences: dict[str, dict[str, Any]] = {}
            for item in base.get("long_term", []):
                clean = {k: v for k, v in item.items() if k not in _SENSITIVE_FIELDS}
                task_linked = item.get("task_ref") == user_task_id or (
                    run_id is not None and item.get("run_ref") == run_id
                )
                if item.get("memory_type") == "PREFERENCE":
                    preferences[clean["memory_id"]] = clean
                elif task_linked:
                    memories[clean["memory_id"]] = clean
            short_term = tuple(
                {k: v for k, v in item.items() if k not in _SENSITIVE_FIELDS}
                for item in base.get("short_term", [])
            )
            missing: list[str] = []
            for ref in memory_refs:  # WORE-persisted references to UMCS memory_ids
                view: dict[str, Any] | None = None
                try:
                    async with self._factory() as session:
                        record = await get_memory(
                            session,
                            owner_user_id=owner,
                            memory_id=uuid.UUID(ref),
                            include_archived=False,
                        )
                        if not _is_restricted(record):  # never surface vault/sensitive content
                            view = _memory_view(record)
                except (UMCSNotFoundError, ValueError):
                    view = None
                if view is None:
                    missing.append(ref)
                else:
                    memories.setdefault(view["memory_id"], view)
            stale: list[str] = []
            if memories:
                ids = [uuid.UUID(m) for m in memories]
                async with self._factory() as session:
                    attach_user_context(session, owner)
                    rows = (
                        await session.execute(
                            select(MemoryEmbedding.memory_id, MemoryEmbedding.status).where(
                                MemoryEmbedding.user_id == owner,
                                MemoryEmbedding.memory_id.in_(ids),
                            )
                        )
                    ).all()
                ready = {str(r[0]) for r in rows if r[1] == "READY"}
                stale = sorted({str(r[0]) for r in rows if r[1] == "STALE"} - ready)
        except (UMCSRepositoryError, SQLAlchemyError, ValueError) as exc:
            logger.warning("UMCS recovery context load failed (%s)", type(exc).__name__)
            raise MemoryRetrievalError("memory_retrieval_failed") from None
        return UMCSContext(
            memories=tuple(memories.values()),
            short_term=short_term,
            preferences=tuple(preferences.values()),
            missing_memory_ids=tuple(missing),
            stale_embedding_memory_ids=tuple(stale),
        )
