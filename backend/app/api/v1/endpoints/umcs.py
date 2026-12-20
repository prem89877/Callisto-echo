"""Authenticated, owner-scoped UMCS memory and context API."""

from __future__ import annotations

import dataclasses
import uuid
from typing import Any, NoReturn

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status

from app.api.deps import (
    AISLGateDep,
    SensitiveUserDep,
    UserDbSessionDep,
    require_aisl_event_sink,
)
from app.api.v1.endpoints.chat import turn_is_allowed
from app.cims.model_context_config import get_model_config
from app.core.config import Settings
from app.core.exceptions import AppError
from app.db.models.user_data import MemoryRecord
from app.security.tenancy import derive_tenant_id
from app.umcs.context_assembly import ContextAssemblyInput
from app.umcs.context_assembly import assemble_full_context as _assemble_full_context
from app.umcs.embedding_engine import (
    CIMSEmbeddingPort,
    EmbeddingError,
    SupersededEmbedding,
    generate_and_store_embedding,
    generate_query_vector,
    get_active_embedding_space,
)
from app.umcs.extraction import UMCSExtractionPipeline
from app.umcs.lifecycle import (
    DEFAULT_MAX_CONTEXT_TTL_SECONDS,
    DEFAULT_MAX_CONTEXTS_PER_OWNER,
    archive_memory,
    assemble_context,
    create_conflict,
    delete_memory,
    list_memory_versions,
    list_open_conflicts,
    resolve_conflict,
    restore_memory,
    run_retention_sweep,
    store_context,
)
from app.umcs.memory_guard import (
    assert_user_may_write,
    guard_direct_write,
    guard_update,
    provenance_required,
    restore_content_guard,
    rollback_security_provider,
)
from app.umcs.recovery_adapters import (
    UMCSDbContextPort,
    build_save_request,
    make_memory_save_coordinator,
)
from app.umcs.repository import (
    DEFAULT_MAX_MEMORIES_PER_OWNER,
    UMCSConcurrencyError,
    UMCSConflictError,
    UMCSNotFoundError,
    UMCSOwnershipError,
    UMCSQuotaExceededError,
    UMCSRepositoryError,
    create_memory,
    find_duplicate_memories,
    get_memory,
    list_memories,
    rollback_memory,
    update_memory,
)
from app.umcs.save_recovery import (
    FAILURE_MESSAGE,
    INVALID_DATA,
    SECRET_REJECTED,
    STORAGE_LIMIT,
    MemorySaveCoordinator,
)
from app.umcs.schemas import (
    ConflictCreate,
    ConflictDismiss,
    ConflictResolution,
    ContextAssemblyRequest,
    ContextAssemblyResponse,
    ContextCreate,
    MemoryCreate,
    MemoryExtractRequest,
    MemoryRead,
    MemoryRestore,
    MemoryRollback,
    MemoryStatus,
    MemoryUpdate,
    SemanticSearchRequest,
)
from app.umcs.task_recovery import recover_task_context

router = APIRouter(prefix="/umcs", tags=["umcs"])


def _settings(request: Request) -> Settings | None:
    return getattr(request.app.state, "settings", None)


def _retrieval_setting(cfg: Settings | None, name: str, default: Any) -> Any:
    """Server-side retrieval default; falls back to the built-in default without settings."""
    return getattr(cfg, name, default) if cfg is not None else default


def _cims_embedding_port(request: Request) -> CIMSEmbeddingPort | None:
    return getattr(request.app.state, "umcs_cims_embedding_port", None)


def _public(record: MemoryRecord) -> dict[str, Any]:
    return MemoryRead.model_validate(record).model_dump(mode="json")


def _raise(exc: Exception, *, missing_code: str = "memory_not_found") -> NoReturn:
    if isinstance(exc, EmbeddingError):
        code = str(exc)
        if code == "eligible_memory_not_found":
            raise HTTPException(404, detail={"code": code}) from exc
        if code == "verified_memory_owner_required":
            raise HTTPException(401, detail={"code": code}) from exc
        if code in {
            "sensitive_or_unresolved_content_excluded_from_embeddings",
            "aisl_embedding_screen_rejected",
            "cims_embedding_space_mismatch",
            "embedding_duplicate_conflict",
        }:
            raise HTTPException(409, detail={"code": code}) from exc
        if code in {"memory_content_invalid", "embedding_target_invalid"}:
            raise HTTPException(422, detail={"code": code}) from exc
        raise HTTPException(503, detail={"code": code}) from exc
    if isinstance(exc, UMCSNotFoundError):
        raise HTTPException(404, detail={"code": missing_code}) from exc
    if isinstance(exc, UMCSOwnershipError):
        raise HTTPException(401, detail={"code": "memory_owner_required"}) from exc
    if isinstance(exc, UMCSConcurrencyError):
        raise HTTPException(
            409,
            detail={
                "code": exc.code,
                "message": "Reload the latest memory version before retrying.",
            },
        ) from exc
    if isinstance(exc, UMCSConflictError):
        raise HTTPException(409, detail={"code": exc.code}) from exc
    if isinstance(exc, UMCSQuotaExceededError):
        raise HTTPException(429, detail={"code": exc.code}) from exc
    if isinstance(exc, ValueError):
        raise HTTPException(422, detail={"code": "invalid_umcs_input"}) from exc
    raise HTTPException(503, detail={"code": "umcs_operation_failed"}) from exc


@router.get("/memories")
async def list_all(
    user: SensitiveUserDep,
    session: UserDbSessionDep,
    status_filter: MemoryStatus | None = Query(default=None, alias="status"),
    limit: int = Query(default=50, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
) -> dict[str, Any]:
    try:
        rows = await list_memories(
            session,
            owner_user_id=user.id,
            status=status_filter,
            limit=limit,
            offset=offset,
        )
        return {"items": [_public(row) for row in rows], "limit": limit, "offset": offset}
    except (ValueError, UMCSRepositoryError, UMCSOwnershipError) as exc:
        _raise(exc)


@router.post(
    "/memories",
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(require_aisl_event_sink)],
)
async def create(
    payload: MemoryCreate,
    user: SensitiveUserDep,
    session: UserDbSessionDep,
    request: Request,
) -> dict[str, Any]:
    cfg = _settings(request)
    max_memories = cfg.umcs_max_memories_per_owner if cfg else DEFAULT_MAX_MEMORIES_PER_OWNER
    security = await guard_direct_write(request, user, payload)
    try:
        record = await create_memory(
            session,
            owner_user_id=user.id,
            payload=payload,
            security=security,
            max_memories=max_memories,
        )
        # The duplicate hint is advisory: the memory is already committed, so a lookup failure
        # (or an idempotent replay of a memory that is no longer ACTIVE) must not fail the request.
        try:
            duplicates = await find_duplicate_memories(
                session,
                owner_user_id=user.id,
                memory_id=record.memory_id,
            )
        except (UMCSNotFoundError, UMCSRepositoryError):
            duplicates = []
        response = _public(record)
        response["possible_duplicate_ids"] = [str(item.memory_id) for item in duplicates]
        return response
    except (ValueError, UMCSRepositoryError, UMCSOwnershipError) as exc:
        _raise(exc)


def _save_coordinator(request: Request, max_memories: int) -> MemorySaveCoordinator:
    """App-scoped save coordinator (shared tracker/buffer); built lazily from the DB factory."""
    coordinator: MemorySaveCoordinator | None = getattr(
        request.app.state, "umcs_save_coordinator", None
    )
    if coordinator is None:
        factory = getattr(request.app.state, "db_session_factory", None)
        if factory is None:
            raise HTTPException(
                503, detail={"code": "database_unavailable", "message": FAILURE_MESSAGE}
            )
        coordinator = make_memory_save_coordinator(factory, max_memories=max_memories)
        request.app.state.umcs_save_coordinator = coordinator
    return coordinator


@router.post(
    "/memories/save",
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(require_aisl_event_sink)],
)
async def save_with_recovery(
    payload: MemoryCreate,
    user: SensitiveUserDep,
    request: Request,
) -> dict[str, Any]:
    """Verified, idempotent, bounded-retry save. Success is reported only once persisted."""
    cfg = _settings(request)
    max_memories = cfg.umcs_max_memories_per_owner if cfg else DEFAULT_MAX_MEMORIES_PER_OWNER
    security = await guard_direct_write(request, user, payload)
    coordinator = _save_coordinator(request, max_memories)
    save_request = dataclasses.replace(build_save_request(user.id, payload), security=security)
    outcome = await coordinator.save(save_request)
    if outcome.ok:
        return {
            "status": "saved",
            "message": outcome.message,
            "memory_id": outcome.memory_id,
            "embedding_pending": outcome.embedding_pending,
        }
    http_status = (
        422
        if outcome.failure_code in {INVALID_DATA, SECRET_REJECTED}
        else 429
        if outcome.failure_code == STORAGE_LIMIT
        else 503
    )
    raise HTTPException(
        http_status,
        detail={
            "code": outcome.failure_code,
            "message": FAILURE_MESSAGE,  # the only text the UI shows for a failed save
            "retryable": outcome.preserved,
        },
    )


def _extraction_pipeline(request: Request, cfg: Settings | None) -> UMCSExtractionPipeline:
    """Build the pipeline from server-side wiring only; anything missing fails closed (503)."""
    state = request.app.state
    extractor = getattr(state, "umcs_extractor", None)
    aasf_authorize = getattr(state, "umcs_aasf_authorize", None)
    verify_ownership = getattr(state, "umcs_verify_ownership", None)
    conflict_detector = getattr(state, "umcs_conflict_detector", None)
    if (
        extractor is None
        or aasf_authorize is None
        or verify_ownership is None
        or conflict_detector is None
    ):
        raise AppError(
            "Memory extraction is unavailable.", status_code=503, code="extraction_unavailable"
        )
    verifier = getattr(state, "aisl_provenance_verifier", None)
    require = provenance_required(cfg)
    if require and verifier is None:
        raise AppError(
            "Memory provenance is unavailable.", status_code=503, code="provenance_unavailable"
        )
    return UMCSExtractionPipeline(
        extractor=extractor,
        cims_embedding_port=_cims_embedding_port(request),
        aasf_authorize=aasf_authorize,
        verify_ownership=verify_ownership,
        verify_provenance=verifier,
        require_provenance=require,
        conflict_detector=conflict_detector,
        max_memories=cfg.umcs_max_memories_per_owner if cfg else DEFAULT_MAX_MEMORIES_PER_OWNER,
    )


@router.post("/memories/extract")
async def extract_memories(
    body: MemoryExtractRequest,
    user: SensitiveUserDep,
    gate: AISLGateDep,
    session: UserDbSessionDep,
    request: Request,
    response: Response,
) -> dict[str, Any]:
    """Screen a user turn (G3 gate), then extract memories from it. No fake model reply."""
    response.headers["Cache-Control"] = "no-store"
    assert_user_may_write(user)
    pipeline = _extraction_pipeline(request, _settings(request))
    decision = await gate.screen_user_turn(
        body.text,
        conversation_id=f"extract:{uuid.uuid4()}",
        run_id=getattr(request.state, "request_id", None),
        allowed_tools=frozenset(),
        requested_tools=(),
        tenant_id=derive_tenant_id(user),
        user_id=str(user.id),
    )
    if not turn_is_allowed(decision):
        # Blocked, quarantined or unaudited input never reaches extraction or storage.
        raise AppError("This input cannot be processed.", status_code=422, code="turn_not_allowed")
    results = await pipeline.run(session=session, owner=user.id, user_input=body.text, context={})
    return {
        "results": [
            {
                "status": str(result.status.value),
                "memory_id": str(result.memory_id) if result.memory_id else None,
                "reason": result.reason,
            }
            for result in results
        ]
    }


@router.get("/memories/save-status/{idempotency_key}")
async def save_status(
    idempotency_key: str,
    user: SensitiveUserDep,
    request: Request,
) -> dict[str, Any]:
    coordinator: MemorySaveCoordinator | None = getattr(
        request.app.state, "umcs_save_coordinator", None
    )
    if coordinator is None:
        return {"state": "UNKNOWN", "message": None}
    return coordinator.tracker.ui_status(str(user.id), idempotency_key)


@router.post("/tasks/{user_task_id}/recover")
async def recover_task(
    user_task_id: str,
    user: SensitiveUserDep,
    request: Request,
    conversation_ref: str = Query(min_length=1, max_length=256),
) -> dict[str, Any]:
    """Rebuild task context. Needs the TOME/WORE adapters (unresolved contract) on app.state.

    Returns only the UI-safe summary; checkpoints, memories and the working context stay
    server-side and are never emitted as chat messages.
    """
    tome = getattr(request.app.state, "umcs_tome_port", None)
    wore = getattr(request.app.state, "umcs_wore_port", None)
    factory = getattr(request.app.state, "db_session_factory", None)
    if tome is None or wore is None or factory is None:
        raise HTTPException(503, detail={"code": "recovery_ports_unavailable"})
    result = await recover_task_context(
        owner_user_id=str(user.id),
        user_task_id=user_task_id,
        conversation_ref=conversation_ref,
        tome=tome,
        wore=wore,
        umcs=UMCSDbContextPort(factory),
    )
    return result.to_ui_view()


@router.get("/memories/{memory_id}")
async def read(
    memory_id: uuid.UUID,
    user: SensitiveUserDep,
    session: UserDbSessionDep,
    include_non_active: bool = True,
) -> dict[str, Any]:
    try:
        return _public(
            await get_memory(
                session,
                owner_user_id=user.id,
                memory_id=memory_id,
                include_non_active=include_non_active,
            )
        )
    except (UMCSNotFoundError, UMCSRepositoryError, UMCSOwnershipError) as exc:
        _raise(exc)


@router.patch("/memories/{memory_id}", dependencies=[Depends(require_aisl_event_sink)])
async def update(
    memory_id: uuid.UUID,
    payload: MemoryUpdate,
    user: SensitiveUserDep,
    session: UserDbSessionDep,
    request: Request,
) -> dict[str, Any]:
    security = await guard_update(request, user, payload.content)
    try:
        return _public(
            await update_memory(
                session,
                owner_user_id=user.id,
                memory_id=memory_id,
                payload=payload,
                security=security,
            )
        )
    except (ValueError, UMCSNotFoundError, UMCSRepositoryError, UMCSOwnershipError) as exc:
        _raise(exc)


@router.get("/memories/{memory_id}/duplicates")
async def duplicates(
    memory_id: uuid.UUID,
    user: SensitiveUserDep,
    session: UserDbSessionDep,
    limit: int = Query(default=20, ge=1, le=50),
) -> dict[str, Any]:
    try:
        rows = await find_duplicate_memories(
            session,
            owner_user_id=user.id,
            memory_id=memory_id,
            limit=limit,
        )
        return {"items": [_public(row) for row in rows]}
    except (ValueError, UMCSNotFoundError, UMCSRepositoryError, UMCSOwnershipError) as exc:
        _raise(exc)


@router.get("/memories/{memory_id}/versions")
async def versions(
    memory_id: uuid.UUID,
    user: SensitiveUserDep,
    session: UserDbSessionDep,
    limit: int = Query(default=100, ge=1, le=200),
) -> dict[str, Any]:
    try:
        rows = await list_memory_versions(
            session,
            owner_user_id=user.id,
            memory_id=memory_id,
            limit=limit,
        )
        return {
            "items": [
                {
                    "id": str(row.id),
                    "version_number": row.version_number,
                    "content": row.content,
                    "previous_content": row.previous_content,
                    "source_ref": row.source_ref,
                    "current_status": row.current_status,
                    "change_reason": row.change_reason,
                    "embedding_version": row.embedding_version,
                    "updated_at": row.updated_at,
                    "created_at": row.created_at,
                }
                for row in rows
            ]
        }
    except (ValueError, UMCSNotFoundError, UMCSRepositoryError, UMCSOwnershipError) as exc:
        _raise(exc)


@router.post("/memories/{memory_id}/rollback", dependencies=[Depends(require_aisl_event_sink)])
async def rollback(
    memory_id: uuid.UUID,
    payload: MemoryRollback,
    user: SensitiveUserDep,
    session: UserDbSessionDep,
    request: Request,
) -> dict[str, Any]:
    provider = rollback_security_provider(request, user)
    try:
        return _public(
            await rollback_memory(
                session,
                owner_user_id=user.id,
                memory_id=memory_id,
                payload=payload,
                security_for_content=provider,
            )
        )
    except (ValueError, UMCSNotFoundError, UMCSRepositoryError, UMCSOwnershipError) as exc:
        _raise(exc)


@router.post("/memories/{memory_id}/restore", dependencies=[Depends(require_aisl_event_sink)])
async def restore(
    memory_id: uuid.UUID,
    payload: MemoryRestore,
    user: SensitiveUserDep,
    session: UserDbSessionDep,
    request: Request,
) -> dict[str, Any]:
    guard = restore_content_guard(request, user)
    try:
        return _public(
            await restore_memory(
                session,
                owner_user_id=user.id,
                memory_id=memory_id,
                payload=payload,
                content_guard=guard,
            )
        )
    except (ValueError, UMCSNotFoundError, UMCSRepositoryError, UMCSOwnershipError) as exc:
        _raise(exc)


@router.post("/memories/{memory_id}/archive")
async def archive(
    memory_id: uuid.UUID,
    user: SensitiveUserDep,
    session: UserDbSessionDep,
) -> dict[str, Any]:
    try:
        return _public(await archive_memory(session, owner_user_id=user.id, memory_id=memory_id))
    except (UMCSNotFoundError, UMCSRepositoryError, UMCSOwnershipError) as exc:
        _raise(exc)


@router.delete("/memories/{memory_id}", status_code=status.HTTP_204_NO_CONTENT)
async def remove(
    memory_id: uuid.UUID,
    user: SensitiveUserDep,
    session: UserDbSessionDep,
) -> None:
    try:
        await delete_memory(session, owner_user_id=user.id, memory_id=memory_id)
    except (UMCSNotFoundError, UMCSRepositoryError, UMCSOwnershipError) as exc:
        _raise(exc)


@router.post("/contexts", status_code=status.HTTP_201_CREATED)
async def create_context(
    payload: ContextCreate,
    user: SensitiveUserDep,
    session: UserDbSessionDep,
    request: Request,
) -> dict[str, Any]:
    cfg = _settings(request)
    max_ttl = cfg.umcs_max_context_ttl_seconds if cfg else DEFAULT_MAX_CONTEXT_TTL_SECONDS
    max_contexts = cfg.umcs_max_contexts_per_owner if cfg else DEFAULT_MAX_CONTEXTS_PER_OWNER
    try:
        row = await store_context(
            session,
            owner_user_id=user.id,
            payload=payload,
            max_ttl_seconds=max_ttl,
            max_contexts=max_contexts,
        )
        return {
            "id": str(row.id),
            "conversation_ref": row.conversation_ref,
            "context_type": row.context_type,
            "task_ref": row.task_ref,
            "run_ref": row.run_ref,
            "source_ref": row.source_ref,
            "expires_at": row.expires_at,
        }
    except (ValueError, UMCSRepositoryError, UMCSOwnershipError) as exc:
        _raise(exc)


@router.get("/contexts/{conversation_ref}")
async def context(
    conversation_ref: str,
    user: SensitiveUserDep,
    session: UserDbSessionDep,
    limit: int = Query(default=50, ge=1, le=100),
) -> dict[str, Any]:
    try:
        return await assemble_context(
            session,
            owner_user_id=user.id,
            conversation_ref=conversation_ref,
            limit=limit,
        )
    except (ValueError, UMCSRepositoryError, UMCSOwnershipError) as exc:
        _raise(exc)


@router.post("/context/assemble")
async def context_assemble(
    payload: ContextAssemblyRequest,
    user: SensitiveUserDep,
    session: UserDbSessionDep,
    request: Request,
) -> dict[str, Any]:
    """Full context assembly pipeline with token budgeting.

    Returns a structured, prioritized context bundle ready for CIMS/LLM
    consumption. Internal memory records are NOT surfaced as chat messages;
    they are returned under `long_term_memories` with sensitive fields
    stripped. TOME/WORE data is passed through opaquely.
    """
    cfg = _settings(request)
    chosen_model_id = payload.model_id or (cfg.umcs_context_default_model if cfg else None)
    if cfg is not None:
        if cfg.umcs_context_require_verified_model:
            chosen = get_model_config(chosen_model_id)
            if not chosen.is_verified:
                # AppError (not HTTPException): the global handler hides the code of 5xx
                # HTTPExceptions behind a generic body, and the client needs this code.
                raise AppError(
                    f"Model {chosen.model_id!r} is not verified. "
                    "Set a verified model_id or disable "
                    "UMCS_CONTEXT_REQUIRE_VERIFIED_MODEL for MVP.",
                    status_code=503,
                    code="model_not_verified",
                )
        if (
            payload.budget_tokens is not None
            and payload.budget_tokens > cfg.umcs_context_max_budget_tokens
        ):
            raise HTTPException(
                422,
                detail={
                    "code": "budget_too_large",
                    "message": "budget_tokens exceeds the configured maximum.",
                },
            )
    model = get_model_config(chosen_model_id)
    try:
        assembly_input = ContextAssemblyInput(
            user_command=payload.user_command,
            conversation_ref=payload.conversation_ref,
            system_instructions=payload.system_instructions,
            temporary_instructions=payload.temporary_instructions,
            tome_task_info=payload.tome_task_info,
            wore_execution_state=payload.wore_execution_state,
            security_decisions=payload.security_decisions,
            model_id=model.model_id,
            model_verified=model.is_verified,
            budget_tokens=(payload.budget_tokens or model.context_window_tokens),
            reserved_system_tokens=payload.reserved_system_tokens,
            reserved_user_tokens=payload.reserved_user_tokens,
            limit=payload.limit,
        )
        output = await _assemble_full_context(
            session,
            owner_user_id=user.id,
            input=assembly_input,
            default_budget_tokens=(cfg.umcs_context_default_budget_tokens if cfg else 32_000),
            default_reserved_system_tokens=(
                cfg.umcs_context_reserved_system_tokens if cfg else 4_000
            ),
            default_reserved_user_tokens=(cfg.umcs_context_reserved_user_tokens if cfg else 2_000),
            chars_per_token=(cfg.umcs_context_chars_per_token_approx if cfg else 4),
        )
        return ContextAssemblyResponse.model_validate(
            {
                "user_command": output.user_command,
                "system_instructions": output.system_instructions,
                "temporary_instructions": output.temporary_instructions,
                "task_dependencies": output.task_dependencies,
                "execution_state": output.execution_state,
                "long_term_memories": output.long_term_memories,
                "short_term_context": output.short_term_context,
                "security_decisions": output.security_decisions,
                "metrics": output.metrics,
                "overflow": output.overflow,
                "truncated_sections": output.truncated_sections,
                "model_id": output.model_id,
                "model_verified": output.model_verified,
            }
        ).model_dump(mode="json")
    except (ValueError, UMCSRepositoryError, UMCSOwnershipError) as exc:
        _raise(exc)


@router.post("/memories/{memory_id}/embeddings", status_code=status.HTTP_201_CREATED)
async def generate_embedding_route(
    memory_id: uuid.UUID,
    user: SensitiveUserDep,
    session: UserDbSessionDep,
    request: Request,
) -> dict[str, Any]:
    """Server-side CIMS embedding generation; never accepts client vectors or model routing."""
    cims = _cims_embedding_port(request)
    try:
        outcome = await generate_and_store_embedding(
            session,
            owner_user_id=user.id,
            memory_id=memory_id,
            cims=cims,
        )
        if isinstance(outcome, SupersededEmbedding):
            return {
                "status": outcome.status,
                "memory_id": str(outcome.memory_id),
                "snapshot_version": outcome.snapshot_version,
                "current_version": outcome.current_version,
            }
        return {
            "id": str(outcome.id),
            "memory_id": str(outcome.memory_id),
            "embedding_model": outcome.embedding_model,
            "embedding_version": outcome.embedding_version,
            "embedding_dimension": outcome.embedding_dimension,
            "source_version_number": outcome.source_version_number,
            "status": outcome.status,
            "embedded_at": outcome.embedded_at,
        }
    except (
        EmbeddingError,
        ValueError,
        UMCSNotFoundError,
        UMCSRepositoryError,
        UMCSOwnershipError,
    ) as exc:
        _raise(exc)


@router.post("/memories/search")
async def vector_search(
    payload: SemanticSearchRequest,
    user: SensitiveUserDep,
    session: UserDbSessionDep,
    request: Request,
) -> dict[str, Any]:
    """Semantic retrieval via AISL screening + CIMS query vector + active space enforcement."""
    from app.umcs.retrieval import (
        RetrievalFilters,
        retrieve_memories,
    )

    cfg = _settings(request)
    try:
        active_space = await get_active_embedding_space(session, owner=user.id)
        query_embedding: list[float] | None = None
        if payload.mode != "exact":
            # Exact mode compares stored text only; it needs neither CIMS nor an embedding.
            query_vec = await generate_query_vector(
                cims=_cims_embedding_port(request),
                query=payload.query,
                owner=user.id,
                active_space=active_space,
            )
            query_embedding = query_vec.vector
        filters: RetrievalFilters | None = None
        if payload.filters:
            filters = RetrievalFilters(
                category=payload.filters.category,
                origin_type=payload.filters.origin_type,
                memory_type=payload.filters.memory_type,
                retention_class=payload.filters.retention_class,
                sensitivity_allow=(
                    tuple(payload.filters.sensitivity_allow)
                    if payload.filters.sensitivity_allow is not None
                    else None
                ),
            )
        iterative = (
            payload.iterative_scan
            if payload.iterative_scan is not None
            else _retrieval_setting(cfg, "umcs_retrieval_iterative_scan_enabled", True)
        )
        result = await retrieve_memories(
            session,
            owner=user.id,
            query_embedding=query_embedding,
            active_space=active_space,
            limit=payload.limit,
            mode=payload.mode,
            min_similarity=(
                payload.min_similarity
                if payload.min_similarity is not None
                else _retrieval_setting(cfg, "umcs_retrieval_default_min_similarity", 0.0)
            ),
            filters=filters,
            fallback_enabled=payload.fallback_enabled,
            timeout_seconds=(
                payload.timeout_seconds
                if payload.timeout_seconds is not None
                else _retrieval_setting(cfg, "umcs_retrieval_default_timeout_seconds", 5.0)
            ),
            ef_search=(
                payload.ef_search
                if payload.ef_search is not None
                else _retrieval_setting(cfg, "umcs_retrieval_default_ef_search", 40)
            ),
            iterative_scan=iterative,
            max_ef_search=(
                payload.max_ef_search
                if payload.max_ef_search is not None
                else _retrieval_setting(cfg, "umcs_retrieval_max_ef_search", 400)
            ),
            query_text=payload.query,
        )
        return {
            "items": result.items,
            "mode": result.mode,
            "threshold_applied": result.threshold_applied,
            "fallback_used": result.fallback_used,
            "elapsed_ms": result.elapsed_ms,
            "ef_search_used": result.ef_search_used,
            "dedup_removed": result.dedup_removed,
            "scanned_candidates": result.scanned_candidates,
        }
    except (EmbeddingError, ValueError, UMCSRepositoryError, UMCSOwnershipError) as exc:
        _raise(exc)


@router.post("/memories/{memory_id}/conflicts", status_code=status.HTTP_201_CREATED)
async def conflict(
    memory_id: uuid.UUID,
    payload: ConflictCreate,
    user: SensitiveUserDep,
    session: UserDbSessionDep,
) -> dict[str, Any]:
    try:
        row = await create_conflict(
            session,
            owner_user_id=user.id,
            memory_id=memory_id,
            payload=payload,
        )
        return {"id": str(row.id), "memory_id": str(row.memory_id), "status": row.status}
    except (ValueError, UMCSNotFoundError, UMCSRepositoryError, UMCSOwnershipError) as exc:
        _raise(exc)


@router.get("/conflicts")
async def open_conflicts(
    user: SensitiveUserDep,
    session: UserDbSessionDep,
    memory_id: uuid.UUID | None = None,
    limit: int = Query(default=50, ge=1, le=100),
) -> dict[str, Any]:
    try:
        rows = await list_open_conflicts(
            session,
            owner_user_id=user.id,
            memory_id=memory_id,
            limit=limit,
        )
        return {
            "items": [
                {
                    "id": str(row.id),
                    "memory_id": str(row.memory_id),
                    "conflicting_content": row.conflicting_content,
                    "source_ref": row.source_ref,
                    "origin_type": row.origin_type,
                    "information_freshness": row.information_freshness,
                    "requires_user_clarification": row.requires_user_clarification,
                    "user_clarification_status": row.user_clarification_status,
                    "resulting_memory_id": (
                        str(row.resulting_memory_id) if row.resulting_memory_id else None
                    ),
                    "created_at": row.created_at,
                }
                for row in rows
            ]
        }
    except (ValueError, UMCSRepositoryError, UMCSOwnershipError) as exc:
        _raise(exc)


@router.post("/conflicts/{conflict_id}/resolve")
async def resolve(
    conflict_id: uuid.UUID,
    payload: ConflictResolution,
    user: SensitiveUserDep,
    session: UserDbSessionDep,
) -> dict[str, Any]:
    try:
        row = await resolve_conflict(
            session,
            owner_user_id=user.id,
            conflict_id=conflict_id,
            resolution=payload.resolution,
            decision=payload.decision,
        )
        return {
            "id": str(row.id),
            "status": row.status,
            "resolution": row.resolution,
            "decision_status": row.user_clarification_status,
            "resulting_memory_id": (
                str(row.resulting_memory_id) if row.resulting_memory_id else None
            ),
        }
    except (ValueError, UMCSNotFoundError, UMCSRepositoryError, UMCSOwnershipError) as exc:
        _raise(exc, missing_code="conflict_not_found")


@router.post("/conflicts/{conflict_id}/dismiss")
async def dismiss(
    conflict_id: uuid.UUID,
    payload: ConflictDismiss,
    user: SensitiveUserDep,
    session: UserDbSessionDep,
) -> dict[str, Any]:
    try:
        row = await resolve_conflict(
            session,
            owner_user_id=user.id,
            conflict_id=conflict_id,
            resolution=payload.resolution,
            dismiss=True,
        )
        return {
            "id": str(row.id),
            "status": row.status,
            "resolution": row.resolution,
            "decision_status": row.user_clarification_status,
            "resulting_memory_id": None,
        }
    except (ValueError, UMCSNotFoundError, UMCSRepositoryError, UMCSOwnershipError) as exc:
        _raise(exc, missing_code="conflict_not_found")


@router.post("/maintenance/retention-sweep")
async def retention_sweep(
    user: SensitiveUserDep,
    session: UserDbSessionDep,
    batch_size: int = Query(default=200, ge=1, le=1000),
) -> dict[str, int]:
    """Owner-scoped execution endpoint; scheduling remains external (SREM/operations)."""
    try:
        return await run_retention_sweep(session, owner_user_id=user.id, batch_size=batch_size)
    except (ValueError, UMCSRepositoryError, UMCSOwnershipError) as exc:
        _raise(exc)
