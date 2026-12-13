"""UMCS Prompt 7 — Retrieval pipeline orchestration.

Owns: semantic/exact/filtered retrieval, iterative pgvector scan, min-similarity
thresholding, content-sha256 deduplication, bounded timeout, fallback policy.

Does NOT own: CIMS embedding generation (stays in `embedding_engine`), AISL
screening (stays in `aisl`), AASF authorization, pgvector index tuning beyond
the per-query `ef_search` hint.
"""

from __future__ import annotations

import asyncio
import logging
import math
import time
import uuid
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any, Literal, cast

from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.rls import attach_umcs_write_context
from app.umcs.embedding_engine import EmbeddingError
from app.umcs.models import ActiveEmbeddingSpace
from app.umcs.repository import (
    RESTRICTED_RETRIEVAL_SENSITIVITIES,
    UMCSConflictError,
    UMCSRepositoryError,
    compute_content_sha256,
)

logger = logging.getLogger("callisto.umcs.retrieval")

# If the forced-HNSW path returns fewer rows than this although the owner is known to have more
# (owner size > cutoff >= this value), the exact (planner-default) query is run instead.
HNSW_MIN_ROWS = 10


class SearchMode(StrEnum):
    SEMANTIC = "semantic"
    EXACT = "exact"
    FILTERED = "filtered"


class RetrievalTimeoutError(EmbeddingError):
    """Raised when a retrieval query exceeds its bounded timeout."""


class RetrievalEmptyError(EmbeddingError):
    """Raised when no results survive threshold + fallback policy."""


@dataclass(frozen=True)
class RetrievalFilters:
    category: str | None = None
    origin_type: str | None = None
    memory_type: str | None = None
    retention_class: Literal["LONG_TERM", "TEMPORARY"] | None = None
    sensitivity_allow: tuple[str, ...] | None = None


@dataclass
class RetrievalResult:
    items: list[dict[str, Any]] = field(default_factory=list)
    mode: str = "semantic"
    threshold_applied: float = 0.0
    fallback_used: bool = False
    elapsed_ms: float = 0.0
    ef_search_used: int = 0
    dedup_removed: int = 0
    scanned_candidates: int = 0
    hnsw_forced: bool = False


def _validate_query_vector(query_embedding: list[float], expected_dim: int) -> None:
    if len(query_embedding) != expected_dim:
        raise ValueError(
            f"Query vector must have {expected_dim} dimensions, got {len(query_embedding)}."
        )
    for v in query_embedding:
        if isinstance(v, bool) or not isinstance(v, (int, float)):
            raise ValueError("Query vector must contain finite numeric values.")
        f = float(v)
        if not math.isfinite(f) or abs(f) >= 1e38:
            raise ValueError("Query vector must contain finite numeric values.")


def _build_vector_literal(query_embedding: list[float]) -> str:
    return "[" + ",".join(str(float(v)) for v in query_embedding) + "]"


def _dedup_by_content_sha256(
    rows: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], int]:
    seen: dict[str, dict[str, Any]] = {}
    for row in rows:
        key = cast(str, row.get("content_sha256") or row.get("memory_id"))
        if key not in seen or row["similarity"] > seen[key]["similarity"]:
            seen[key] = row
    deduped = sorted(seen.values(), key=lambda r: r["similarity"], reverse=True)
    return deduped, len(rows) - len(deduped)


def _apply_threshold(rows: list[dict[str, Any]], min_similarity: float) -> list[dict[str, Any]]:
    if min_similarity <= 0.0:
        return rows
    return [r for r in rows if r["similarity"] >= min_similarity]


def _apply_filters_clause(filters: RetrievalFilters | None) -> tuple[str, dict[str, Any]]:
    if filters is None:
        return "", {}
    clauses: list[str] = []
    params: dict[str, Any] = {}
    if filters.category:
        clauses.append("m.category = :flt_category")
        params["flt_category"] = filters.category
    if filters.origin_type:
        clauses.append("m.origin_type = :flt_origin")
        params["flt_origin"] = filters.origin_type
    if filters.memory_type:
        clauses.append("m.kind = :flt_kind")
        params["flt_kind"] = filters.memory_type
    if filters.retention_class:
        clauses.append("m.retention_class = :flt_retention")
        params["flt_retention"] = filters.retention_class
    if filters.sensitivity_allow is not None:
        if len(filters.sensitivity_allow) == 0:
            clauses.append("m.sensitivity IS NULL")
        else:
            # One bind parameter per value: a raw tuple bound to ``IN :name`` is not expanded
            # by text() and fails on asyncpg.
            names = []
            for idx, value in enumerate(filters.sensitivity_allow):
                key = f"flt_sensitivity_{idx}"
                names.append(f":{key}")
                params[key] = value
            clauses.append(f"(m.sensitivity IS NULL OR m.sensitivity IN ({', '.join(names)}))")
    if not clauses:
        return "", {}
    return " AND " + " AND ".join(clauses), params


async def _owner_exceeds_cutoff(
    session: AsyncSession,
    *,
    owner: uuid.UUID,
    model: str,
    version: str,
    dimensions: int,
    cutoff: int,
) -> bool:
    """Cheap bounded size check: does this owner have MORE than ``cutoff`` READY embeddings?

    Counts at most ``cutoff + 1`` rows (LIMIT inside the subquery), so cost does not grow with
    owner size. Runs on the request session, i.e. under RLS, and also filters on the owner.
    """
    sql = text(
        """
        SELECT count(*) AS n FROM (
            SELECT 1
            FROM umcs_memory_embeddings e
            WHERE e.user_id = :owner
              AND e.tenant_id = :tenant
              AND e.status = 'READY'
              AND e.embedding_dimension = :dimensions
              AND e.embedding_model = :model
              AND e.embedding_version = :version
            LIMIT :cap
        ) s
        """
    )
    result = await session.execute(
        sql,
        {
            "owner": owner,
            "tenant": str(owner),
            "dimensions": dimensions,
            "model": model,
            "version": version,
            "cap": cutoff + 1,
        },
    )
    return int(result.scalar_one()) > cutoff


async def _run_pgvector_query(
    session: AsyncSession,
    *,
    owner: uuid.UUID,
    vector_literal: str,
    model: str,
    version: str,
    dimensions: int,
    limit: int,
    ef_search: int,
    extra_where: str,
    extra_params: dict[str, Any],
    force_hnsw: bool = False,
    relaxed_iterative: bool = False,
) -> list[dict[str, Any]]:
    """Run the vector query. ``force_hnsw`` disables the planner's explicit-sort plan for THIS
    statement only (``SET LOCAL enable_sort = off`` then ``RESET`` right after it)."""
    await session.execute(text(f"SET LOCAL hnsw.ef_search = {int(ef_search)}"))
    if relaxed_iterative:
        # Owner decision (12 Dec 2026): keep scanning the HNSW index until enough rows pass
        # the owner/tenant filter. Requires pgvector >= 0.8.0 (Supabase runs 0.8.2).
        await session.execute(text("SET LOCAL hnsw.iterative_scan = relaxed_order"))
    if force_hnsw:
        await session.execute(text("SET LOCAL enable_sort = off"))
    try:
        return await _execute_pgvector_select(
            session,
            owner=owner,
            vector_literal=vector_literal,
            model=model,
            version=version,
            dimensions=dimensions,
            limit=limit,
            extra_where=extra_where,
            extra_params=extra_params,
        )
    finally:
        if force_hnsw:
            try:
                await session.execute(text("RESET enable_sort"))
            except Exception:
                # The statement failed and the transaction is aborted (or the call was
                # cancelled). SET LOCAL dies with the transaction; the caller rolls back.
                logger.debug("UMCS retrieval: RESET enable_sort skipped (transaction aborted)")


async def _execute_pgvector_select(
    session: AsyncSession,
    *,
    owner: uuid.UUID,
    vector_literal: str,
    model: str,
    version: str,
    dimensions: int,
    limit: int,
    extra_where: str,
    extra_params: dict[str, Any],
) -> list[dict[str, Any]]:
    sql = text(
        """
        SELECT m.memory_id, m.kind, m.category, m.content, m.content_sha256,
               m.version_number, m.sensitivity, m.trust_status, m.source_trust,
               m.origin_type, m.assessed_version, m.provenance, m.taint,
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
          """
        + extra_where
        + """
        ORDER BY e.embedding <=> CAST(:query AS vector) ASC
        LIMIT :limit
        """
    )
    params = {
        "query": vector_literal,
        "owner": owner,
        "tenant": str(owner),
        "model": model,
        "version": version,
        "dimensions": dimensions,
        "limit": limit,
        **extra_params,
    }
    result = await session.execute(sql, params)
    rows: list[dict[str, Any]] = []
    for r in result.mappings().all():
        if r["sensitivity"] in RESTRICTED_RETRIEVAL_SENSITIVITIES:
            continue
        rows.append(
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
        )
    return rows


async def _run_exact_match(
    session: AsyncSession,
    *,
    owner: uuid.UUID,
    query_text: str,
    limit: int,
    extra_where: str,
    extra_params: dict[str, Any],
) -> list[dict[str, Any]]:
    sql = text(
        """
        SELECT m.memory_id, m.kind, m.category, m.content, m.content_sha256,
               m.version_number, m.sensitivity, m.trust_status, m.source_trust,
               m.origin_type, m.assessed_version, m.provenance, m.taint,
               m.task_ref, m.run_ref, m.retention_until, m.metadata,
               1.0 AS similarity
        FROM memory_records m
        WHERE m.user_id = :owner
          AND m.tenant_id = :tenant
          AND m.status = 'ACTIVE'
          AND m.embedding_status = 'READY'
          AND m.vault_record_id IS NULL
          AND (m.sensitivity IS NULL OR m.sensitivity NOT IN ('CONFIDENTIAL', 'SECRET'))
          AND (m.trust_status IS NULL OR m.trust_status <> 'QUARANTINED')
          AND (m.source_trust IS NULL OR m.source_trust <> 'BLOCKED')
          AND (m.retention_until IS NULL OR m.retention_until > now())
          AND m.content_sha256 = :query_sha256
          AND m.content = :query_literal
          """
        + extra_where
        + """
        LIMIT :limit
        """
    )
    params = {
        "query_literal": query_text,
        "query_sha256": compute_content_sha256(query_text),
        "owner": owner,
        "tenant": str(owner),
        "limit": limit,
        **extra_params,
    }
    result = await session.execute(sql, params)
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
        for r in result.mappings().all()
        if r["sensitivity"] not in RESTRICTED_RETRIEVAL_SENSITIVITIES
    ]


async def _routed_pgvector_query(
    session: AsyncSession,
    *,
    force_hnsw: bool,
    **kwargs: Any,
) -> tuple[list[dict[str, Any]], bool]:
    """Run the vector query; if the forced-HNSW path comes back short, redo it with the exact plan.

    Returns ``(rows, hnsw_used)``. The exact query is the unchanged default-planner query, so a
    short HNSW answer (e.g. a selective filter starving the index scan) never loses results.
    """
    rows = await _run_pgvector_query(session, force_hnsw=force_hnsw, **kwargs)
    if force_hnsw and len(rows) < HNSW_MIN_ROWS:
        rows = await _run_pgvector_query(session, force_hnsw=False, **kwargs)
        return rows, False
    return rows, force_hnsw


async def _decide_force_hnsw(
    session: AsyncSession,
    *,
    owner: uuid.UUID,
    model: str,
    version: str,
    dimensions: int,
    hnsw_owner_cutoff: int,
) -> bool:
    if hnsw_owner_cutoff <= 0:
        return False
    return await _owner_exceeds_cutoff(
        session,
        owner=owner,
        model=model,
        version=version,
        dimensions=dimensions,
        cutoff=hnsw_owner_cutoff,
    )


async def _single_scan(
    session: AsyncSession,
    *,
    owner: uuid.UUID,
    vector_literal: str,
    model: str,
    version: str,
    dimensions: int,
    limit: int,
    ef_search: int,
    extra_where: str,
    extra_params: dict[str, Any],
    hnsw_owner_cutoff: int,
) -> tuple[list[dict[str, Any]], bool]:
    force = await _decide_force_hnsw(
        session,
        owner=owner,
        model=model,
        version=version,
        dimensions=dimensions,
        hnsw_owner_cutoff=hnsw_owner_cutoff,
    )
    return await _routed_pgvector_query(
        session,
        force_hnsw=force,
        owner=owner,
        vector_literal=vector_literal,
        model=model,
        version=version,
        dimensions=dimensions,
        limit=max(limit, 50),
        ef_search=ef_search,
        extra_where=extra_where,
        extra_params=extra_params,
    )


async def _iterative_scan(
    session: AsyncSession,
    *,
    owner: uuid.UUID,
    vector_literal: str,
    model: str,
    version: str,
    dimensions: int,
    limit: int,
    initial_ef_search: int,
    max_ef_search: int,
    min_similarity: float,
    extra_where: str,
    extra_params: dict[str, Any],
    hnsw_owner_cutoff: int = 0,
) -> tuple[list[dict[str, Any]], int, int, bool]:
    """Widen ``hnsw.ef_search`` until enough deduplicated rows meet the threshold.

    Returns the UNTHRESHOLDED candidates of the last pass (so the caller can apply the
    threshold and, if configured, disclose a fallback), the total rows scanned and the
    ``ef_search`` value actually reached, and whether the forced-HNSW path produced the rows.
    Owner/tenant predicates are part of every pass. The owner-size check runs once per call.
    """
    ef = max(10, int(initial_ef_search))
    max_ef = max(ef, int(max_ef_search))
    total_scanned = 0
    force = await _decide_force_hnsw(
        session,
        owner=owner,
        model=model,
        version=version,
        dimensions=dimensions,
        hnsw_owner_cutoff=hnsw_owner_cutoff,
    )
    while True:
        rows, force = await _routed_pgvector_query(
            session,
            force_hnsw=force,
            owner=owner,
            vector_literal=vector_literal,
            model=model,
            version=version,
            dimensions=dimensions,
            limit=max(limit, 50),
            ef_search=ef,
            extra_where=extra_where,
            extra_params=extra_params,
            relaxed_iterative=True,
        )
        total_scanned += len(rows)
        deduped, _ = _dedup_by_content_sha256(rows)
        if len(_apply_threshold(deduped, min_similarity)) >= limit or ef >= max_ef:
            return rows, total_scanned, ef, force
        ef = min(max_ef, ef * 2)


async def retrieve_memories(
    session: AsyncSession,
    *,
    owner: uuid.UUID,
    query_embedding: list[float] | None,
    active_space: ActiveEmbeddingSpace | None,
    limit: int = 10,
    mode: SearchMode | str = SearchMode.SEMANTIC,
    min_similarity: float = 0.0,
    filters: RetrievalFilters | None = None,
    fallback_enabled: bool = True,
    timeout_seconds: float = 5.0,
    ef_search: int = 40,
    iterative_scan: bool = True,
    max_ef_search: int = 400,
    query_text: str | None = None,
    hnsw_owner_cutoff: int = 0,
) -> RetrievalResult:
    """Orchestrate a bounded, filtered, deduped retrieval against pgvector."""
    # --- input validation first: cheap, database-free, and identical on every dialect ---
    mode_enum = SearchMode(mode) if isinstance(mode, str) else mode
    if active_space is None:
        raise UMCSConflictError(
            "No active embedding space is configured for this owner.",
            code="active_embedding_space_missing",
        )
    if not 1 <= limit <= 50:
        raise ValueError("Retrieval limit must be between 1 and 50.")
    if not 0.0 <= min_similarity <= 1.0:
        raise ValueError("min_similarity must be between 0.0 and 1.0.")
    if timeout_seconds <= 0 or timeout_seconds > 30.0:
        raise ValueError("timeout_seconds must be between 0 and 30.")
    if not 10 <= ef_search <= 1000 or not 10 <= max_ef_search <= 1000:
        raise ValueError("ef_search values must be between 10 and 1000.")
    if hnsw_owner_cutoff != 0 and not HNSW_MIN_ROWS <= hnsw_owner_cutoff <= 1_000_000:
        raise ValueError("hnsw_owner_cutoff must be 0 (disabled) or between 10 and 1000000.")
    if mode_enum == SearchMode.EXACT:
        if not (query_text and query_text.strip()):
            raise ValueError("Exact retrieval requires the query text.")
        vector_literal = ""
    else:
        if query_embedding is None:
            raise ValueError("Query embedding is required for semantic retrieval.")
        _validate_query_vector(query_embedding, active_space.active_dimensions)
        vector_literal = _build_vector_literal(query_embedding)
    if mode_enum == SearchMode.FILTERED and filters is None:
        raise ValueError("Filtered retrieval requires at least one filter.")
    if session.sync_session.get_bind().dialect.name != "postgresql":
        raise UMCSRepositoryError("Vector retrieval requires PostgreSQL with pgvector.")

    extra_where, extra_params = _apply_filters_clause(filters)

    started = time.perf_counter()
    hnsw_forced = False
    try:
        if mode_enum == SearchMode.EXACT:
            rows = await asyncio.wait_for(
                _run_exact_match(
                    session,
                    owner=owner,
                    query_text=query_text or "",
                    limit=limit,
                    extra_where=extra_where,
                    extra_params=extra_params,
                ),
                timeout=timeout_seconds,
            )
            ef_used = 0
            scanned = len(rows)
        elif iterative_scan:
            rows, scanned, ef_used, hnsw_forced = await asyncio.wait_for(
                _iterative_scan(
                    session,
                    owner=owner,
                    vector_literal=vector_literal,
                    model=active_space.active_model,
                    version=active_space.active_version,
                    dimensions=active_space.active_dimensions,
                    limit=limit,
                    initial_ef_search=ef_search,
                    max_ef_search=max_ef_search,
                    min_similarity=min_similarity,
                    extra_where=extra_where,
                    extra_params=extra_params,
                    hnsw_owner_cutoff=hnsw_owner_cutoff,
                ),
                timeout=timeout_seconds,
            )
        else:
            rows, hnsw_forced = await asyncio.wait_for(
                _single_scan(
                    session,
                    owner=owner,
                    vector_literal=vector_literal,
                    model=active_space.active_model,
                    version=active_space.active_version,
                    dimensions=active_space.active_dimensions,
                    limit=limit,
                    ef_search=ef_search,
                    extra_where=extra_where,
                    extra_params=extra_params,
                    hnsw_owner_cutoff=hnsw_owner_cutoff,
                ),
                timeout=timeout_seconds,
            )
            ef_used = ef_search
            scanned = len(rows)
    except TimeoutError:
        # A cancelled statement leaves the transaction unusable; reset it before re-raising.
        await _safe_rollback(session)
        raise RetrievalTimeoutError("retrieval_timeout_exceeded") from None
    except SQLAlchemyError as exc:
        await _safe_rollback(session)
        logger.error("UMCS retrieval failed (%s)", type(exc).__name__)
        raise UMCSRepositoryError("Retrieval query failed.") from None

    deduped, removed = _dedup_by_content_sha256(rows)
    thresholded = _apply_threshold(deduped, min_similarity)

    # Computed BEFORE the fallback rewrites ``thresholded`` so the response always discloses
    # that below-threshold candidates were returned (never presented as relevant matches).
    # The fallback only reuses rows that already passed every security filter above.
    fallback_used = not thresholded and bool(deduped) and fallback_enabled and min_similarity > 0.0
    if fallback_used:
        thresholded = deduped[:limit]

    elapsed_ms = (time.perf_counter() - started) * 1000.0

    if thresholded:
        try:
            await attach_umcs_write_context(session)
            from app.umcs.lifecycle import _audit

            session.add(_audit(owner, "RETRIEVE"))
            await session.commit()
        except SQLAlchemyError:
            await _safe_rollback(session)

    return RetrievalResult(
        items=thresholded[:limit],
        mode=mode_enum.value,
        threshold_applied=min_similarity,
        fallback_used=fallback_used,
        elapsed_ms=elapsed_ms,
        ef_search_used=ef_used,
        dedup_removed=removed,
        scanned_candidates=scanned,
        hnsw_forced=hnsw_forced,
    )


async def _safe_rollback(session: AsyncSession) -> None:
    try:
        await session.rollback()
    except SQLAlchemyError:
        logger.warning("UMCS retrieval rollback failed")
