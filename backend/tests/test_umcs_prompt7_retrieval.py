"""Prompt 7 retrieval pipeline tests (database-free; PostgreSQL behaviour is out of scope here)."""

from __future__ import annotations

import asyncio
import uuid
from types import SimpleNamespace
from typing import Any

import pytest
from sqlalchemy.exc import OperationalError

from app.umcs import retrieval
from app.umcs.models import ActiveEmbeddingSpace
from app.umcs.repository import UMCSConflictError, UMCSRepositoryError
from app.umcs.retrieval import (
    RetrievalFilters,
    RetrievalTimeoutError,
    SearchMode,
    _apply_filters_clause,
    _apply_threshold,
    _dedup_by_content_sha256,
    retrieve_memories,
)

VEC = [0.1] * 1536


def _space(owner: uuid.UUID) -> ActiveEmbeddingSpace:
    return ActiveEmbeddingSpace(
        user_id=owner,
        tenant_id=str(owner),
        active_model="test-model",
        active_version="v1",
        active_dimensions=1536,
    )


class _FakeSession:
    """Minimal AsyncSession stand-in that reports a PostgreSQL dialect."""

    def __init__(self, dialect: str = "postgresql") -> None:
        bind = SimpleNamespace(dialect=SimpleNamespace(name=dialect))
        self.sync_session = SimpleNamespace(get_bind=lambda: bind)
        self.added: list[Any] = []
        self.commits = 0
        self.rollbacks = 0

    def add(self, obj: Any) -> None:
        self.added.append(obj)

    async def commit(self) -> None:
        self.commits += 1

    async def rollback(self) -> None:
        self.rollbacks += 1


@pytest.fixture(autouse=True)
def _no_write_context(monkeypatch: pytest.MonkeyPatch) -> None:
    async def _noop(session: Any) -> None:
        return None

    monkeypatch.setattr(retrieval, "attach_umcs_write_context", _noop)


def _row(memory_id: str, sha: str, similarity: float) -> dict[str, Any]:
    return {"memory_id": memory_id, "content_sha256": sha, "similarity": similarity}


# --- validation (runs before the dialect guard, so it is testable without PostgreSQL) ---------


def test_requires_postgresql() -> None:
    owner = uuid.uuid4()
    with pytest.raises(UMCSRepositoryError, match="requires PostgreSQL"):
        asyncio.run(
            retrieve_memories(
                _FakeSession("sqlite"),  # type: ignore[arg-type]
                owner=owner,
                query_embedding=VEC,
                active_space=_space(owner),
            )
        )


def test_missing_active_space_is_a_conflict() -> None:
    with pytest.raises(UMCSConflictError) as exc:
        asyncio.run(
            retrieve_memories(
                _FakeSession(),  # type: ignore[arg-type]
                owner=uuid.uuid4(),
                query_embedding=VEC,
                active_space=None,
            )
        )
    assert exc.value.code == "active_embedding_space_missing"


@pytest.mark.parametrize(
    ("kwargs", "match"),
    [
        ({"query_embedding": [float("nan")] + [0.1] * 1535}, "finite numeric"),
        ({"query_embedding": [0.1] * 10}, "dimensions"),
        ({"query_embedding": None}, "embedding is required"),
        ({"limit": 0}, "limit"),
        ({"min_similarity": 1.5}, "min_similarity"),
        ({"timeout_seconds": 0}, "timeout_seconds"),
        ({"ef_search": 5}, "ef_search"),
        ({"mode": "exact"}, "query text"),
        ({"mode": "filtered"}, "requires at least one filter"),
    ],
)
def test_invalid_inputs_rejected(kwargs: dict[str, Any], match: str) -> None:
    owner = uuid.uuid4()
    params: dict[str, Any] = {"query_embedding": VEC, "active_space": _space(owner)}
    params.update(kwargs)
    with pytest.raises(ValueError, match=match):
        asyncio.run(retrieve_memories(_FakeSession(), owner=owner, **params))  # type: ignore[arg-type]


# --- pure helpers -----------------------------------------------------------------------------


def test_search_mode_enum() -> None:
    assert SearchMode("semantic") is SearchMode.SEMANTIC
    assert SearchMode.EXACT.value == "exact"
    assert SearchMode.FILTERED.value == "filtered"


def test_filters_clause_uses_expanded_bind_parameters() -> None:
    clause, params = _apply_filters_clause(
        RetrievalFilters(category="c", sensitivity_allow=("PUBLIC", "INTERNAL"))
    )
    assert "m.category = :flt_category" in clause
    assert ":flt_sensitivity_0" in clause and ":flt_sensitivity_1" in clause
    assert params["flt_sensitivity_1"] == "INTERNAL"
    assert _apply_filters_clause(None) == ("", {})


def test_empty_sensitivity_allow_means_unclassified_only() -> None:
    clause, params = _apply_filters_clause(RetrievalFilters(sensitivity_allow=()))
    assert "m.sensitivity IS NULL" in clause and params == {}


def test_filters_are_only_anded_never_ored() -> None:
    clause, _ = _apply_filters_clause(RetrievalFilters(sensitivity_allow=("SECRET",)))
    assert clause.startswith(" AND ")


def test_dedup_keeps_highest_similarity() -> None:
    rows = [_row("a", "h1", 0.6), _row("b", "h1", 0.9), _row("c", "h2", 0.7)]
    deduped, removed = _dedup_by_content_sha256(rows)
    assert removed == 1
    assert [r["memory_id"] for r in deduped] == ["b", "c"]


def test_threshold_filters_low_similarity() -> None:
    rows = [{"similarity": 0.2}, {"similarity": 0.8}]
    assert _apply_threshold(rows, 0.5) == [{"similarity": 0.8}]
    assert _apply_threshold(rows, 0.0) == rows


# --- orchestration with a patched pgvector query ----------------------------------------------


def _patch_query(monkeypatch: pytest.MonkeyPatch, batches: list[list[dict[str, Any]]]) -> list[int]:
    efs: list[int] = []

    async def fake(session: Any, **kw: Any) -> list[dict[str, Any]]:
        efs.append(kw["ef_search"])
        return batches[min(len(efs) - 1, len(batches) - 1)]

    monkeypatch.setattr(retrieval, "_run_pgvector_query", fake)
    return efs


def _run(session: _FakeSession, owner: uuid.UUID, **kw: Any) -> retrieval.RetrievalResult:
    return asyncio.run(
        retrieve_memories(
            session,  # type: ignore[arg-type]
            owner=owner,
            query_embedding=VEC,
            active_space=_space(owner),
            **kw,
        )
    )


def test_iterative_scan_widens_ef_until_enough_results(monkeypatch: pytest.MonkeyPatch) -> None:
    efs = _patch_query(
        monkeypatch,
        [[_row("a", "h1", 0.9)], [_row("a", "h1", 0.9), _row("b", "h2", 0.8)]],
    )
    result = _run(_FakeSession(), uuid.uuid4(), limit=2, min_similarity=0.5, ef_search=40)
    assert efs == [40, 80]
    assert result.ef_search_used == 80
    assert [i["memory_id"] for i in result.items] == ["a", "b"]
    assert result.fallback_used is False


def test_iterative_scan_stops_at_max_ef(monkeypatch: pytest.MonkeyPatch) -> None:
    efs = _patch_query(monkeypatch, [[_row("a", "h1", 0.9)]])
    result = _run(_FakeSession(), uuid.uuid4(), limit=5, ef_search=40, max_ef_search=160)
    assert efs == [40, 80, 160]
    assert result.ef_search_used == 160


def test_low_similarity_fallback_is_disclosed(monkeypatch: pytest.MonkeyPatch) -> None:
    _patch_query(monkeypatch, [[_row("a", "h1", 0.2), _row("b", "h2", 0.1)]])
    result = _run(_FakeSession(), uuid.uuid4(), limit=5, min_similarity=0.8, max_ef_search=40)
    assert result.fallback_used is True
    assert [i["memory_id"] for i in result.items] == ["a", "b"]


def test_low_similarity_without_fallback_returns_nothing(monkeypatch: pytest.MonkeyPatch) -> None:
    _patch_query(monkeypatch, [[_row("a", "h1", 0.2)]])
    session = _FakeSession()
    result = _run(
        session, uuid.uuid4(), min_similarity=0.8, fallback_enabled=False, max_ef_search=40
    )
    assert result.items == [] and result.fallback_used is False
    assert session.commits == 0  # nothing retrieved -> no RETRIEVE audit row


def test_duplicates_are_removed_and_reported(monkeypatch: pytest.MonkeyPatch) -> None:
    _patch_query(monkeypatch, [[_row("a", "h1", 0.9), _row("b", "h1", 0.8), _row("c", "h2", 0.7)]])
    session = _FakeSession()
    result = _run(session, uuid.uuid4(), limit=5, iterative_scan=False)
    assert result.dedup_removed == 1
    assert [i["memory_id"] for i in result.items] == ["a", "c"]
    assert session.commits == 1 and len(session.added) == 1  # RETRIEVE audit


def test_timeout_maps_to_retrieval_timeout_and_rolls_back(monkeypatch: pytest.MonkeyPatch) -> None:
    async def slow(session: Any, **kw: Any) -> list[dict[str, Any]]:
        await asyncio.sleep(1)
        return []

    monkeypatch.setattr(retrieval, "_run_pgvector_query", slow)
    session = _FakeSession()
    with pytest.raises(RetrievalTimeoutError, match="retrieval_timeout_exceeded"):
        _run(session, uuid.uuid4(), iterative_scan=False, timeout_seconds=0.01)
    assert session.rollbacks == 1


def test_database_unavailable_is_a_safe_repository_error(monkeypatch: pytest.MonkeyPatch) -> None:
    async def down(session: Any, **kw: Any) -> list[dict[str, Any]]:
        raise OperationalError("SELECT 1", {}, Exception("connection refused host=db"))

    monkeypatch.setattr(retrieval, "_run_pgvector_query", down)
    session = _FakeSession()
    with pytest.raises(UMCSRepositoryError) as exc:
        _run(session, uuid.uuid4(), iterative_scan=False)
    assert "connection refused" not in str(exc.value)
    assert session.rollbacks == 1


def test_exact_mode_needs_no_embedding(monkeypatch: pytest.MonkeyPatch) -> None:
    async def exact(session: Any, **kw: Any) -> list[dict[str, Any]]:
        assert kw["query_text"] == "my favourite colour is blue"
        return [{"memory_id": "x", "content_sha256": "h", "similarity": 1.0}]

    monkeypatch.setattr(retrieval, "_run_exact_match", exact)
    owner = uuid.uuid4()
    result = asyncio.run(
        retrieve_memories(
            _FakeSession(),  # type: ignore[arg-type]
            owner=owner,
            query_embedding=None,
            active_space=_space(owner),
            mode="exact",
            query_text="my favourite colour is blue",
        )
    )
    assert result.mode == "exact" and result.ef_search_used == 0
    assert [i["memory_id"] for i in result.items] == ["x"]
