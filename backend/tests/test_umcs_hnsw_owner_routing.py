"""Large-owner HNSW routing in UMCS retrieval (database-free; plan/latency checks live in the
local benchmark and EXPLAIN ANALYZE steps of the manual checklist)."""

from __future__ import annotations

import asyncio
import uuid
from types import SimpleNamespace
from typing import Any

import pytest
from sqlalchemy.exc import OperationalError

from app.core.config import Settings
from app.umcs import retrieval
from app.umcs.models import ActiveEmbeddingSpace
from app.umcs.repository import UMCSRepositoryError
from app.umcs.retrieval import RetrievalFilters, retrieve_memories

VEC = [0.1] * 1536
CUTOFF = 1000


def _space(owner: uuid.UUID) -> ActiveEmbeddingSpace:
    return ActiveEmbeddingSpace(
        user_id=owner,
        tenant_id=str(owner),
        active_model="test-model",
        active_version="v1",
        active_dimensions=1536,
    )


def _row(i: int) -> dict[str, Any]:
    return {
        "memory_id": f"m{i}",
        "kind": "FACT",
        "category": None,
        "content": f"c{i}",
        "content_sha256": f"h{i}",
        "version_number": 1,
        "sensitivity": None,
        "trust_status": None,
        "source_trust": None,
        "origin_type": None,
        "assessed_version": None,
        "provenance": None,
        "taint": None,
        "task_ref": None,
        "run_ref": None,
        "retention_until": None,
        "metadata": None,
        "similarity": 1.0 - i / 1000.0,
    }


class _Result:
    def __init__(self, rows: list[dict[str, Any]] | None = None, scalar: int = 0) -> None:
        self._rows = rows or []
        self._scalar = scalar

    def scalar_one(self) -> int:
        return self._scalar

    def mappings(self) -> _Result:
        return self

    def all(self) -> list[dict[str, Any]]:
        return self._rows


class _RecSession:
    """Records every statement; answers count / vector SELECT according to its configuration."""

    def __init__(
        self,
        *,
        owner_rows: int,
        hnsw_rows: int = 20,
        exact_rows: int = 20,
        fail_select: bool = False,
        fail_reset: bool = False,
    ) -> None:
        bind = SimpleNamespace(dialect=SimpleNamespace(name="postgresql"))
        self.sync_session = SimpleNamespace(get_bind=lambda: bind)
        self.owner_rows = owner_rows
        self.hnsw_rows = hnsw_rows
        self.exact_rows = exact_rows
        self.fail_select = fail_select
        self.fail_reset = fail_reset
        self.log: list[str] = []
        self.selects: list[tuple[str, dict[str, Any]]] = []
        self.count_params: dict[str, Any] | None = None
        self.sort_off = False
        self.relaxed_sets = 0
        self.commits = 0
        self.rollbacks = 0

    def add(self, obj: Any) -> None:
        return None

    async def commit(self) -> None:
        self.commits += 1

    async def rollback(self) -> None:
        self.rollbacks += 1
        self.sort_off = False  # SET LOCAL does not survive the transaction

    async def execute(self, stmt: Any, params: dict[str, Any] | None = None) -> _Result:
        sql = " ".join(str(stmt).split())
        if sql.startswith("SELECT count(*)"):
            self.log.append("count")
            self.count_params = params
            assert params is not None
            return _Result(scalar=min(self.owner_rows, int(params["cap"])))
        if sql.startswith("SET LOCAL hnsw.ef_search"):
            self.log.append("ef")
            return _Result()
        if sql == "SET LOCAL hnsw.iterative_scan = relaxed_order":
            self.relaxed_sets += 1  # not logged: keeps the statement-order assertions unchanged
            return _Result()
        if sql == "SET LOCAL enable_sort = off":
            self.log.append("sort_off")
            self.sort_off = True
            return _Result()
        if sql == "RESET enable_sort":
            self.log.append("reset")
            if self.fail_reset:
                raise OperationalError("RESET", {}, Exception("aborted"))
            self.sort_off = False
            return _Result()
        if "FROM umcs_memory_embeddings e JOIN memory_records m" in sql:
            self.log.append("select_hnsw" if self.sort_off else "select_exact")
            self.selects.append((sql, params or {}))
            if self.fail_select:
                raise OperationalError("SELECT", {}, Exception("boom"))
            n = self.hnsw_rows if self.sort_off else self.exact_rows
            return _Result(rows=[_row(i) for i in range(n)])
        raise AssertionError(f"unexpected statement: {sql[:80]}")


@pytest.fixture(autouse=True)
def _no_write_context(monkeypatch: pytest.MonkeyPatch) -> None:
    async def _noop(session: Any) -> None:
        return None

    monkeypatch.setattr(retrieval, "attach_umcs_write_context", _noop)


def _run(session: _RecSession, owner: uuid.UUID, **kw: Any) -> retrieval.RetrievalResult:
    kw.setdefault("hnsw_owner_cutoff", CUTOFF)
    return asyncio.run(
        retrieve_memories(
            session,  # type: ignore[arg-type]
            owner=owner,
            query_embedding=VEC,
            active_space=_space(owner),
            **kw,
        )
    )


def test_large_owner_uses_forced_hnsw_and_resets_right_after() -> None:
    owner = uuid.uuid4()
    session = _RecSession(owner_rows=5000)
    result = _run(session, owner)
    assert session.log == ["count", "ef", "sort_off", "select_hnsw", "reset"]
    assert result.hnsw_forced is True
    assert len(result.items) == 10
    assert session.sort_off is False


def test_iterative_mode_sets_relaxed_order_and_non_iterative_does_not() -> None:
    # Owner decision (12 Dec 2026): hnsw.iterative_scan = relaxed_order on iterative passes only.
    owner = uuid.uuid4()
    it = _RecSession(owner_rows=5000)
    _run(it, owner)
    assert it.relaxed_sets == 1
    single = _RecSession(owner_rows=5000)
    _run(single, owner, iterative_scan=False)
    assert single.relaxed_sets == 0


def test_small_owner_stays_on_exact_plan() -> None:
    session = _RecSession(owner_rows=100)
    result = _run(session, uuid.uuid4())
    assert session.log == ["count", "ef", "select_exact"]
    assert result.hnsw_forced is False
    assert len(result.items) == 10


def test_size_check_is_bounded_and_owner_scoped() -> None:
    owner = uuid.uuid4()
    session = _RecSession(owner_rows=5000)
    _run(session, owner)
    assert session.count_params is not None
    assert session.count_params["cap"] == CUTOFF + 1
    assert session.count_params["owner"] == owner
    assert session.count_params["tenant"] == str(owner)


def test_owner_exactly_at_cutoff_is_not_large() -> None:
    session = _RecSession(owner_rows=CUTOFF)
    result = _run(session, uuid.uuid4())
    assert "sort_off" not in session.log
    assert result.hnsw_forced is False


def test_cutoff_zero_disables_routing_and_skips_the_count() -> None:
    session = _RecSession(owner_rows=50_000)
    result = _run(session, uuid.uuid4(), hnsw_owner_cutoff=0)
    assert session.log == ["ef", "select_exact"]
    assert result.hnsw_forced is False


def test_default_argument_leaves_existing_behaviour_unchanged() -> None:
    owner = uuid.uuid4()
    session = _RecSession(owner_rows=50_000)
    result = asyncio.run(
        retrieve_memories(
            session,  # type: ignore[arg-type]
            owner=owner,
            query_embedding=VEC,
            active_space=_space(owner),
        )
    )
    assert session.log == ["ef", "select_exact"]
    assert result.hnsw_forced is False


def test_reset_runs_even_when_the_query_fails() -> None:
    session = _RecSession(owner_rows=5000, fail_select=True)
    with pytest.raises(UMCSRepositoryError):
        _run(session, uuid.uuid4())
    assert session.log[-1] == "reset"
    assert session.rollbacks == 1
    assert session.sort_off is False


def test_failed_reset_inside_aborted_transaction_does_not_mask_the_error() -> None:
    session = _RecSession(owner_rows=5000, fail_select=True, fail_reset=True)
    with pytest.raises(UMCSRepositoryError, match="Retrieval query failed"):
        _run(session, uuid.uuid4())
    assert session.rollbacks == 1
    assert session.sort_off is False  # cleared by the rollback


def test_short_hnsw_answer_falls_back_to_exact() -> None:
    session = _RecSession(owner_rows=5000, hnsw_rows=3, exact_rows=20)
    result = _run(session, uuid.uuid4())
    assert session.log == [
        "count",
        "ef",
        "sort_off",
        "select_hnsw",
        "reset",
        "ef",
        "select_exact",
    ]
    assert result.hnsw_forced is False
    assert len(result.items) == 10


def test_ten_rows_from_hnsw_do_not_trigger_fallback() -> None:
    session = _RecSession(owner_rows=5000, hnsw_rows=10)
    result = _run(session, uuid.uuid4())
    assert session.log.count("select_exact") == 0
    assert result.hnsw_forced is True


def test_non_iterative_path_routes_the_same_way() -> None:
    session = _RecSession(owner_rows=5000)
    result = _run(session, uuid.uuid4(), iterative_scan=False)
    assert session.log == ["count", "ef", "sort_off", "select_hnsw", "reset"]
    assert result.hnsw_forced is True


def test_filters_are_identical_on_both_paths() -> None:
    owner = uuid.uuid4()
    flt = RetrievalFilters(category="work", retention_class="LONG_TERM")
    big = _RecSession(owner_rows=5000)
    small = _RecSession(owner_rows=100)
    _run(big, owner, mode="filtered", filters=flt)
    _run(small, owner, mode="filtered", filters=flt)
    big_sql, big_params = big.selects[0]
    small_sql, small_params = small.selects[0]
    assert big_sql == small_sql
    assert "m.category = :flt_category" in big_sql
    assert big_params == small_params


def test_exact_mode_never_counts_or_touches_planner_settings(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def exact(session: Any, **kw: Any) -> list[dict[str, Any]]:
        return [{"memory_id": "x", "content_sha256": "h", "similarity": 1.0}]

    monkeypatch.setattr(retrieval, "_run_exact_match", exact)
    owner = uuid.uuid4()
    session = _RecSession(owner_rows=50_000)
    result = asyncio.run(
        retrieve_memories(
            session,  # type: ignore[arg-type]
            owner=owner,
            query_embedding=None,
            active_space=_space(owner),
            mode="exact",
            query_text="hello",
            hnsw_owner_cutoff=CUTOFF,
        )
    )
    assert session.log == []
    assert result.hnsw_forced is False


@pytest.mark.parametrize("bad", [-1, 1, 9, 1_000_001])
def test_invalid_cutoff_rejected(bad: int) -> None:
    with pytest.raises(ValueError, match="hnsw_owner_cutoff"):
        _run(_RecSession(owner_rows=1), uuid.uuid4(), hnsw_owner_cutoff=bad)


def test_cutoff_setting_default_and_bounds() -> None:
    field = Settings.model_fields["umcs_retrieval_hnsw_owner_cutoff"]
    assert field.default == 1000
