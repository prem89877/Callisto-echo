"""Prompt 9 — database-bound recovery adapters (SQLite, same fixture style as Prompt 8).

Each repository call gets its own session because ``attach_user_context`` must run before a
session is first used. PostgreSQL/RLS behaviour is covered by the existing Postgres suites and
needs deployment-level verification.
"""

from __future__ import annotations

import uuid
from typing import Any

import pytest
import pytest_asyncio
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError, OperationalError
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.db import models  # noqa: F401
from app.db.base import Base
from app.db.models.user_data import MemoryRecord
from app.umcs.recovery_adapters import (
    DbMemoryVerifyPort,
    UMCSDbContextPort,
    build_save_request,
    make_memory_save_coordinator,
    map_save_exception,
)
from app.umcs.repository import (
    UMCSConcurrencyError,
    UMCSConflictError,
    UMCSOwnershipError,
    UMCSQuotaExceededError,
    UMCSRepositoryError,
    create_memory,
)
from app.umcs.save_recovery import (
    FAILURE_MESSAGE,
    PersistedRef,
    RetryPolicy,
    SaveState,
)
from app.umcs.schemas import MemoryCreate
from app.umcs.secret_guard import AuthenticationSecretRejected
from app.umcs.task_recovery import (
    ContextRecoveryStatus,
    ExternalVerdict,
    ExternalVerification,
    MemoryRetrievalError,
    StepRecord,
    StepState,
    WORECheckpoint,
    WORERunRef,
    recover_task_context,
)


@pytest_asyncio.fixture
async def db():
    pytest.importorskip("aiosqlite")
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as connection:
        await connection.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(engine, expire_on_commit=False)
    try:
        yield factory
    finally:
        await engine.dispose()


async def _no_sleep(_seconds: float) -> None:
    return None


async def _count(db, owner: uuid.UUID) -> int:
    async with db() as session:
        return int(
            await session.scalar(
                select(func.count()).select_from(MemoryRecord).where(MemoryRecord.user_id == owner)
            )
            or 0
        )


async def _seed(db, owner: uuid.UUID, content: str, memory_type: str = "FACT", **kw: Any) -> str:
    async with db() as session:
        record = await create_memory(
            session,
            owner_user_id=owner,
            payload=MemoryCreate(memory_type=memory_type, content=content, **kw),
        )
        return str(record.memory_id)


def _operational_error() -> OperationalError:
    return OperationalError("SELECT 1", {}, Exception("connection refused"))


# --- error classification
# --------------------------------------------------------------------------
def test_repository_and_database_errors_map_to_safe_classified_codes() -> None:
    cases = [
        (UMCSOwnershipError("x"), "ownership_required", False),
        (UMCSQuotaExceededError(), "storage_limit", False),
        (UMCSConcurrencyError(), "concurrent_write", True),
        (UMCSConflictError("x", code="idempotency_key_reuse"), "idempotency_key_reuse", False),
        (UMCSConflictError("x", code="other"), "unique_violation", True),
        (IntegrityError("INSERT", {}, Exception("unique")), "unique_violation", True),
        (_operational_error(), "db_unavailable", True),
        (UMCSRepositoryError("x"), "transaction_failed", True),
        (AuthenticationSecretRejected("x"), "secret_rejected", False),
        (ValueError("bad"), "invalid_data", False),
    ]
    for exc, code, retryable in cases:
        mapped = map_save_exception(exc)
        assert (mapped.code, mapped.retryable) == (code, retryable), type(exc).__name__


def test_save_request_gets_a_stable_idempotency_key() -> None:
    owner = uuid.uuid4()
    first = build_save_request(owner, MemoryCreate(memory_type="FACT", content="Lives in Pune"))
    again = build_save_request(owner, MemoryCreate(memory_type="FACT", content="Lives in Pune"))
    other = build_save_request(
        uuid.uuid4(), MemoryCreate(memory_type="FACT", content="Lives in Pune")
    )
    assert first.idempotency_key == again.idempotency_key != other.idempotency_key
    assert first.payload.idempotency_key == first.idempotency_key
    caller_key = build_save_request(
        owner, MemoryCreate(memory_type="FACT", content="x", idempotency_key="mine-1")
    )
    assert caller_key.idempotency_key == "mine-1"


# --- save with real repository
# -----------------------------------------------------------------------
@pytest.mark.asyncio
async def test_save_is_verified_against_the_database(db) -> None:
    owner = uuid.uuid4()
    coord = make_memory_save_coordinator(db, max_memories=100)
    outcome = await coord.save(
        build_save_request(owner, MemoryCreate(memory_type="FACT", content="Likes tea"))
    )
    assert outcome.ok and outcome.state is SaveState.SAVED and outcome.memory_id
    assert await _count(db, owner) == 1


@pytest.mark.asyncio
async def test_idempotent_retry_never_creates_a_second_memory(db) -> None:
    owner = uuid.uuid4()
    request = build_save_request(owner, MemoryCreate(memory_type="FACT", content="Likes tea"))
    first = await make_memory_save_coordinator(db, max_memories=100).save(request)
    # A brand-new coordinator has no tracker memory: only the repository replay guard remains.
    second = await make_memory_save_coordinator(db, max_memories=100).save(request)
    assert first.ok and second.ok and first.memory_id == second.memory_id
    assert await _count(db, owner) == 1


@pytest.mark.asyncio
async def test_database_connection_failure_is_retried_then_succeeds(db) -> None:
    owner = uuid.uuid4()
    failures = {"left": 2}

    def flaky_factory():
        if failures["left"] > 0:
            failures["left"] -= 1
            raise _operational_error()
        return db()

    coord = make_memory_save_coordinator(
        flaky_factory, max_memories=100, sleep=_no_sleep, policy=RetryPolicy(max_attempts=4)
    )
    outcome = await coord.save(
        build_save_request(owner, MemoryCreate(memory_type="FACT", content="Likes tea"))
    )
    assert outcome.ok and outcome.attempts == 3
    assert await _count(db, owner) == 1


@pytest.mark.asyncio
async def test_database_down_reports_failure_and_keeps_the_memory_for_retry(db) -> None:
    owner = uuid.uuid4()

    def dead_factory():
        raise _operational_error()

    coord = make_memory_save_coordinator(
        dead_factory, max_memories=100, sleep=_no_sleep, policy=RetryPolicy(max_attempts=2)
    )
    outcome = await coord.save(
        build_save_request(owner, MemoryCreate(memory_type="FACT", content="Likes tea"))
    )
    assert outcome.ok is False and outcome.message == FAILURE_MESSAGE
    assert outcome.failure_code == "db_unavailable" and outcome.preserved is True
    assert len(coord.buffer) == 1


@pytest.mark.asyncio
async def test_authentication_secret_is_rejected_permanently_and_not_stored(db) -> None:
    owner = uuid.uuid4()
    coord = make_memory_save_coordinator(db, max_memories=100, sleep=_no_sleep)
    outcome = await coord.save(
        build_save_request(
            owner, MemoryCreate(memory_type="FACT", content="my website password: hunter22x")
        )
    )
    assert outcome.ok is False and outcome.failure_code == "secret_rejected"
    assert outcome.state is SaveState.FAILED_PERMANENT and outcome.attempts == 1
    assert await _count(db, owner) == 0 and len(coord.buffer) == 0


@pytest.mark.asyncio
async def test_storage_limit_is_a_permanent_reported_failure(db) -> None:
    owner = uuid.uuid4()
    await _seed(db, owner, "first")
    coord = make_memory_save_coordinator(db, max_memories=1, sleep=_no_sleep)
    outcome = await coord.save(
        build_save_request(owner, MemoryCreate(memory_type="FACT", content="second"))
    )
    assert outcome.ok is False and outcome.failure_code == "storage_limit"
    assert await _count(db, owner) == 1


@pytest.mark.asyncio
async def test_verification_fails_closed_for_missing_or_mismatched_rows(db) -> None:
    owner = uuid.uuid4()
    memory_id = await _seed(db, owner, "Likes tea")
    request = build_save_request(owner, MemoryCreate(memory_type="FACT", content="Likes tea"))
    verify = DbMemoryVerifyPort(db)
    assert await verify.verify(request, PersistedRef(memory_id, str(owner), request.content_sha256))
    assert not await verify.verify(
        request, PersistedRef(str(uuid.uuid4()), str(owner), request.content_sha256)
    )
    assert not await verify.verify(request, PersistedRef("not-a-uuid", str(owner), "x"))
    other_hash = build_save_request(owner, MemoryCreate(memory_type="FACT", content="other"))
    assert not await verify.verify(
        other_hash, PersistedRef(memory_id, str(owner), other_hash.content_sha256)
    )
    stranger = build_save_request(
        uuid.uuid4(), MemoryCreate(memory_type="FACT", content="Likes tea")
    )
    assert not await verify.verify(
        stranger, PersistedRef(memory_id, stranger.owner_user_id, stranger.content_sha256)
    )


# --- context loader
# -----------------------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_context_port_returns_task_memory_preferences_and_reports_missing_refs(db) -> None:
    owner = uuid.uuid4()
    task_memory = await _seed(db, owner, "Flight is on 3 Feb", task_ref="task-1")
    await _seed(db, owner, "Prefers aisle seats", "PREFERENCE")
    unrelated = await _seed(db, owner, "Unrelated fact about gardening")
    ghost = str(uuid.uuid4())
    ctx = await UMCSDbContextPort(db).load_context(
        owner_user_id=str(owner),
        user_task_id="task-1",
        run_id=None,
        conversation_ref="conv-1",
        memory_refs=[unrelated, ghost, "not-a-uuid"],
    )
    contents = {m["content"] for m in ctx.memories}
    assert {"Flight is on 3 Feb", "Unrelated fact about gardening"} <= contents  # ref'd by WORE
    assert {m["content"] for m in ctx.preferences} == {"Prefers aisle seats"}
    assert {m["memory_id"] for m in ctx.memories} >= {task_memory, unrelated}
    assert set(ctx.missing_memory_ids) == {ghost, "not-a-uuid"}
    assert all("vault_record_id" not in m and "sensitivity" not in m for m in ctx.memories)


@pytest.mark.asyncio
async def test_context_port_does_not_leak_other_owners_memory(db) -> None:
    owner, stranger = uuid.uuid4(), uuid.uuid4()
    theirs = await _seed(db, stranger, "Stranger secret plan", task_ref="task-1")
    ctx = await UMCSDbContextPort(db).load_context(
        owner_user_id=str(owner),
        user_task_id="task-1",
        run_id=None,
        conversation_ref="conv-1",
        memory_refs=[theirs],
    )
    assert ctx.memories == () and ctx.missing_memory_ids == (theirs,)


@pytest.mark.asyncio
async def test_context_port_database_failure_is_a_retrieval_error() -> None:
    def dead_factory():
        raise _operational_error()

    with pytest.raises(MemoryRetrievalError):
        await UMCSDbContextPort(dead_factory).load_context(
            owner_user_id=str(uuid.uuid4()),
            user_task_id="task-1",
            run_id=None,
            conversation_ref="conv-1",
            memory_refs=[],
        )


# --- end to end: fake TOME/WORE + real UMCS context
# --------------------------------------------------------------
class _Tome:
    async def get_user_task(self, *, owner_user_id: str, user_task_id: str):
        return {"title": "Book flights"}


class _Wore:
    def __init__(self, checkpoint: WORECheckpoint):
        self.checkpoint = checkpoint

    async def get_run_for_task(self, *, owner_user_id: str, user_task_id: str):
        return WORERunRef("run-1", "RUNNING")

    async def get_latest_checkpoint(self, *, owner_user_id: str, run_id: str):
        return self.checkpoint

    async def verify_external_step(self, *, owner_user_id: str, run_id: str, step: StepRecord):
        return ExternalVerification(ExternalVerdict.UNKNOWN)


@pytest.mark.asyncio
async def test_recovery_end_to_end_with_real_umcs_context_and_missing_memory(db) -> None:
    owner = uuid.uuid4()
    await _seed(db, owner, "Flight is on 3 Feb", task_ref="task-1")
    ghost = str(uuid.uuid4())
    checkpoint = WORECheckpoint(
        run_id="run-1",
        checkpoint_id="cp-1",
        execution_status="RUNNING",
        steps=(
            StepRecord("s1", StepState.COMPLETED, externally_verified=True),
            StepRecord("s2", StepState.PENDING),
        ),
        memory_refs=(ghost,),
    )
    result = await recover_task_context(
        owner_user_id=str(owner),
        user_task_id="task-1",
        conversation_ref="conv-1",
        tome=_Tome(),
        wore=_Wore(checkpoint),
        umcs=UMCSDbContextPort(db),
    )
    assert result.status is ContextRecoveryStatus.DEGRADED  # ghost memory ref is missing
    assert result.degraded_notes == ("memory_missing",)
    assert result.resume_candidate_step_id == "s2"
    assert [m["content"] for m in result.working_context["memories"]] == ["Flight is on 3 Feb"]


# --- routes ---------------------------------------------------------------------------------------
# --------------------
def test_prompt9_routes_are_registered_and_do_not_shadow_existing_ones() -> None:
    from app.api.v1.endpoints.umcs import router

    routes = {(r.path, tuple(sorted(r.methods or ()))) for r in router.routes}
    assert ("/umcs/memories/save", ("POST",)) in routes
    assert ("/umcs/memories/save-status/{idempotency_key}", ("GET",)) in routes
    assert ("/umcs/tasks/{user_task_id}/recover", ("POST",)) in routes
    assert ("/umcs/memories", ("POST",)) in routes
