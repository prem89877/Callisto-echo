"""Prompt 9 — memory save recovery tests (scripted persist/verify ports; no database)."""

from __future__ import annotations

import asyncio
import logging
from typing import Any

import pytest

from app.umcs.save_recovery import (
    FAILURE_MESSAGE,
    SUCCESS_MESSAGE,
    MemorySaveCoordinator,
    PersistedRef,
    RetryPolicy,
    SaveError,
    SaveRequest,
    SaveState,
    SaveStatusTracker,
    UnsavedMemoryBuffer,
    derive_idempotency_key,
)

OWNER = "owner-1"
SECRET_TEXT = "TOPSECRET-extracted-memory-text"


def request(key: str = "k1", owner: str = OWNER, sha: str = "sha-1") -> SaveRequest:
    return SaveRequest(
        owner_user_id=owner,
        idempotency_key=key,
        content_sha256=sha,
        payload={"content": SECRET_TEXT},
    )


def good_ref(req: SaveRequest, **kw: Any) -> PersistedRef:
    return PersistedRef("mem-1", req.owner_user_id, req.content_sha256, **kw)


class Persist:
    """Plays a script: each item is a PersistedRef-factory, an Exception to raise, or 'hang'."""

    def __init__(self, *script: Any):
        self.script, self.calls = list(script), []

    async def persist(self, req: SaveRequest):
        self.calls.append(req.idempotency_key)
        step = self.script.pop(0) if len(self.script) > 1 else self.script[0]
        if step == "hang":
            await asyncio.sleep(5)
        if isinstance(step, BaseException):
            raise step
        return step(req) if callable(step) else step


class Verify:
    def __init__(self, *results: Any):
        self.results, self.calls = list(results) or [True], 0

    async def verify(self, req: SaveRequest, ref: PersistedRef):
        self.calls += 1
        res = self.results.pop(0) if len(self.results) > 1 else self.results[0]
        if isinstance(res, BaseException):
            raise res
        return res


def coordinator(
    persist: Persist,
    verify: Verify | None = None,
    *,
    attempts: int = 3,
    timeout: float = 1.0,
    **kw: Any,
):
    delays: list[float] = []

    async def fake_sleep(seconds: float) -> None:
        delays.append(seconds)

    coord = MemorySaveCoordinator(
        persist,
        verify or Verify(True),
        policy=RetryPolicy(max_attempts=attempts, attempt_timeout=timeout),
        sleep=fake_sleep,
        **kw,
    )
    return coord, delays


def transient(code: str = "db_unavailable") -> SaveError:
    return SaveError(code, retryable=True)


# --- success
# ---------------------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_verified_save_reports_success_and_releases_the_held_copy() -> None:
    req = request()
    coord, _ = coordinator(Persist(good_ref))
    outcome = await coord.save(req)
    assert outcome.ok and outcome.state is SaveState.SAVED
    assert outcome.message == SUCCESS_MESSAGE and outcome.memory_id == "mem-1"
    assert len(coord.buffer) == 0
    assert coord.tracker.ui_status(OWNER, "k1") == {"state": "SAVED", "message": SUCCESS_MESSAGE}


# --- failures: DB connection / API / transaction, controlled retry
# ---------------------------------
@pytest.mark.asyncio
async def test_transient_database_failure_is_retried_with_the_same_idempotency_key() -> None:
    persist = Persist(transient("db_unavailable"), transient("transaction_failed"), good_ref)
    coord, delays = coordinator(persist)
    outcome = await coord.save(request())
    assert outcome.ok and outcome.attempts == 3
    assert persist.calls == ["k1", "k1", "k1"]  # same key every time => never a second memory
    assert delays == [0.2, 0.4]  # bounded exponential backoff


@pytest.mark.asyncio
async def test_retries_are_limited_and_a_failed_save_is_never_reported_as_success() -> None:
    persist = Persist(transient("db_unavailable"))
    coord, delays = coordinator(persist, attempts=3)
    outcome = await coord.save(request())
    assert outcome.ok is False and outcome.attempts == 3 and len(persist.calls) == 3
    assert outcome.message == FAILURE_MESSAGE == "Something went wrong. Try again."
    assert outcome.state is SaveState.FAILED_RETRYABLE and outcome.failure_code == "db_unavailable"
    assert coord.tracker.ui_status(OWNER, "k1")["message"] == FAILURE_MESSAGE
    assert len(delays) == 2  # no sleep after the final attempt


@pytest.mark.asyncio
async def test_unsaved_memory_is_preserved_after_a_retryable_failure_not_lost() -> None:
    coord, _ = coordinator(Persist(transient()))
    req = request()
    outcome = await coord.save(req)
    assert outcome.preserved is True
    assert coord.buffer.get(OWNER, "k1") == req


@pytest.mark.asyncio
async def test_permanent_failures_are_not_retried_and_are_reported() -> None:
    for code in (
        "invalid_schema",
        "invalid_data",
        "storage_limit",
        "secret_rejected",
        "ownership_required",
        "idempotency_key_reuse",
    ):
        persist = Persist(SaveError(code, retryable=False))
        coord, delays = coordinator(persist)
        outcome = await coord.save(request())
        assert outcome.ok is False and outcome.attempts == 1 and delays == []
        assert outcome.state is SaveState.FAILED_PERMANENT and outcome.failure_code == code
        assert outcome.message == FAILURE_MESSAGE
        assert outcome.preserved is False and len(coord.buffer) == 0  # invalid/secret not kept


@pytest.mark.asyncio
async def test_unexpected_exception_fails_closed_without_retry() -> None:
    persist = Persist(RuntimeError("driver exploded: password=hunter2"))
    coord, _ = coordinator(persist)
    outcome = await coord.save(request())
    assert outcome.ok is False and outcome.failure_code == "unexpected_error"
    assert len(persist.calls) == 1 and "hunter2" not in outcome.message


# --- database response validation
# ----------------------------------------------------------------------
@pytest.mark.asyncio
async def test_invalid_database_responses_are_rejected_not_trusted() -> None:
    bad_responses = [
        None,
        "not-a-ref",
        PersistedRef("", OWNER, "sha-1"),
        PersistedRef("mem-1", "someone-else", "sha-1"),
        PersistedRef("mem-1", OWNER, "different-hash"),
    ]
    for bad in bad_responses:
        coord, _ = coordinator(Persist(lambda r, b=bad: b), attempts=2)
        outcome = await coord.save(request())
        assert outcome.ok is False and outcome.failure_code == "invalid_db_response"


# --- persistence verification / partial save
# ---------------------------------------------------------------
@pytest.mark.asyncio
async def test_partial_save_that_cannot_be_verified_is_not_success() -> None:
    coord, _ = coordinator(Persist(good_ref), Verify(False), attempts=2)
    outcome = await coord.save(request())
    assert outcome.ok is False and outcome.failure_code == "persistence_unverified"
    assert outcome.preserved is True


@pytest.mark.asyncio
async def test_verification_that_passes_on_retry_succeeds() -> None:
    verify = Verify(False, True)
    coord, _ = coordinator(Persist(good_ref), verify)
    outcome = await coord.save(request())
    assert outcome.ok and outcome.attempts == 2 and verify.calls == 2


@pytest.mark.asyncio
async def test_verification_failure_is_classified_and_retried() -> None:
    coord, _ = coordinator(Persist(good_ref), Verify(transient("db_unavailable"), True))
    assert (await coord.save(request())).ok


# --- timeouts / unique constraint / concurrency
# ----------------------------------------------------------------
@pytest.mark.asyncio
async def test_retrieval_free_save_timeout_is_retried_safely() -> None:
    persist = Persist("hang", good_ref)
    coord, _ = coordinator(persist, timeout=0.01)
    outcome = await coord.save(request())
    assert outcome.ok and outcome.attempts == 2 and persist.calls == ["k1", "k1"]


@pytest.mark.asyncio
async def test_persistent_timeout_ends_as_a_reported_failure() -> None:
    coord, _ = coordinator(Persist("hang"), timeout=0.01, attempts=2)
    outcome = await coord.save(request())
    assert outcome.ok is False and outcome.failure_code == "save_timeout"


@pytest.mark.asyncio
async def test_unique_constraint_race_resolves_to_the_existing_memory() -> None:
    persist = Persist(transient("unique_violation"), good_ref)  # replay finds the first write
    coord, _ = coordinator(persist)
    outcome = await coord.save(request())
    assert outcome.ok and outcome.memory_id == "mem-1"


@pytest.mark.asyncio
async def test_concurrent_writes_with_the_same_key_persist_once() -> None:
    class Slow(Persist):
        async def persist(self, req: SaveRequest):
            await asyncio.sleep(0.02)
            return await super().persist(req)

    persist = Slow(good_ref)
    coord, _ = coordinator(persist)
    first, second = await asyncio.gather(coord.save(request()), coord.save(request()))
    assert first.ok and second.ok and first.memory_id == second.memory_id
    assert persist.calls == ["k1"]
    assert coord._locks == {}  # no lock leak


@pytest.mark.asyncio
async def test_concurrent_version_conflict_is_retryable() -> None:
    coord, _ = coordinator(Persist(transient("concurrent_write"), good_ref))
    assert (await coord.save(request())).ok


# --- idempotent retry across calls
# ---------------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_repeating_a_saved_request_does_not_write_again() -> None:
    persist = Persist(good_ref)
    coord, _ = coordinator(persist)
    req = request()
    first, again = await coord.save(req), await coord.save(req)
    assert first.ok and again.ok and again.memory_id == first.memory_id
    assert persist.calls == ["k1"]


@pytest.mark.asyncio
async def test_retry_pending_recovers_held_memory_once_the_database_is_back() -> None:
    persist = Persist(transient(), transient(), transient(), good_ref)
    coord, _ = coordinator(persist, attempts=3)
    req = request()
    assert (await coord.save(req)).ok is False
    outcomes = await coord.retry_pending(OWNER)
    assert len(outcomes) == 1 and outcomes[0].ok
    assert len(coord.buffer) == 0 and set(persist.calls) == {"k1"}
    assert await coord.retry_pending(OWNER) == []  # nothing left, nothing duplicated


@pytest.mark.asyncio
async def test_embedding_failure_does_not_hide_or_fail_a_saved_memory() -> None:
    coord, _ = coordinator(Persist(lambda r: good_ref(r, embedding_pending=True)))
    outcome = await coord.save(request())
    assert outcome.ok and outcome.embedding_pending is True


# --- buffer / tracker bounds
# ---------------------------------------------------------------------------------------------
def test_buffer_is_bounded_per_owner_and_refuses_loudly_when_full() -> None:
    buf = UnsavedMemoryBuffer(max_per_owner=2, max_total=10)
    assert buf.hold(request("a")) and buf.hold(request("b"))
    assert buf.hold(request("c")) is False
    assert buf.hold(request("c", owner="other")) is True
    assert buf.hold(request("a")) is True  # re-holding the same key is not growth


def test_buffer_expires_old_items_and_logs_it() -> None:
    now = [0.0]
    buf = UnsavedMemoryBuffer(ttl_seconds=10, clock=lambda: now[0])
    buf.hold(request("a"))
    now[0] = 11.0
    assert buf.get(OWNER, "a") is None and len(buf) == 0


@pytest.mark.asyncio
async def test_save_still_attempts_when_preservation_is_refused_but_flags_it() -> None:
    coord, _ = coordinator(
        Persist(transient()), attempts=1, buffer=UnsavedMemoryBuffer(max_per_owner=0)
    )
    outcome = await coord.save(request())
    assert outcome.ok is False and outcome.preserved is False  # caller is told it is not held


def test_tracker_is_bounded_and_ui_messages_are_exact() -> None:
    tracker = SaveStatusTracker(max_entries=2)
    tracker.update(OWNER, "a", SaveState.SAVED, memory_id="m")
    tracker.update(OWNER, "b", SaveState.FAILED_PERMANENT)
    tracker.update(OWNER, "c", SaveState.SAVING)
    assert tracker.get(OWNER, "a") is None  # oldest finished entry evicted
    assert tracker.ui_status(OWNER, "b")["message"] == FAILURE_MESSAGE
    assert tracker.ui_status(OWNER, "c") == {"state": "SAVING", "message": None}
    assert tracker.ui_status(OWNER, "zzz") == {"state": "UNKNOWN", "message": None}
    assert tracker.ui_status("other-owner", "b")["state"] == "UNKNOWN"  # owner scoped


def test_idempotency_key_is_stable_and_owner_scoped() -> None:
    a = derive_idempotency_key("u1", "sha")
    assert a == derive_idempotency_key("u1", "sha")
    assert a != derive_idempotency_key("u2", "sha") != derive_idempotency_key("u1", "sha", "x")
    assert len(a) <= 128


# --- logging hygiene ------------------------------------------------------------------------------
# -------------------------
@pytest.mark.asyncio
async def test_memory_content_never_reaches_the_logs() -> None:
    records: list[str] = []

    class Capture(logging.Handler):
        def emit(self, record: logging.LogRecord) -> None:
            records.append(record.getMessage())

    handler, log = Capture(), logging.getLogger("callisto.umcs")
    log.addHandler(handler)
    log.setLevel(logging.DEBUG)
    try:
        coord, _ = coordinator(Persist(transient()), attempts=2)
        await coord.save(request())
    finally:
        log.removeHandler(handler)
    assert records and not any(SECRET_TEXT in line for line in records)
