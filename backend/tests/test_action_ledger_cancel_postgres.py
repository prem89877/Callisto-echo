"""Ledger cancel / partial-execution rules on real PostgreSQL (sessions run as ``authenticated``).

Skipped unless TEST_POSTGRES_URL points at a THROW-AWAY PostgreSQL database. Local PostgreSQL
only; ledger and store level, not the full gateway and not a real provider.

There is no CANCELLED state: a user cancel before the send is ``INTENDED -> FAILED``. A ``FAILED``
row leaves the unique index (``state <> 'FAILED'``), so the same action can be recorded again, but
only through a new ledger row and so a new approval. ``INTENDED``, ``SENT``, ``UNKNOWN`` and
``CONFIRMED`` rows block every re-record.
"""

import asyncio
import os
import uuid

import pytest
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.db.rls import attach_user_context
from app.ledger.core import ActionLedger, DuplicateAction, Outcome, build_record
from app.ledger.store import DatabaseLedgerStore
from tests import test_rls_postgres as _rls
from tests.test_rls_postgres import USER_A, USER_B

factory = _rls.factory  # reuse the migrated-PostgreSQL fixture

pytestmark = pytest.mark.skipif(
    not os.environ.get("TEST_POSTGRES_URL"),
    reason="TEST_POSTGRES_URL not set (needs real PostgreSQL)",
)

PARALLEL = 10


class Verify:
    def __init__(self, state: str) -> None:
        self.state = state

    async def verify(self, record: dict) -> Outcome:
        return Outcome(self.state, "ref-1")


def _record(user: uuid.UUID, key: str) -> dict:
    return build_record(
        user_id=str(user),
        run_id="run-1",
        step_id="step-1",
        action="final_booking",
        target="https://shop.example.com/order",
        parameters={"amount": 1},
        parameter_hash=f"hash-{key}",
        approval_ref="approval-1",
        intent="book",
    )


def _ledger(
    maker: async_sessionmaker[AsyncSession], user: uuid.UUID, verifier: str = "CONFIRMED"
) -> tuple[ActionLedger, AsyncSession]:
    session = maker()
    assert attach_user_context(session, user)
    return ActionLedger(DatabaseLedgerStore(session), Verify(verifier)), session


async def _create(maker: async_sessionmaker[AsyncSession], user: uuid.UUID, key: str) -> str:
    ledger, session = _ledger(maker, user)
    async with session:
        return await ledger.record(_record(user, key))


async def _state(maker: async_sessionmaker[AsyncSession], user: uuid.UUID, action_id: str) -> str:
    ledger, session = _ledger(maker, user)
    async with session:
        row = await ledger.store.get(str(user), action_id)
        assert row is not None
        return str(row["state"])


async def _try_move(
    maker: async_sessionmaker[AsyncSession], user: uuid.UUID, action_id: str, old: str, new: str
) -> bool:
    ledger, session = _ledger(maker, user)
    async with session:
        try:
            await ledger.move(str(user), action_id, old, new)
        except PermissionError:
            return False
        return True


async def _try_record(maker: async_sessionmaker[AsyncSession], user: uuid.UUID, key: str) -> bool:
    try:
        await _create(maker, user, key)
    except DuplicateAction:
        return False
    return True


def test_cancel_and_send_race_has_exactly_one_winner(
    factory: async_sessionmaker[AsyncSession],
) -> None:
    async def body() -> None:
        outcomes = set()
        for round_no in range(6):
            action_id = await _create(factory, USER_A, f"race-{round_no}")
            moves = [("SENT" if i % 2 == 0 else "FAILED") for i in range(PARALLEL)]
            results = await asyncio.gather(
                *(_try_move(factory, USER_A, action_id, "INTENDED", new) for new in moves)
            )
            winners = [new for new, won in zip(moves, results, strict=True) if won]
            assert len(winners) == 1, (round_no, winners)
            final = await _state(factory, USER_A, action_id)
            assert final == winners[0]
            outcomes.add(final)
            if final == "FAILED":  # cancel won: nothing may send afterwards
                assert not await _try_move(factory, USER_A, action_id, "INTENDED", "SENT")
                assert not await _try_move(factory, USER_A, action_id, "FAILED", "SENT")
            else:  # send won: a late cancel on the old state is refused
                assert not await _try_move(factory, USER_A, action_id, "INTENDED", "FAILED")
        assert outcomes  # at least one round decided

    asyncio.run(body())


def test_cancelled_row_cannot_be_resurrected_and_confirmed_cannot_be_cancelled(
    factory: async_sessionmaker[AsyncSession],
) -> None:
    async def body() -> None:
        cancelled = await _create(factory, USER_A, "cancelled")
        assert await _try_move(factory, USER_A, cancelled, "INTENDED", "FAILED")
        for new in ("SENT", "CONFIRMED", "UNKNOWN", "INTENDED"):
            assert not await _try_move(factory, USER_A, cancelled, "FAILED", new), new
        assert await _state(factory, USER_A, cancelled) == "FAILED"

        done = await _create(factory, USER_A, "done")
        assert await _try_move(factory, USER_A, done, "INTENDED", "SENT")
        assert await _try_move(factory, USER_A, done, "SENT", "CONFIRMED")
        for new in ("FAILED", "SENT", "UNKNOWN"):
            assert not await _try_move(factory, USER_A, done, "CONFIRMED", new), new
        assert await _state(factory, USER_A, done) == "CONFIRMED"

    asyncio.run(body())


def test_partial_execution_blocks_every_retry_until_the_provider_says_failed(
    factory: async_sessionmaker[AsyncSession],
) -> None:
    async def body() -> None:
        # Crash right after INTENDED: 10 parallel blind retries are all refused.
        await _create(factory, USER_A, "crash-intended")
        retries = await asyncio.gather(
            *(_try_record(factory, USER_A, "crash-intended") for _ in range(PARALLEL))
        )
        assert not any(retries)

        # SENT, provider cannot say (UNKNOWN): still blocked, reconcile never resends.
        sent = await _create(factory, USER_A, "unknown")
        assert await _try_move(factory, USER_A, sent, "INTENDED", "SENT")
        ledger, session = _ledger(factory, USER_A, "TIMEOUT-LIKE")
        async with session:
            assert await ledger.reconcile(str(USER_A), sent) == "UNKNOWN"
        assert await _state(factory, USER_A, sent) == "UNKNOWN"
        assert not await _try_record(factory, USER_A, "unknown")

        # Provider confirms: the action stays recorded, a re-record is still refused.
        ledger, session = _ledger(factory, USER_A, "CONFIRMED")
        async with session:
            assert await ledger.reconcile(str(USER_A), sent) == "CONFIRMED"
        assert not await _try_record(factory, USER_A, "unknown")

        # Only a provider-verified FAILED frees the slot, and it needs a brand-new row.
        failed = await _create(factory, USER_A, "failed")
        assert await _try_move(factory, USER_A, failed, "INTENDED", "SENT")
        ledger, session = _ledger(factory, USER_A, "FAILED")
        async with session:
            assert await ledger.reconcile(str(USER_A), failed) == "FAILED"
        assert await _try_record(factory, USER_A, "failed")
        assert await _state(factory, USER_A, failed) == "FAILED"

    asyncio.run(body())


def test_other_user_cannot_cancel_or_move_an_action(
    factory: async_sessionmaker[AsyncSession],
) -> None:
    async def body() -> None:
        action_id = await _create(factory, USER_A, "owned")
        for new in ("FAILED", "SENT"):
            assert not await _try_move(factory, USER_B, action_id, "INTENDED", new)
        ledger, session = _ledger(factory, USER_B)
        async with session:
            assert await ledger.store.get(str(USER_B), action_id) is None
        assert await _state(factory, USER_A, action_id) == "INTENDED"

    asyncio.run(body())
