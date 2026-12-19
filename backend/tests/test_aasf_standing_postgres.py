"""Standing approvals on real PostgreSQL: scope match, expiry, revocation, max_uses races.

Skipped unless TEST_POSTGRES_URL points at a THROW-AWAY PostgreSQL database. Local PostgreSQL
only (sessions run as ``authenticated`` under RLS); this is not a staging or provider result.
"""

import asyncio
import os
import uuid

import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.aasf.approval_store import DatabaseApprovalProvider, create_standing, revoke_standing
from app.db.rls import attach_user_context
from tests import test_rls_postgres as _rls
from tests.test_rls_postgres import USER_A, USER_B

factory = _rls.factory  # reuse the migrated-PostgreSQL fixture

pytestmark = pytest.mark.skipif(
    not os.environ.get("TEST_POSTGRES_URL"),
    reason="TEST_POSTGRES_URL not set (needs real PostgreSQL)",
)

TARGET = "shop.example.com"
PARAMS = {"account": "acct-1", "amount": 400, "currency": "INR"}
SCOPE = {
    "actions": ["temporary_hold"],
    "target": TARGET,
    "account": "acct-1",
    "max_amount": 500,
    "currency": "INR",
    "max_uses": 3,
}


def _session(factory: async_sessionmaker[AsyncSession], user: uuid.UUID) -> AsyncSession:
    session = factory()
    assert attach_user_context(session, user)
    return session


async def _evidence(
    factory: async_sessionmaker[AsyncSession],
    user: uuid.UUID,
    *,
    action: str = "temporary_hold",
    target: str = TARGET,
    parameters: dict | None = None,
):
    async with _session(factory, user) as session:
        provider = DatabaseApprovalProvider(session, None)
        return await provider.approval_for(
            user_id=str(user),
            run_id="run-1",
            step_id="step-1",
            action=action,
            target=target,
            parameters=PARAMS if parameters is None else parameters,
        )


def test_standing_exact_scope_matches_and_every_mismatch_is_rejected(
    factory: async_sessionmaker[AsyncSession],
) -> None:
    async def body() -> None:
        async with _session(factory, USER_A) as session:
            await create_standing(session, user_id=USER_A, ttl_seconds=3600, **SCOPE)
        assert (await _evidence(factory, USER_A)).standing_approval is True
        mismatches = {
            "account": {"parameters": {**PARAMS, "account": "acct-2"}},
            "amount over cap": {"parameters": {**PARAMS, "amount": 501}},
            "amount not a number": {"parameters": {**PARAMS, "amount": "1"}},
            "currency": {"parameters": {**PARAMS, "currency": "USD"}},
            "missing amount": {"parameters": {"account": "acct-1", "currency": "INR"}},
            "target": {"target": "other.example.com"},
            "action": {"action": "cart_build"},
            "high-risk action": {"action": "payment_execution"},
        }
        for label, change in mismatches.items():
            evidence = await _evidence(factory, USER_A, **change)
            assert evidence.standing_approval is False, label
        # User B cannot use or even see user A's rule (RLS), even with identical parameters.
        assert (await _evidence(factory, USER_B)).standing_approval is False

    asyncio.run(body())


def test_standing_expired_and_revoked_rules_give_no_evidence_and_cannot_be_consumed(
    factory: async_sessionmaker[AsyncSession],
) -> None:
    async def body() -> None:
        async with _session(factory, USER_A) as session:
            expired = await create_standing(session, user_id=USER_A, ttl_seconds=-5, **SCOPE)
            expired_id = expired.id
        assert (await _evidence(factory, USER_A)).standing_approval is False
        async with _session(factory, USER_A) as session:
            provider = DatabaseApprovalProvider(session, None)
            assert (
                await provider.consume(user_id=str(USER_A), approval_id=f"standing:{expired_id}")
                is False
            )

        async with _session(factory, USER_A) as session:
            live = await create_standing(session, user_id=USER_A, ttl_seconds=3600, **SCOPE)
            live_id = live.id
        assert (await _evidence(factory, USER_A)).standing_approval is True
        async with _session(factory, USER_A) as session:
            assert await revoke_standing(session, user_id=USER_A, standing_id=live_id) is True
        async with _session(factory, USER_A) as session:
            assert await revoke_standing(session, user_id=USER_A, standing_id=live_id) is False
        assert (await _evidence(factory, USER_A)).standing_approval is False
        async with _session(factory, USER_A) as session:
            provider = DatabaseApprovalProvider(session, None)
            assert (
                await provider.consume(user_id=str(USER_A), approval_id=f"standing:{live_id}")
                is False
            )
        # User B cannot revoke or consume user A's rule.
        async with _session(factory, USER_A) as session:
            other = await create_standing(session, user_id=USER_A, ttl_seconds=3600, **SCOPE)
            other_id = other.id
        async with _session(factory, USER_B) as session:
            assert await revoke_standing(session, user_id=USER_B, standing_id=other_id) is False
        async with _session(factory, USER_B) as session:
            provider = DatabaseApprovalProvider(session, None)
            assert (
                await provider.consume(user_id=str(USER_B), approval_id=f"standing:{other_id}")
                is False
            )

    asyncio.run(body())


def test_standing_max_uses_has_exactly_max_winners_under_ten_parallel_sessions(
    factory: async_sessionmaker[AsyncSession],
) -> None:
    async def body() -> None:
        async with _session(factory, USER_A) as session:
            rule = await create_standing(session, user_id=USER_A, ttl_seconds=3600, **SCOPE)
            rule_id = rule.id

        async def attempt() -> bool:
            async with _session(factory, USER_A) as session:
                provider = DatabaseApprovalProvider(session, None)
                return await provider.consume(
                    user_id=str(USER_A), approval_id=f"standing:{rule_id}"
                )

        results = await asyncio.gather(*(attempt() for _ in range(10)))
        assert sum(results) == 3
        async with _session(factory, USER_A) as session:
            used = (
                await session.execute(
                    text("SELECT used_count FROM aasf_standing_approvals WHERE id = :i"),
                    {"i": rule_id},
                )
            ).scalar_one()
        assert used == 3
        assert (await _evidence(factory, USER_A)).standing_approval is False  # exhausted

    asyncio.run(body())
