"""CIMS review store, admin operations, 90-day expiry job and JIT grant (SQLite).

Needs SQLAlchemy + aiosqlite (CI). Not runnable in a bare sandbox.
"""

import asyncio
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.db.base import Base
from app.db.models.neia_capability_review import CapabilityReviewRow
from app.neia.capabilities import ReviewedCapabilityHandler
from app.neia.review_store import (
    DatabaseCapabilityReviewStore,
    ReviewConflictError,
    approve_review,
    create_review,
    expire_review,
    expire_stale_reviews,
    update_review,
)
from app.neia.security import NEIASecurityError

ADMIN = uuid.uuid4()
FIELDS = {
    "provider_ref": "cims:shop",
    "origin": "https://shop.test",
    "automation": "allowed",
    "route": "browser",
    "allowed_operations": ["click"],
    "human_steps": ["otp"],
}


def run_db(test):
    async def runner():
        engine = create_async_engine("sqlite+aiosqlite:///:memory:")
        async with engine.begin() as connection:
            await connection.run_sync(
                lambda c: Base.metadata.create_all(c, tables=[CapabilityReviewRow.__table__])
            )
        factory = async_sessionmaker(engine, expire_on_commit=False)
        try:
            await test(factory)
        finally:
            await engine.dispose()

    asyncio.run(runner())


def test_new_record_is_pending_and_grants_nothing():
    async def body(factory):
        async with factory() as session:
            row = await create_review(session, FIELDS)
        assert row.review_status == "pending" and row.reviewed_at is None
        assert row.reviewed_by is None
        handler = ReviewedCapabilityHandler(DatabaseCapabilityReviewStore(factory))
        assert await handler("https://shop.test", "click") is None

    run_db(body)


def test_approve_sets_reviewer_and_time_and_lookup_works_with_human_steps():
    async def body(factory):
        async with factory() as session:
            row = await create_review(session, FIELDS)
            row = await approve_review(session, row.id, reviewer=ADMIN)
        assert row.reviewed_by == ADMIN and row.reviewed_at is not None
        handler = ReviewedCapabilityHandler(DatabaseCapabilityReviewStore(factory))
        decision = await handler("https://shop.test", "click")
        assert decision is not None and decision["humanSteps"] == ["otp"]

    run_db(body)


def test_edit_voids_review_and_unknown_fields_are_refused():
    async def body(factory):
        async with factory() as session:
            row = await create_review(session, FIELDS)
            await approve_review(session, row.id, reviewer=ADMIN)
            row = await update_review(session, row.id, {"allowed_operations": ["click", "fill"]})
            assert row.review_status == "pending" and row.reviewed_by is None
            with pytest.raises(NEIASecurityError):
                await update_review(session, row.id, {"review_status": "reviewed"})
            with pytest.raises(NEIASecurityError):
                await create_review(session, {**FIELDS, "origin": "http://shop.test/path"})

    run_db(body)


def test_second_reviewed_record_for_an_origin_conflicts():
    async def body(factory):
        async with factory() as session:
            first = await create_review(session, FIELDS)
            second = await create_review(session, {**FIELDS, "provider_ref": "cims:other"})
            first_id, second_id = first.id, second.id  # rollback expires the objects
            await approve_review(session, first_id, reviewer=ADMIN)
            with pytest.raises(ReviewConflictError):
                await approve_review(session, second_id, reviewer=ADMIN)
            await expire_review(session, first_id)
            await approve_review(session, second_id, reviewer=ADMIN)

    run_db(body)


def test_expiry_job_expires_only_old_reviews_and_lookup_denies_late_job_case():
    async def body(factory):
        async with factory() as session:
            row = await create_review(session, FIELDS)
            old = datetime.now(UTC) - timedelta(days=91)
            await approve_review(session, row.id, reviewer=ADMIN, now=old)
        # Job has not run yet: the lookup alone already denies.
        handler = ReviewedCapabilityHandler(DatabaseCapabilityReviewStore(factory))
        assert await handler("https://shop.test", "click") is None
        assert await expire_stale_reviews(factory) == 1
        assert await expire_stale_reviews(factory) == 0
        async with factory() as session:
            stored = await session.get(CapabilityReviewRow, row.id)
            assert stored.review_status == "expired" and stored.reviewed_by == ADMIN

    run_db(body)
