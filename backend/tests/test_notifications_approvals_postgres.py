"""Approvals, notification outbox, delivery feedback and consent on real local PostgreSQL.

Skipped unless TEST_POSTGRES_URL points at a THROW-AWAY PostgreSQL database. Sessions run as the
``authenticated`` role under RLS. Local PostgreSQL only: no SREM, no real push provider, no
staging. SREM feedback signature verification is a stub (SREM owns the wire format).
"""

import asyncio
import os
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select, text, update
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.aasf import notification_outbox as outbox
from app.aasf.approval_store import (
    DatabaseApprovalProvider,
    create_request,
    get_request,
    transition,
)
from app.aasf.notifications import NotificationRequest, notification_click_effect
from app.db.models.aasf import ApprovalRecord as A
from app.db.models.notification_security import (
    AASFNotificationIntent,
    NotificationDeliveryFeedback,
    SecurityAuditEvent,
    SecurityConsent,
)
from app.db.rls import attach_aasf_write_context, attach_user_context
from app.security.consent import record_consent_event
from tests import test_rls_postgres as _rls
from tests.test_rls_postgres import USER_A, USER_B

factory = _rls.factory

pytestmark = pytest.mark.skipif(
    not os.environ.get("TEST_POSTGRES_URL"),
    reason="TEST_POSTGRES_URL not set (needs real PostgreSQL)",
)

KEY = "test-signing-key-not-a-real-secret"
TARGET = "shop.example.com"
PARAMS = {"account": "acct-1", "amount": 400, "currency": "INR"}
SIX = ["ACCEPTED", "PROVIDER_ACCEPTED", "FAILED_FINAL", "SUPPRESSED", "EXPIRED", "CANCELLED"]


class _Verifier:
    def __init__(self, ok: bool) -> None:
        self.ok = ok

    async def verify(self, **_: object) -> bool:
        return self.ok


def _s(f: async_sessionmaker[AsyncSession], user: uuid.UUID) -> AsyncSession:
    session = f()
    assert attach_user_context(session, user)
    return session


async def _evidence(
    f: async_sessionmaker[AsyncSession],
    user: uuid.UUID,
    params: dict | None = None,
    step: str = "s1",
):
    async with _s(f, user) as s:
        return await DatabaseApprovalProvider(s, KEY).approval_for(
            user_id=str(user),
            run_id="r1",
            step_id=step,
            action="temporary_hold",
            target=TARGET,
            parameters=PARAMS if params is None else params,
        )


async def _new(s: AsyncSession, user: uuid.UUID, step: str, ttl: int = 3600) -> A:
    return await create_request(
        s,
        user_id=user,
        run_id="r1",
        step_id=step,
        action="temporary_hold",
        target=TARGET,
        parameters=PARAMS,
        ttl_seconds=ttl,
    )


async def _approved(
    f: async_sessionmaker[AsyncSession], user: uuid.UUID, ttl: int = 3600, step: str = "s1"
) -> uuid.UUID:
    async with _s(f, user) as s:
        row = await _new(s, user, step, ttl)
        rid = row.id
        assert await transition(s, row, new_status="APPROVED", key=KEY)
    return rid


async def _consume(f: async_sessionmaker[AsyncSession], user: uuid.UUID, approval_id: str) -> bool:
    async with _s(f, user) as s:
        return await DatabaseApprovalProvider(s, KEY).consume(
            user_id=str(user), approval_id=approval_id
        )


def _req(ntype: str = "APPROVAL_REQUIRED", ref: str = "biz-1") -> NotificationRequest:
    return NotificationRequest(
        source_architecture="AASF",
        user_reference="u",
        notification_type=ntype,
        priority_class="P0",
        safe_title="Approval needed",
        safe_message="Please review.",
        action_reference="act-1",
        expires_at=datetime.now(UTC) + timedelta(hours=1),
        idempotency_key="idem-" + ref,
        business_reference=ref,
    )


def test_approval_reference_replay_forgery_expiry_supersede_revoke(
    factory: async_sessionmaker[AsyncSession],
) -> None:
    async def body() -> None:
        # valid approval verifies; replay of the same reference is refused
        rid = await _approved(factory, USER_A)
        assert (await _evidence(factory, USER_A)).approval_id == str(rid)
        assert await _consume(factory, USER_A, str(rid)) is True
        assert await _consume(factory, USER_A, str(rid)) is False  # replay
        assert (await _evidence(factory, USER_A)).approval_id is None  # consumed

        # forged / foreign references and changed parameters
        rid2 = await _approved(factory, USER_A, step="s2")
        assert await _consume(factory, USER_A, str(uuid.uuid4())) is False  # forged id
        assert await _consume(factory, USER_B, str(rid2)) is False  # other user's id
        changed = {**PARAMS, "amount": 401}
        assert (await _evidence(factory, USER_A, changed, "s2")).approval_id is None

        # tampering with stored approval parameters is refused by the database itself
        async with _s(factory, USER_A) as s:
            await attach_aasf_write_context(s)
            with pytest.raises(DBAPIError, match="illegal approval transition"):
                await s.execute(
                    update(A).where(A.id == rid2).values(parameters={**PARAMS, "amount": 1})
                )
            await s.rollback()
        assert (await _evidence(factory, USER_A, None, "s2")).approval_id == str(rid2)

        # expired before approval, and expired after approval
        async with _s(factory, USER_A) as s:
            row = await _new(s, USER_A, "s3", ttl=2)
            await asyncio.sleep(3)
            assert await transition(s, row, new_status="APPROVED", key=KEY) is False
        rid4 = await _approved(factory, USER_A, ttl=2, step="s4")
        await asyncio.sleep(3)
        assert (await _evidence(factory, USER_A, None, "s4")).approval_id is None
        assert await _consume(factory, USER_A, str(rid4)) is False

        # superseded: a newer request for the same step invalidates the older one
        async with _s(factory, USER_A) as s:
            old = await _new(s, USER_A, "s5")
            old_id = old.id
            await _new(s, USER_A, "s5")
            stale = await get_request(s, user_id=USER_A, approval_id=old_id)
            assert stale is not None and stale.status == "SUPERSEDED"
            assert await transition(s, stale, new_status="APPROVED", key=KEY) is False

        # revocation of an approved request
        rid6 = await _approved(factory, USER_A, step="s6")
        async with _s(factory, USER_A) as s:
            row6 = await get_request(s, user_id=USER_A, approval_id=rid6)
            assert row6 is not None
            assert await transition(s, row6, new_status="REVOKED") is True
        assert (await _evidence(factory, USER_A, None, "s6")).approval_id is None
        assert await _consume(factory, USER_A, str(rid6)) is False

    asyncio.run(body())


def test_click_feedback_p0_failed_final_and_cancellation_have_no_authority(
    factory: async_sessionmaker[AsyncSession],
) -> None:
    async def body() -> None:
        rid = await _approved(factory, USER_A)
        async with _s(factory, USER_A) as s:
            pend = await _new(s, USER_A, "p1")
            pend_id = pend.id
            now = datetime.now(UTC)
            clicked = notification_click_effect(
                authenticated=True,
                approval_status="PENDING",
                now=now,
                expires_at=now + timedelta(hours=1),
            )
            assert clicked is True  # navigation only, returns a bool
            before = await get_request(s, user_id=USER_A, approval_id=pend_id)
            assert before is not None and before.status == "PENDING"

            intent = await outbox.stage_intent(
                s, user_id=USER_A, event_id="evt-1", request=_req(ref="biz-1")
            )
            await s.commit()
            assert intent.status == "PENDING"

            # exactly the six informational states are accepted, each as evidence only
            for state in SIX:
                await outbox.stage_delivery_feedback(
                    s,
                    user_id=USER_A,
                    event_id="evt-1",
                    state=state,
                    envelope=b"x",
                    verifier=_Verifier(True),
                )
                await s.commit()
            for bad in ("APPROVED", "CONFIRMED", "EXECUTED", "approved", ""):
                with pytest.raises(ValueError):
                    await outbox.stage_delivery_feedback(
                        s,
                        user_id=USER_A,
                        event_id="evt-1",
                        state=bad,
                        envelope=b"x",
                        verifier=_Verifier(True),
                    )
                await s.rollback()
            with pytest.raises(PermissionError):
                await outbox.stage_delivery_feedback(
                    s,
                    user_id=USER_A,
                    event_id="evt-1",
                    state="ACCEPTED",
                    envelope=b"x",
                    verifier=_Verifier(False),
                )
            await s.rollback()
            assert len((await s.scalars(select(NotificationDeliveryFeedback))).all()) == 6

            # P0 FAILED_FINAL reaches the audit trail as an error and grants nothing
            events = (
                await s.scalars(
                    select(SecurityAuditEvent).where(
                        SecurityAuditEvent.event_type == "notification_delivery_state"
                    )
                )
            ).all()
            ff = [e for e in events if e.details.get("delivery_state") == "FAILED_FINAL"]
            assert len(ff) == 1 and ff[0].outcome == "error"
            assert ff[0].details.get("priority_class") == "P0"
            after = await get_request(s, user_id=USER_A, approval_id=pend_id)
            assert after is not None and after.status == "PENDING"

            # cancelling the notification does not cancel the business approval
            cancelled_n = await outbox.cancel_by_business_reference(
                s, user_id=USER_A, business_reference="biz-1", reason="user"
            )
            assert cancelled_n == 1
            await s.commit()
            row = await s.scalar(select(AASFNotificationIntent))
            assert row is not None and row.status == "CANCELLED"
            still = await get_request(s, user_id=USER_A, approval_id=pend_id)
            assert still is not None and still.status == "PENDING"
            cancelled = (
                await s.scalars(
                    select(SecurityAuditEvent).where(
                        SecurityAuditEvent.event_type == "aasf_notification_cancelled"
                    )
                )
            ).all()
            assert cancelled and cancelled[0].details["business_action_cancelled"] is False

        # feedback/click did not execute or consume the approved request
        assert (await _evidence(factory, USER_A)).approval_id == str(rid)

        # unregistered notification type fails closed before any row is staged
        async with _s(factory, USER_A) as s:
            with pytest.raises(ValueError, match="default-deny"):
                await outbox.stage_intent(
                    s, user_id=USER_A, event_id="evt-x", request=_req("MARKETING_BLAST", "biz-x")
                )
            await s.rollback()
            leaked = await s.scalars(
                select(AASFNotificationIntent).where(AASFNotificationIntent.event_id == "evt-x")
            )
            assert leaked.first() is None

        # another user sees none of USER_A's intents / feedback / audit rows
        async with _s(factory, USER_B) as s:
            for model in (AASFNotificationIntent, NotificationDeliveryFeedback, SecurityAuditEvent):
                assert (await s.scalars(select(model))).first() is None

    asyncio.run(body())


def test_consent_grant_and_withdraw_are_separate_append_only_events(
    factory: async_sessionmaker[AsyncSession],
) -> None:
    async def body() -> None:
        async with _s(factory, USER_A) as s:
            g = await record_consent_event(
                s, user_id=USER_A, purpose="memory_use", version="v1", granted=True, source="app"
            )
            await s.commit()
            w = await record_consent_event(
                s, user_id=USER_A, purpose="memory_use", version="v1", granted=False, source="app"
            )
            await s.commit()
            assert g.consent_event_id != w.consent_event_id and g.id != w.id
            order = SecurityConsent.recorded_at
            rows = (await s.scalars(select(SecurityConsent).order_by(order))).all()
            assert [r.granted for r in rows] == [True, False]
            types = {e.event_type for e in (await s.scalars(select(SecurityAuditEvent))).all()}
            assert {"consent_granted", "consent_withdrawn"} <= types

            # UPDATE / DELETE of consent evidence is refused or touches nothing
            await attach_aasf_write_context(s)
            for stmt in (
                "UPDATE security_consents SET granted = true",
                "DELETE FROM security_consents",
            ):
                try:
                    res = await s.execute(text(stmt))
                    assert res.rowcount == 0, stmt  # type: ignore[attr-defined]
                except AssertionError:
                    raise
                except Exception:  # noqa: BLE001 - trigger/policy refusal is the expected path
                    pass
                await s.rollback()
            after = (await s.scalars(select(SecurityConsent).order_by(order))).all()
            assert [r.granted for r in after] == [True, False]

    asyncio.run(body())
