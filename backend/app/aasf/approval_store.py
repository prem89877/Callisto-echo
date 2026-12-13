"""Database lifecycle for signed single-use approvals and standing approvals."""

from __future__ import annotations

import secrets
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any, cast

from sqlalchemy import select, update
from sqlalchemy.engine import CursorResult
from sqlalchemy.ext.asyncio import AsyncSession

from app.aasf.approvals import parameter_fingerprint
from app.aasf.contracts import ApprovalEvidence
from app.aasf.signing import SIGNED_FIELDS, rejection_reason, sign, standing_matches
from app.db.models.aasf import ApprovalRecord as A
from app.db.models.aasf import StandingApproval as S
from app.db.rls import attach_aasf_write_context
from app.security.audit import stage

OPEN = ("PENDING", "APPROVED")


def _epoch(value: datetime) -> int:
    return int((value if value.tzinfo else value.replace(tzinfo=UTC)).timestamp())


def as_record(row: A) -> dict:
    data = {f: getattr(row, f) for f in SIGNED_FIELDS}
    data.update(
        id=str(row.id),
        user_id=str(row.user_id),
        issued_at=_epoch(row.issued_at),
        expires_at=_epoch(row.expires_at),
        status=row.status,
        signature=row.signature,
    )
    return data


def _audit(
    session: AsyncSession, user_id: uuid.UUID, event: str, row_id: uuid.UUID | str, **details: Any
) -> None:
    stage(
        session,
        user_id=user_id,
        action=f"aasf_{event}",
        resource_type="aasf_approval",
        resource_id=row_id,
        outcome="success",
        details=details,
    )


async def create_request(
    session: AsyncSession,
    *,
    user_id: uuid.UUID,
    run_id: str,
    step_id: str,
    action: str,
    target: str,
    parameters: dict,
    ttl_seconds: int,
) -> A:
    """New PENDING request; any earlier open one for the same step is superseded."""
    await attach_aasf_write_context(session)
    await session.execute(
        update(A)
        .where(A.user_id == user_id, A.run_id == run_id, A.step_id == step_id, A.status.in_(OPEN))
        .values(status="SUPERSEDED")
    )
    now = datetime.now(UTC).replace(microsecond=0)
    row = A(
        id=uuid.uuid4(),
        user_id=user_id,
        run_id=run_id,
        step_id=step_id,
        action=action,
        target=target,
        parameters=parameters,
        nonce=secrets.token_hex(32),
        parameter_fingerprint=parameter_fingerprint(action, target, parameters),
        status="PENDING",
        issued_at=now,
        expires_at=now + timedelta(seconds=ttl_seconds),
    )
    session.add(row)
    _audit(session, user_id, "approval_requested", row.id, run_id=run_id, action=action)
    await session.commit()
    return row


async def get_request(
    session: AsyncSession, *, user_id: uuid.UUID, approval_id: uuid.UUID
) -> A | None:
    return (
        (await session.execute(select(A).where(A.id == approval_id, A.user_id == user_id)))
        .scalars()
        .first()
    )


async def transition(
    session: AsyncSession, row: A, *, new_status: str, key: str | None = None
) -> bool:
    """Atomic compare-and-set. APPROVED is signed here, only from an unexpired PENDING."""
    await attach_aasf_write_context(session)
    allowed = OPEN if new_status == "REVOKED" else ("PENDING",)
    values = {"status": new_status}
    conditions = [A.id == row.id, A.user_id == row.user_id, A.status.in_(allowed)]
    if new_status == "APPROVED":
        values["signature"] = sign(as_record(row), key or "")
        conditions.append(A.expires_at > datetime.now(UTC))
    user_id, row_id = row.user_id, row.id
    result = await session.execute(
        update(A).where(*conditions).values(**values),
        execution_options={"synchronize_session": False},
    )
    if cast("CursorResult[Any]", result).rowcount != 1:
        await session.rollback()
        return False
    _audit(session, user_id, f"approval_{new_status.lower()}", row_id)
    await session.commit()
    return True


async def create_standing(
    session: AsyncSession, *, user_id: uuid.UUID, ttl_seconds: int, **scope: Any
) -> S:
    await attach_aasf_write_context(session)
    row = S(
        id=uuid.uuid4(),
        user_id=user_id,
        used_count=0,
        expires_at=datetime.now(UTC) + timedelta(seconds=ttl_seconds),
        **scope,
    )
    session.add(row)
    _audit(
        session,
        user_id,
        "standing_created",
        row.id,
        actions=scope["actions"],
        target=scope["target"],
    )
    await session.commit()
    return row


async def revoke_standing(
    session: AsyncSession, *, user_id: uuid.UUID, standing_id: uuid.UUID
) -> bool:
    await attach_aasf_write_context(session)
    result = await session.execute(
        update(S)
        .where(S.id == standing_id, S.user_id == user_id, S.revoked_at.is_(None))
        .values(revoked_at=datetime.now(UTC))
    )
    if cast("CursorResult[Any]", result).rowcount != 1:
        await session.rollback()
        return False
    _audit(session, user_id, "standing_revoked", standing_id)
    await session.commit()
    return True


class DatabaseApprovalProvider:
    """Returns evidence only after server-side verification; without a key nothing verifies."""

    def __init__(self, session: AsyncSession, signing_key: str | None):
        self.session, self.key = session, signing_key

    async def approval_for(
        self, *, user_id: str, run_id: str, step_id: str, action: str, target: str, parameters: dict
    ) -> ApprovalEvidence:
        owner, now = uuid.UUID(user_id), datetime.now(UTC).timestamp()
        if self.key:
            rows = (
                (
                    await self.session.execute(
                        select(A).where(
                            A.user_id == owner,
                            A.run_id == run_id,
                            A.step_id == step_id,
                            A.status == "APPROVED",
                        )
                    )
                )
                .scalars()
                .all()
            )
            for row in rows:
                record = as_record(row)
                if (
                    rejection_reason(
                        record,
                        key=self.key,
                        user_id=user_id,
                        run_id=run_id,
                        step_id=step_id,
                        action=action,
                        target=target,
                        parameters=parameters,
                        now=now,
                    )
                    is None
                ):
                    return ApprovalEvidence(
                        approved_by_user_id=user_id,
                        approved_at_epoch=record["issued_at"],
                        expires_at_epoch=record["expires_at"],
                        parameter_fingerprint=record["parameter_fingerprint"],
                        approval_id=record["id"],
                    )
        for rule in (
            (
                await self.session.execute(
                    select(S).where(S.user_id == owner, S.revoked_at.is_(None), S.target == target)
                )
            )
            .scalars()
            .all()
        ):
            rule_expires_at = _epoch(rule.expires_at)
            data = dict(
                user_id=str(rule.user_id),
                actions=rule.actions,
                target=rule.target,
                account=rule.account,
                max_amount=rule.max_amount,
                currency=rule.currency,
                max_uses=rule.max_uses,
                used_count=rule.used_count,
                revoked=False,
                expires_at=rule_expires_at,
            )
            if standing_matches(
                data, user_id=user_id, action=action, target=target, parameters=parameters, now=now
            ):
                return ApprovalEvidence(
                    standing_approval=True,
                    standing_scope=tuple(rule.actions),
                    standing_expires_at_epoch=rule_expires_at,
                    approval_id=f"standing:{rule.id}",
                )
        return ApprovalEvidence()

    async def consume(self, *, user_id: str, approval_id: str) -> bool:
        await attach_aasf_write_context(self.session)
        owner, now = uuid.UUID(user_id), datetime.now(UTC)
        standing = approval_id.startswith("standing:")
        row_id = uuid.UUID(approval_id.removeprefix("standing:"))
        if standing:
            statement = (
                update(S)
                .where(
                    S.id == row_id,
                    S.user_id == owner,
                    S.revoked_at.is_(None),
                    S.expires_at > now,
                    S.used_count < S.max_uses,
                )
                .values(used_count=S.used_count + 1)
            )
        else:
            statement = (
                update(A)
                .where(
                    A.id == row_id, A.user_id == owner, A.status == "APPROVED", A.expires_at > now
                )
                .values(status="CONSUMED")
            )
        result = await self.session.execute(
            statement, execution_options={"synchronize_session": False}
        )
        if cast("CursorResult[Any]", result).rowcount != 1:
            await self.session.rollback()
            return False
        _audit(self.session, owner, "standing_used" if standing else "approval_consumed", row_id)
        await self.session.commit()
        return True
