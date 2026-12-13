"""Database-backed approval and Action Intent Ledger operations."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any, cast

from sqlalchemy import select, update
from sqlalchemy.engine import CursorResult
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models.aasf import ActionIntent, AuthorizationGrant
from app.db.rls import attach_aasf_write_context


class DatabaseIntentLedger:
    """User-scoped, persistent intent ledger; unknown/ambiguous states fail closed."""

    def __init__(self, session: AsyncSession):
        self.session = session

    async def state_for(self, *, user_id: str, run_id: str, step_id: str, fingerprint: str) -> str:
        result = await self.session.execute(
            select(ActionIntent).where(
                ActionIntent.user_id == uuid.UUID(user_id),
                ActionIntent.run_id == run_id,
                ActionIntent.step_id == step_id,
                ActionIntent.parameter_fingerprint == fingerprint,
            )
        )
        row = result.scalars().first()
        return row.status if row else "NEW"

    async def record_decision(
        self,
        *,
        user_id: str,
        run_id: str,
        step_id: str,
        fingerprint: str,
        decision: str,
        side_effects: tuple[str, ...] = (),
        recovery_options: tuple[str, ...] = (),
    ) -> None:
        owner = uuid.UUID(user_id)
        result = await self.session.execute(
            select(ActionIntent).where(
                ActionIntent.user_id == owner,
                ActionIntent.run_id == run_id,
                ActionIntent.step_id == step_id,
                ActionIntent.parameter_fingerprint == fingerprint,
            )
        )
        row = result.scalars().first()
        await attach_aasf_write_context(self.session)
        if row is None:
            row = ActionIntent(
                user_id=owner,
                run_id=run_id,
                step_id=step_id,
                parameter_fingerprint=fingerprint,
                status="AUTHORIZED" if decision == "PERMIT" else "NEW",
                decision=decision,
                side_effects=list(side_effects),
                recovery_options=list(recovery_options),
            )
            self.session.add(row)
        else:
            if row.status in {"EXECUTING", "COMPLETED", "UNKNOWN_OUTCOME", "FAILED", "CANCELLED"}:
                return  # never overwrite the history of an executed or terminal intent
            row.decision = decision
            row.side_effects = list(side_effects)
            row.recovery_options = list(recovery_options)
            if decision == "PERMIT":
                row.status = "AUTHORIZED"
        await self.session.commit()

    async def claim_execution(
        self, *, user_id: str, run_id: str, step_id: str, fingerprint: str
    ) -> bool:
        await attach_aasf_write_context(self.session)
        result = await self.session.execute(
            update(ActionIntent)
            .where(
                ActionIntent.user_id == uuid.UUID(user_id),
                ActionIntent.run_id == run_id,
                ActionIntent.step_id == step_id,
                ActionIntent.parameter_fingerprint == fingerprint,
                ActionIntent.status == "AUTHORIZED",
            )
            .values(status="EXECUTING")
        )
        await self.session.commit()
        return cast("CursorResult[Any]", result).rowcount == 1

    async def finish_execution(
        self, *, user_id: str, run_id: str, step_id: str, fingerprint: str, completed: bool
    ) -> None:
        await attach_aasf_write_context(self.session)
        result = await self.session.execute(
            update(ActionIntent)
            .where(
                ActionIntent.user_id == uuid.UUID(user_id),
                ActionIntent.run_id == run_id,
                ActionIntent.step_id == step_id,
                ActionIntent.parameter_fingerprint == fingerprint,
                ActionIntent.status == "EXECUTING",
            )
            .values(status="COMPLETED" if completed else "UNKNOWN_OUTCOME")
        )
        if cast("CursorResult[Any]", result).rowcount != 1:
            await self.session.rollback()
            raise RuntimeError("intent execution state changed unexpectedly")
        await self.session.commit()


class DatabaseSessionStatusProvider:
    """Resolve session health from the authenticated user's server-side browser profile."""

    def __init__(self, session: AsyncSession):
        self.session = session

    async def state_for(self, *, user_id: str, target: str) -> str:
        from urllib.parse import urlsplit

        from app.db.models.user_data import BrowserProfile

        host = urlsplit(target if "://" in target else f"https://{target}").hostname
        if not host:
            return "UNKNOWN"
        labels = host.lower().split(".")
        domains = {".".join(labels[i:]) for i in range(len(labels) - 1)} | {host.lower()}
        result = await self.session.execute(
            select(BrowserProfile).where(
                BrowserProfile.user_id == uuid.UUID(user_id),
                BrowserProfile.site_domain.in_(domains),
            )
        )
        statuses = {row.status for row in result.scalars().all()}
        if "active" in statuses:
            return "ACTIVE"
        if statuses & {"needs_reauth", "disconnected", "cleared"}:
            return "EXPIRED"
        return "UNKNOWN"


async def issue_authorization_grant(
    session: AsyncSession,
    *,
    user_id: uuid.UUID,
    run_id: str,
    step_id: str,
    original_instruction: str,
    authorized_actions: list[str],
    authorized_parameters: dict[str, Any],
    target: str,
    flow: str | None = None,
    ttl_seconds: int = 3600,
) -> AuthorizationGrant:
    await attach_aasf_write_context(session)
    if not 1 <= ttl_seconds <= 86400 or not authorized_actions:
        raise ValueError("grant TTL must be 1–86400 seconds and scope must not be empty")
    now = datetime.now(UTC)
    row = AuthorizationGrant(
        user_id=user_id,
        run_id=run_id,
        step_id=step_id,
        original_instruction=original_instruction,
        authorized_actions=sorted(set(authorized_actions)),
        authorized_parameters=authorized_parameters,
        target=target,
        flow=flow,
        issued_at=now,
        expires_at=now + timedelta(seconds=ttl_seconds),
    )
    session.add(row)
    await session.flush()
    return row


class DatabaseAuthorizationContextProvider:
    """Load original instruction and action scope from the user's persisted grant."""

    def __init__(self, session: AsyncSession):
        self.session = session

    async def context_for(
        self, *, user_id: str, run_id: str, step_id: str, target: str
    ) -> tuple[str, tuple[str, ...], str | None, dict[str, Any]] | None:
        now = datetime.now(UTC)
        result = await self.session.execute(
            select(AuthorizationGrant)
            .where(
                AuthorizationGrant.user_id == uuid.UUID(user_id),
                AuthorizationGrant.run_id == run_id,
                AuthorizationGrant.step_id == step_id,
                AuthorizationGrant.target == target,
                AuthorizationGrant.revoked_at.is_(None),
                AuthorizationGrant.issued_at <= now,
                AuthorizationGrant.expires_at > now,
            )
            .order_by(AuthorizationGrant.issued_at.desc())
        )
        row = result.scalars().first()
        if row is None:
            return None
        return (
            row.original_instruction,
            tuple(row.authorized_actions),
            row.flow,
            row.authorized_parameters,
        )
