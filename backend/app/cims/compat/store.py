"""Compatibility state per provider+operation+route. Callers own the transaction."""

from __future__ import annotations

import uuid
from dataclasses import asdict
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import (
    JSON,
    CheckConstraint,
    DateTime,
    ForeignKeyConstraint,
    Index,
    String,
    Uuid,
    select,
)
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import Mapped, mapped_column

from app.cims.compat.contracts import CompatibilityReport, allows
from app.cims.compat.contracts import CompatibilityState as S
from app.cims.foundation.domain import RouteType
from app.cims.foundation.registry import OperationRow, RouteRow
from app.db.base import Base

_STATES = "state IN ('healthy','degraded','unsafe','unknown','revalidation_required')"

RouteKey = tuple[str, str, RouteType]


def _now() -> datetime:
    return datetime.now(UTC)


def _route_fk(name: str) -> ForeignKeyConstraint:
    columns = ["provider_id", "operation_id", "route_type"]
    return ForeignKeyConstraint(
        columns,
        [f"cims_operation_routes.{c}" for c in columns],
        name=name,
        ondelete="CASCADE",
    )


class CompatibilityRow(Base):
    __tablename__ = "cims_route_compatibility"
    __table_args__ = (
        _route_fk("fk_cims_compat_route"),
        CheckConstraint(_STATES, name="state"),
    )

    provider_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    operation_id: Mapped[str] = mapped_column(String(160), primary_key=True)
    route_type: Mapped[str] = mapped_column(String(16), primary_key=True)
    state: Mapped[str] = mapped_column(String(24), nullable=False)
    contract_version: Mapped[str | None] = mapped_column(String(64))
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)


class CompatibilityEventRow(Base):
    __tablename__ = "cims_compatibility_events"
    __table_args__ = (
        _route_fk("fk_cims_compat_event_route"),
        Index("ix_cims_compatibility_events_route", "provider_id", "operation_id"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    provider_id: Mapped[str] = mapped_column(String(128), nullable=False)
    operation_id: Mapped[str] = mapped_column(String(160), nullable=False)
    route_type: Mapped[str] = mapped_column(String(16), nullable=False)
    from_state: Mapped[str] = mapped_column(String(24), nullable=False)
    to_state: Mapped[str] = mapped_column(String(24), nullable=False)
    contract_version: Mapped[str | None] = mapped_column(String(64))
    findings: Mapped[list[Any]] = mapped_column(JSON, nullable=False)
    actor_id: Mapped[str] = mapped_column(String(128), nullable=False)
    correlation_id: Mapped[str] = mapped_column(String(128), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)


def next_state(current: S, observed: S) -> S:
    """Observations only ever make a route worse; recovery needs ``restore``."""
    if observed == S.UNSAFE:
        return S.UNSAFE
    if observed == S.DEGRADED and current not in (S.UNSAFE, S.REVALIDATION_REQUIRED):
        return S.DEGRADED
    return current


class CompatibilityStore:
    def __init__(self, session: AsyncSession) -> None:
        self.session = session

    async def state(self, key: RouteKey) -> S:
        value = await self.session.scalar(
            select(CompatibilityRow.state).where(
                CompatibilityRow.provider_id == key[0],
                CompatibilityRow.operation_id == key[1],
                CompatibilityRow.route_type == key[2].value,
            )
        )
        return S(value) if value else S.UNKNOWN

    async def side_effecting(self, provider_id: str, operation_id: str) -> bool:
        """An unregistered operation is treated as side-effecting."""
        value = await self.session.scalar(
            select(OperationRow.side_effecting).where(
                OperationRow.provider_id == provider_id,
                OperationRow.operation_id == operation_id,
            )
        )
        return value is not False

    async def blocked_routes(
        self, operation_id: str, *, side_effecting: bool
    ) -> set[tuple[str, str]]:
        rows = await self.session.scalars(
            select(CompatibilityRow).where(CompatibilityRow.operation_id == operation_id)
        )
        return {
            (r.provider_id, r.route_type)
            for r in rows
            if not allows(S(r.state), side_effecting=side_effecting)
        }

    async def observe(
        self, key: RouteKey, report: CompatibilityReport, *, correlation_id: str
    ) -> tuple[S, str]:
        current = await self.state(key)
        return await self._write(
            key, next_state(current, report.state), report, "system", correlation_id
        )

    async def require_revalidation(
        self, key: RouteKey, *, actor_id: str, correlation_id: str
    ) -> tuple[S, str]:
        return await self._write(
            key,
            S.REVALIDATION_REQUIRED,
            CompatibilityReport(S.REVALIDATION_REQUIRED),
            actor_id,
            correlation_id,
        )

    async def restore(
        self, key: RouteKey, report: CompatibilityReport, *, actor_id: str, correlation_id: str
    ) -> tuple[S, str]:
        if report.state != S.HEALTHY:
            raise ValueError("only a healthy revalidation can restore a route")
        return await self._write(key, S.HEALTHY, report, actor_id, correlation_id)

    async def _write(
        self,
        key: RouteKey,
        target: S,
        report: CompatibilityReport,
        actor_id: str,
        correlation_id: str,
    ) -> tuple[S, str]:
        provider_id, operation_id, route_type = key
        route = await self.session.scalar(
            select(RouteRow)
            .where(
                RouteRow.provider_id == provider_id,
                RouteRow.operation_id == operation_id,
                RouteRow.route_type == route_type.value,
            )
            .with_for_update()
        )
        if route is None:
            raise LookupError("unknown route")
        row = await self.session.get(
            CompatibilityRow,
            (provider_id, operation_id, route_type.value),
            populate_existing=True,
        )
        current = S(row.state) if row else S.UNKNOWN
        # Re-check under the route lock so a concurrent worse state is never overwritten.
        if actor_id == "system":
            target = next_state(current, report.state)
        if row is None:
            row = CompatibilityRow(
                provider_id=provider_id, operation_id=operation_id, route_type=route_type.value
            )
            self.session.add(row)
        row.state = target.value
        row.contract_version = report.contract_version
        row.updated_at = _now()
        side_effecting = await self.side_effecting(provider_id, operation_id)
        if not allows(target, side_effecting=side_effecting):
            route.compatible = False
        elif target == S.HEALTHY:
            route.compatible = True
        event = CompatibilityEventRow(
            id=uuid.uuid4(),
            provider_id=provider_id,
            operation_id=operation_id,
            route_type=route_type.value,
            from_state=current.value,
            to_state=target.value,
            contract_version=report.contract_version,
            findings=[asdict(f) for f in report.findings],
            actor_id=actor_id,
            correlation_id=correlation_id,
        )
        self.session.add(event)
        await self.session.flush()
        return target, str(event.id)
