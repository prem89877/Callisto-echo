"""SQLAlchemy data access for global CIMS provider/operation registry and route audit.

Callers own the transaction. Admin mutations must be authorized by AASF before reaching here.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import (
    JSON,
    Boolean,
    CheckConstraint,
    DateTime,
    Float,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    Integer,
    String,
    UniqueConstraint,
    Uuid,
    select,
)
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import Mapped, mapped_column

from app.cims.foundation.domain import (
    DecisionOutcome,
    IntegrationStatus,
    RouteDecision,
    RouteType,
)
from app.db.base import Base

_STATUSES = "'discovered','configured','verifying','active','degraded','suspended','disabled'"
_LEGAL = "'allowed','pending','restricted','prohibited','unknown'"
_SECRET_KEYS = frozenset(
    {
        "password",
        "secret",
        "token",
        "api_key",
        "apikey",
        "access_token",
        "refresh_token",
        "client_secret",
        "private_key",
        "cookie",
        "authorization",
    }
)


def _now() -> datetime:
    return datetime.now(UTC)


class ProviderRow(Base):
    __tablename__ = "cims_providers"
    __table_args__ = (CheckConstraint(f"status IN ({_STATUSES})", name="status"),)

    id: Mapped[str] = mapped_column(String(128), primary_key=True)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    category: Mapped[str] = mapped_column(String(80), nullable=False)
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="discovered")
    supported_route_types: Mapped[list[Any]] = mapped_column(JSON, nullable=False, default=list)
    api_documentation_ref: Mapped[str | None] = mapped_column(String(500))
    authentication_metadata: Mapped[dict[str, Any]] = mapped_column(
        JSON, nullable=False, default=dict
    )
    scopes_permissions: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    approval_requirements: Mapped[dict[str, Any]] = mapped_column(
        JSON, nullable=False, default=dict
    )
    restrictions: Mapped[list[Any]] = mapped_column(JSON, nullable=False, default=list)
    pricing_reference: Mapped[str | None] = mapped_column(String(500))
    limits_reference: Mapped[str | None] = mapped_column(String(500))
    sandbox_metadata: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    legal_metadata: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    residency_metadata: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    last_verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)


class OperationRow(Base):
    __tablename__ = "cims_provider_operations"
    __table_args__ = (
        UniqueConstraint("provider_id", "operation_id", name="uq_cims_provider_operation"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    provider_id: Mapped[str] = mapped_column(
        ForeignKey("cims_providers.id", ondelete="CASCADE"), nullable=False
    )
    operation_id: Mapped[str] = mapped_column(String(160), nullable=False)
    side_effecting: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    required_scopes: Mapped[list[Any]] = mapped_column(JSON, nullable=False, default=list)
    metadata_json: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)


class RouteRow(Base):
    __tablename__ = "cims_operation_routes"
    __table_args__ = (
        UniqueConstraint(
            "provider_id", "operation_id", "route_type", name="uq_cims_provider_operation_route"
        ),
        ForeignKeyConstraint(
            ["provider_id", "operation_id"],
            ["cims_provider_operations.provider_id", "cims_provider_operations.operation_id"],
            name="fk_cims_route_operation",
            ondelete="CASCADE",
        ),
        CheckConstraint("route_type IN ('api','browser')", name="route_type"),
        CheckConstraint(f"legal_status IN ({_LEGAL})", name="legal"),
        CheckConstraint(f"browser_permission IN ({_LEGAL})", name="browser_permission"),
        CheckConstraint(
            "suitability BETWEEN 0 AND 1 AND reliability BETWEEN 0 AND 1 "
            "AND cost_score BETWEEN 0 AND 1",
            name="scores",
        ),
        Index("ix_cims_operation_routes_operation_id", "operation_id"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    provider_id: Mapped[str] = mapped_column(String(128), nullable=False)
    operation_id: Mapped[str] = mapped_column(String(160), nullable=False)
    route_type: Mapped[str] = mapped_column(String(16), nullable=False)
    available: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    authorized: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    compatible: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    healthy: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    credentials_ready: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    approval_satisfied: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    legal_status: Mapped[str] = mapped_column(String(16), nullable=False, default="unknown")
    browser_permission: Mapped[str] = mapped_column(String(16), nullable=False, default="unknown")
    suitability: Mapped[float] = mapped_column(Float, nullable=False, default=0.5)
    reliability: Mapped[float] = mapped_column(Float, nullable=False, default=0.5)
    cost_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.5)
    metadata_json: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)


class RouteDecisionRow(Base):
    __tablename__ = "cims_route_decisions"
    __table_args__ = (CheckConstraint("outcome IN ('selected','manual_required')", name="outcome"),)

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    correlation_id: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    subject_id: Mapped[str] = mapped_column(String(128), nullable=False)
    operation_id: Mapped[str] = mapped_column(String(160), nullable=False)
    outcome: Mapped[str] = mapped_column(String(24), nullable=False)
    provider_id: Mapped[str | None] = mapped_column(String(128))
    route_type: Mapped[str | None] = mapped_column(String(16))
    reason_codes: Mapped[list[Any]] = mapped_column(JSON, nullable=False)
    rejected_candidates: Mapped[list[Any]] = mapped_column(JSON, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)


class ProviderStatusEventRow(Base):
    __tablename__ = "cims_provider_status_events"
    __table_args__ = (Index("ix_cims_provider_status_events_provider_id", "provider_id"),)

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    provider_id: Mapped[str] = mapped_column(
        ForeignKey("cims_providers.id", ondelete="CASCADE"), nullable=False
    )
    from_status: Mapped[str] = mapped_column(String(20), nullable=False)
    to_status: Mapped[str] = mapped_column(String(20), nullable=False)
    actor_id: Mapped[str] = mapped_column(String(128), nullable=False)
    correlation_id: Mapped[str] = mapped_column(String(128), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)


class RateLimitRow(Base):
    __tablename__ = "cims_rate_limits"
    __table_args__ = (
        ForeignKeyConstraint(
            ["provider_id", "operation_id"],
            ["cims_provider_operations.provider_id", "cims_provider_operations.operation_id"],
            name="fk_cims_rate_limit_operation",
            ondelete="CASCADE",
        ),
        CheckConstraint("max_calls > 0 AND window_seconds > 0 AND used >= 0", name="bounds"),
    )

    provider_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    operation_id: Mapped[str] = mapped_column(String(160), primary_key=True)
    max_calls: Mapped[int] = mapped_column(Integer, nullable=False)
    window_seconds: Mapped[int] = mapped_column(Integer, nullable=False)
    window_start: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    used: Mapped[int] = mapped_column(Integer, nullable=False, default=0)


_ALLOWED_TRANSITIONS = {
    IntegrationStatus.DISCOVERED: {IntegrationStatus.CONFIGURED, IntegrationStatus.DISABLED},
    IntegrationStatus.CONFIGURED: {IntegrationStatus.VERIFYING, IntegrationStatus.DISABLED},
    IntegrationStatus.VERIFYING: {
        IntegrationStatus.ACTIVE,
        IntegrationStatus.DEGRADED,
        IntegrationStatus.SUSPENDED,
    },
    IntegrationStatus.ACTIVE: {
        IntegrationStatus.DEGRADED,
        IntegrationStatus.SUSPENDED,
        IntegrationStatus.DISABLED,
    },
    IntegrationStatus.DEGRADED: {
        IntegrationStatus.VERIFYING,
        IntegrationStatus.SUSPENDED,
        IntegrationStatus.DISABLED,
    },
    IntegrationStatus.SUSPENDED: {IntegrationStatus.VERIFYING, IntegrationStatus.DISABLED},
    IntegrationStatus.DISABLED: set(),
}

ACTIVATION_GATES = (
    "access_verified",
    "credentials_ready",
    "legal_review_complete",
    "operations_configured",
    "rate_pricing_reviewed",
    "compatibility_tests_passed",
)


def validate_activation(checks: dict[str, bool | None]) -> None:
    unresolved = [name for name in ACTIVATION_GATES if checks.get(name) is not True]
    if unresolved:
        raise ValueError("activation blocked: " + ", ".join(unresolved))


def validate_status_transition(current: IntegrationStatus, target: IntegrationStatus) -> None:
    if target not in _ALLOWED_TRANSITIONS[current]:
        raise ValueError(f"invalid provider status transition: {current.value} -> {target.value}")


def reject_secrets(value: Any) -> None:
    """Refuse secret-named keys at any depth; registry rows hold references only."""
    if isinstance(value, dict):
        for key, item in value.items():
            if str(key).lower() in _SECRET_KEYS:
                raise ValueError(f"secret values are not allowed in the registry: {key}")
            reject_secrets(item)
    elif isinstance(value, (list, tuple)):
        for item in value:
            reject_secrets(item)


def _require(**values: str) -> None:
    for name, value in values.items():
        if not isinstance(value, str) or not value.strip():
            raise ValueError(f"{name} is required")


class ProviderRegistryRepository:
    def __init__(self, session: AsyncSession) -> None:
        self.session = session

    async def get_provider(self, provider_id: str) -> ProviderRow | None:
        return await self.session.get(ProviderRow, provider_id)

    async def create_provider(
        self,
        *,
        provider_id: str,
        name: str,
        category: str,
        supported_route_types: list[RouteType],
        **metadata: Any,
    ) -> ProviderRow:
        _require(provider_id=provider_id, name=name, category=category)
        if "status" in metadata or "last_verified_at" in metadata:
            raise ValueError("status is changed only through onboarding transitions")
        reject_secrets(metadata)
        row = ProviderRow(
            id=provider_id,
            name=name,
            category=category,
            status=IntegrationStatus.DISCOVERED.value,
            supported_route_types=[RouteType(kind).value for kind in supported_route_types],
            **metadata,
        )
        self.session.add(row)
        await self.session.flush()
        return row

    async def add_operation(
        self,
        provider_id: str,
        operation_id: str,
        *,
        side_effecting: bool,
        required_scopes: list[str] | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> OperationRow:
        _require(provider_id=provider_id, operation_id=operation_id)
        reject_secrets(metadata or {})
        await self._provider(provider_id)
        row = OperationRow(
            provider_id=provider_id,
            operation_id=operation_id,
            side_effecting=side_effecting,
            required_scopes=list(required_scopes or []),
            metadata_json=dict(metadata or {}),
        )
        self.session.add(row)
        await self.session.flush()
        return row

    async def add_route(
        self, provider_id: str, operation_id: str, route_type: RouteType, **readiness: Any
    ) -> RouteRow:
        provider = await self._provider(provider_id)
        kind = RouteType(route_type).value
        if kind not in provider.supported_route_types:
            raise ValueError("route type is not supported by this provider")
        if await self.get_operation(provider_id, operation_id) is None:
            raise ValueError("operation is not registered for this provider")
        reject_secrets(readiness.get("metadata_json", {}))
        row = RouteRow(
            provider_id=provider_id, operation_id=operation_id, route_type=kind, **readiness
        )
        self.session.add(row)
        await self.session.flush()
        return row

    async def get_operation(self, provider_id: str, operation_id: str) -> OperationRow | None:
        row: OperationRow | None = await self.session.scalar(
            select(OperationRow).where(
                OperationRow.provider_id == provider_id,
                OperationRow.operation_id == operation_id,
            )
        )
        return row

    async def list_operation_routes(self, operation_id: str) -> list[RouteRow]:
        result = await self.session.scalars(
            select(RouteRow).where(RouteRow.operation_id == operation_id)
        )
        return list(result)

    async def transition_status(
        self, provider_id: str, target: IntegrationStatus, *, actor_id: str, correlation_id: str
    ) -> ProviderRow:
        if target == IntegrationStatus.ACTIVE:
            raise ValueError("use activate_provider so that every activation gate is checked")
        return await self._transition(provider_id, target, actor_id, correlation_id)

    async def activate_provider(
        self,
        provider_id: str,
        checks: dict[str, bool | None],
        *,
        actor_id: str,
        correlation_id: str,
    ) -> ProviderRow:
        validate_activation(checks)
        operation = await self.session.scalar(
            select(OperationRow.id).where(OperationRow.provider_id == provider_id).limit(1)
        )
        if operation is None:
            raise ValueError("activation blocked: no operation registered")
        row = await self._transition(
            provider_id, IntegrationStatus.ACTIVE, actor_id, correlation_id
        )
        row.last_verified_at = _now()
        await self.session.flush()
        return row

    async def save_decision(self, decision: RouteDecision, *, subject_id: str) -> RouteDecisionRow:
        _require(subject_id=subject_id, correlation_id=decision.correlation_id)
        row = RouteDecisionRow(
            correlation_id=decision.correlation_id,
            subject_id=subject_id,
            operation_id=decision.operation_id,
            outcome=decision.outcome.value,
            provider_id=decision.provider_id,
            route_type=decision.route_type.value if decision.route_type else None,
            reason_codes=list(decision.reason_codes),
            rejected_candidates=list(decision.rejected_candidates),
        )
        self.session.add(row)
        await self.session.flush()
        return row

    async def list_decisions(
        self, *, subject_id: str, correlation_id: str
    ) -> list[RouteDecisionRow]:
        """Always scoped to one subject: a correlation ID alone never exposes a decision."""
        result = await self.session.scalars(
            select(RouteDecisionRow)
            .where(
                RouteDecisionRow.subject_id == subject_id,
                RouteDecisionRow.correlation_id == correlation_id,
            )
            .order_by(RouteDecisionRow.created_at)
        )
        return list(result)

    async def previous_route(
        self, *, subject_id: str, correlation_id: str, operation_id: str
    ) -> tuple[str, RouteType] | None:
        rows = await self.list_decisions(subject_id=subject_id, correlation_id=correlation_id)
        for row in reversed(rows):
            if (
                row.operation_id == operation_id
                and row.outcome == DecisionOutcome.SELECTED.value
                and row.provider_id
                and row.route_type
            ):
                return row.provider_id, RouteType(row.route_type)
        return None

    async def _provider(self, provider_id: str) -> ProviderRow:
        row = await self.get_provider(provider_id)
        if row is None:
            raise LookupError("unknown provider")
        return row

    async def _transition(
        self, provider_id: str, target: IntegrationStatus, actor_id: str, correlation_id: str
    ) -> ProviderRow:
        _require(actor_id=actor_id, correlation_id=correlation_id)
        row = await self.session.get(ProviderRow, provider_id, with_for_update=True)
        if row is None:
            raise LookupError("unknown provider")
        current = IntegrationStatus(row.status)
        validate_status_transition(current, target)
        row.status = target.value
        self.session.add(
            ProviderStatusEventRow(
                provider_id=provider_id,
                from_status=current.value,
                to_status=target.value,
                actor_id=actor_id,
                correlation_id=correlation_id,
            )
        )
        await self.session.flush()
        return row
