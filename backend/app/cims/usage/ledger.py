"""CM10 unified usage and cost ledger.

``usage_event`` rows are append-only. A cost is estimated only for an accepted call with
exactly one applicable, sourced price; anything else is ``unknown`` (never zero). Invoice
actuals are separate reconciliation rows. User pricing does not belong here.
The caller commits.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from decimal import Decimal
from typing import Any, Final

from sqlalchemy import or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.cims.db_util import as_utc, insert_ignore
from app.cims.foundation.domain import GatewayResult
from app.cims.redaction import AdminAccessPort, redact, require_admin
from app.db.models.cims_webhooks_usage import (
    BudgetAlertRow,
    PriceConfigRow,
    UsageBudgetRow,
    UsageEventRow,
    UsageReconciliationRow,
)

log = logging.getLogger("callisto.audit")

SERVICE_CATEGORIES: Final = ("api", "browser", "llm", "google", "notification", "other")
USAGE_STATUSES: Final = ("accepted", "rejected", "failed", "uncertain")
ROUTE_TYPES: Final = ("api", "browser")
NANOS: Final = Decimal(10**9)
MICROS: Final = Decimal(10**6)
_MAX_INT: Final = 2**63 - 1
_CURRENCY: Final = re.compile(r"[A-Z]{3}")


class UsageConflict(ValueError):
    """The same stable id was reused with different facts."""


@dataclass(frozen=True, slots=True)
class UsageInput:
    event_id: str
    provider_id: str
    operation_id: str
    route_type: str
    service_category: str
    quantity: Decimal
    unit: str
    occurred_at: datetime
    status: str
    correlation_id: str
    dispatch_id: str | None = None
    provider_reference: str | None = None
    subject_ref: str | None = None
    subject_permitted: bool = False
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class RecordResult:
    created: bool
    cost_state: str
    amount: Decimal | None
    currency: str | None
    alerts: tuple[int, ...] = ()


def _scaled(value: Decimal, scale: Decimal) -> int:
    if not isinstance(value, Decimal) or not value.is_finite() or value < 0:
        raise ValueError("amounts and quantities must be finite, non-negative Decimals")
    scaled = value * scale
    if scaled != scaled.to_integral_value() or scaled > _MAX_INT:
        raise ValueError("amount or quantity has too many decimals or is too large")
    return int(scaled)


def _bounded(name: str, value: str, size: int) -> str:
    if not value or len(value) > size or not value.isprintable():
        raise ValueError(f"invalid {name}")
    return value


def _currency(value: str) -> str:
    if not _CURRENCY.fullmatch(value):
        raise ValueError("currency must be a three letter ISO code")
    return value


async def add_price(
    session: AsyncSession,
    *,
    provider_id: str,
    operation_id: str,
    unit: str,
    version: str,
    model: str,
    price: Decimal,
    currency: str,
    source_ref: str,
    effective_from: datetime,
    effective_to: datetime | None = None,
    per_quantity: Decimal = Decimal(1),
    actor_id: str,
    access: AdminAccessPort | None,
) -> uuid.UUID:
    """Add an immutable price version. ``operation_id='*'`` is the provider default."""
    await require_admin(access, actor_id, "cims.usage.price.configure")
    if model not in ("per_unit", "flat_per_event"):
        raise ValueError("unsupported pricing model")
    per_micros = _scaled(per_quantity, MICROS)
    if per_micros == 0:
        raise ValueError("per_quantity must be positive")
    if effective_to is not None and effective_to <= effective_from:
        raise ValueError("effective_to must be after effective_from")
    price_id = uuid.uuid4()
    session.add(
        PriceConfigRow(
            id=price_id,
            provider_id=_bounded("provider_id", provider_id, 128),
            operation_id=_bounded("operation_id", operation_id, 160),
            unit=_bounded("unit", unit, 32),
            version=_bounded("version", version, 64),
            model=model,
            price_nanos=_scaled(price, NANOS),
            per_quantity_micros=per_micros,
            currency=_currency(currency),
            source_ref=_bounded("source_ref", source_ref, 500),
            effective_from=effective_from.astimezone(UTC),
            effective_to=effective_to.astimezone(UTC) if effective_to else None,
            created_by=actor_id,
        )
    )
    await session.flush()
    return price_id


async def _find_price(
    session: AsyncSession, usage: UsageInput, occurred: datetime
) -> PriceConfigRow | None:
    rows = (
        (
            await session.execute(
                select(PriceConfigRow).where(
                    PriceConfigRow.provider_id == usage.provider_id,
                    PriceConfigRow.unit == usage.unit,
                    PriceConfigRow.operation_id.in_((usage.operation_id, "*")),
                    PriceConfigRow.effective_from <= occurred,
                    or_(
                        PriceConfigRow.effective_to.is_(None),
                        PriceConfigRow.effective_to > occurred,
                    ),
                )
            )
        )
        .scalars()
        .all()
    )
    if not rows:
        return None

    def rank(row: PriceConfigRow) -> tuple[bool, datetime]:
        return row.operation_id != "*", as_utc(row.effective_from)

    best = max(rank(r) for r in rows)
    top = [r for r in rows if rank(r) == best]
    terms = {(r.model, r.price_nanos, r.per_quantity_micros, r.currency) for r in top}
    return top[0] if len(terms) == 1 else None  # conflicting prices stay unknown


async def record_usage(
    session: AsyncSession, usage: UsageInput, *, now: datetime | None = None
) -> RecordResult:
    if usage.route_type not in ROUTE_TYPES:
        raise ValueError("unknown route type")
    if usage.service_category not in SERVICE_CATEGORIES:
        raise ValueError("unknown service category")
    if usage.status not in USAGE_STATUSES:
        raise ValueError("unknown usage status")
    if usage.occurred_at.tzinfo is None:
        raise ValueError("occurred_at must be timezone aware")
    occurred = usage.occurred_at.astimezone(UTC)
    for name, value, size in (
        ("event_id", usage.event_id, 128),
        ("provider_id", usage.provider_id, 128),
        ("operation_id", usage.operation_id, 160),
        ("unit", usage.unit, 32),
        ("correlation_id", usage.correlation_id, 128),
    ):
        _bounded(name, value, size)
    for name, ref in (
        ("dispatch_id", usage.dispatch_id),
        ("provider_reference", usage.provider_reference),
        ("subject_ref", usage.subject_ref),
    ):
        if ref is not None:
            _bounded(name, ref, 128)
    quantity = _scaled(usage.quantity, MICROS)
    subject = usage.subject_ref if usage.subject_permitted else None
    facts = [
        usage.provider_id,
        usage.operation_id,
        usage.route_type,
        usage.service_category,
        quantity,
        usage.unit,
        occurred.isoformat(),
        usage.status,
        usage.correlation_id,
        usage.dispatch_id,
        usage.provider_reference,
        subject,
    ]
    fingerprint = hashlib.sha256(json.dumps(facts).encode()).hexdigest()

    price = await _find_price(session, usage, occurred) if usage.status == "accepted" else None
    nanos = None
    if price is not None:
        if price.model == "flat_per_event":
            nanos = price.price_nanos
        else:
            per = price.per_quantity_micros
            nanos = (quantity * price.price_nanos + per // 2) // per
        if nanos > _MAX_INT:
            price, nanos = None, None
    period = f"{occurred.year:04d}-{occurred.month:02d}"
    created = await insert_ignore(
        session,
        UsageEventRow,
        {
            "event_id": usage.event_id,
            "fingerprint": fingerprint,
            "provider_id": usage.provider_id,
            "operation_id": usage.operation_id,
            "route_type": usage.route_type,
            "service_category": usage.service_category,
            "subject_ref": subject,
            "quantity_micros": quantity,
            "unit": usage.unit,
            "occurred_at": occurred,
            "recorded_at": now or datetime.now(UTC),
            "billing_period": period,
            "status": usage.status,
            "correlation_id": usage.correlation_id,
            "dispatch_id": usage.dispatch_id,
            "provider_reference": usage.provider_reference,
            "cost_state": "unknown" if nanos is None else "estimated",
            "estimated_nanos": nanos,
            "currency": price.currency if price else None,
            "price_config_id": price.id if price else None,
            "pricing_version": price.version if price else None,
            "pricing_source_ref": price.source_ref if price else None,
            # Keyed by the column name, not the ORM attribute ``details``.
            "metadata": redact(usage.metadata),
        },
    )
    row = (
        await session.execute(select(UsageEventRow).where(UsageEventRow.event_id == usage.event_id))
    ).scalar_one()
    if not created and row.fingerprint != fingerprint:
        raise UsageConflict("event_id already recorded with different facts")
    alerts = await evaluate_budgets(session, row.provider_id, period) if created else ()
    amount = None if row.estimated_nanos is None else Decimal(row.estimated_nanos) / NANOS
    return RecordResult(created, row.cost_state, amount, row.currency, alerts)


async def record_gateway_result(
    session: AsyncSession,
    result: GatewayResult,
    *,
    event_id: str,
    service_category: str,
    occurred_at: datetime,
    quantity: Decimal = Decimal(1),
    unit: str = "request",
    dispatch_id: str | None = None,
    metadata: dict[str, Any] | None = None,
) -> RecordResult:
    """Correlate one provider call. ``event_id`` must be stable per call attempt."""
    return await record_usage(
        session,
        UsageInput(
            event_id=event_id,
            provider_id=result.provider_id,
            operation_id=result.operation_id,
            route_type=result.route_type.value,
            service_category=service_category,
            quantity=quantity,
            unit=unit,
            occurred_at=occurred_at,
            status=result.status.value,
            correlation_id=result.correlation_id,
            dispatch_id=dispatch_id,
            provider_reference=result.provider_reference,
            metadata=metadata or {},
        ),
    )


async def reconcile(
    session: AsyncSession,
    *,
    event_id: str,
    invoice_ref: str,
    amount: Decimal,
    currency: str,
    actor_id: str,
    access: AdminAccessPort | None,
    now: datetime | None = None,
) -> bool:
    """Record an invoice actual. Repeating the same facts is a no-op (returns False)."""
    await require_admin(access, actor_id, "cims.usage.reconcile")
    # Row lock: two concurrent invoice lines must not both pass the currency check.
    event = await session.get(UsageEventRow, event_id, with_for_update=True)
    if event is None:
        raise ValueError("unknown usage event")
    if event.currency is not None and event.currency != currency:
        raise UsageConflict("invoice currency differs from the estimate currency")
    # Without an estimate the first invoice line fixes the currency: lines are summed.
    other = await session.scalar(
        select(UsageReconciliationRow.currency)
        .where(
            UsageReconciliationRow.event_id == event_id,
            UsageReconciliationRow.currency != currency,
        )
        .limit(1)
    )
    if other is not None:
        raise UsageConflict("invoice currency differs from an earlier invoice line")
    nanos = _scaled(amount, NANOS)
    created = await insert_ignore(
        session,
        UsageReconciliationRow,
        {
            "event_id": event_id,
            "invoice_ref": _bounded("invoice_ref", invoice_ref, 128),
            "actual_nanos": nanos,
            "currency": _currency(currency),
            "reconciled_by": actor_id,
            "reconciled_at": now or datetime.now(UTC),
        },
    )
    if not created:
        existing = await session.get(UsageReconciliationRow, (event_id, invoice_ref))
        assert existing is not None
        if (existing.actual_nanos, existing.currency) != (nanos, currency):
            raise UsageConflict("invoice line already reconciled with another amount")
    return created


async def set_budget(
    session: AsyncSession,
    *,
    budget_id: str,
    provider_id: str,
    currency: str,
    limit: Decimal,
    thresholds: tuple[int, ...],
    actor_id: str,
    access: AdminAccessPort | None,
) -> None:
    await require_admin(access, actor_id, "cims.usage.budget.configure")
    limit_nanos = _scaled(limit, NANOS)
    if limit_nanos == 0 or not thresholds or not all(0 < t <= 1000 for t in thresholds):
        raise ValueError("budget needs a positive limit and thresholds between 1 and 1000")
    row = await session.get(UsageBudgetRow, budget_id)
    if row is None:
        row = UsageBudgetRow(id=_bounded("budget_id", budget_id, 64))
        session.add(row)
    row.provider_id = provider_id
    row.currency = _currency(currency)
    row.limit_nanos = limit_nanos
    row.thresholds = sorted(set(thresholds))
    row.updated_by = actor_id
    await session.flush()


async def event_costs(
    session: AsyncSession, *conditions: Any, limit: int | None = None
) -> list[tuple[UsageEventRow, int | None, str | None]]:
    """Events with their reconciled actual (nanos, currency), or ``None`` if not invoiced."""
    query = (
        select(UsageEventRow)
        .where(*conditions)
        .order_by(UsageEventRow.occurred_at, UsageEventRow.event_id)
    )
    events = (await session.execute(query.limit(limit))).scalars().all()
    ids = select(UsageEventRow.event_id).where(*conditions)
    actuals: dict[str, tuple[int, str]] = {}
    for line in (
        await session.execute(
            select(UsageReconciliationRow).where(UsageReconciliationRow.event_id.in_(ids))
        )
    ).scalars():
        previous = actuals.get(line.event_id, (0, line.currency))[0]
        actuals[line.event_id] = (previous + line.actual_nanos, line.currency)
    return [(e, *actuals.get(e.event_id, (None, None))) for e in events]


async def evaluate_budgets(
    session: AsyncSession, provider_id: str, billing_period: str
) -> tuple[int, ...]:
    """Store newly crossed thresholds once per budget and month; returns them as signals."""
    budgets = (
        (
            await session.execute(
                select(UsageBudgetRow).where(UsageBudgetRow.provider_id == provider_id)
            )
        )
        .scalars()
        .all()
    )
    if not budgets:
        return ()
    costs = await event_costs(
        session,
        UsageEventRow.provider_id == provider_id,
        UsageEventRow.billing_period == billing_period,
    )
    crossed: list[int] = []
    for budget in budgets:
        spent, lower_bound = 0, False
        for event, actual, actual_currency in costs:
            amount = event.estimated_nanos if actual is None else actual
            currency = event.currency if actual is None else actual_currency
            if amount is None or currency != budget.currency:
                lower_bound = True
            else:
                spent += amount
        for threshold in budget.thresholds:
            if spent * 100 < budget.limit_nanos * threshold:
                continue
            if await insert_ignore(
                session,
                BudgetAlertRow,
                {
                    "budget_id": budget.id,
                    "billing_period": billing_period,
                    "threshold_percent": threshold,
                    "observed_nanos": spent,
                    "lower_bound": lower_bound,
                    "created_at": datetime.now(UTC),
                },
            ):
                log.warning(
                    "cims budget threshold budget=%s period=%s percent=%s",
                    budget.id,
                    billing_period,
                    threshold,
                )
                crossed.append(threshold)
    return tuple(crossed)
