"""Admin-gated usage reports and export. Currencies are never added together."""

from __future__ import annotations

import csv
import io
import re
from dataclasses import dataclass
from decimal import Decimal
from typing import Final

from sqlalchemy.ext.asyncio import AsyncSession

from app.cims.redaction import AdminAccessPort, redact_text, require_admin
from app.cims.usage.ledger import NANOS, event_costs
from app.db.models.cims_webhooks_usage import UsageEventRow

MAX_EXPORT_ROWS: Final = 10_000
_PERIOD: Final = re.compile(r"\d{4}-(0[1-9]|1[0-2])")


@dataclass(frozen=True, slots=True)
class MonthlyLine:
    provider_id: str
    currency: str | None
    events: int
    estimated: Decimal  # estimates of all events, lower bound if unknown_events > 0
    actual: Decimal  # invoice-reconciled only
    reconciled_events: int
    unknown_events: int  # neither estimated nor invoiced


def _period(value: str) -> str:
    if not _PERIOD.fullmatch(value):
        raise ValueError("billing period must be YYYY-MM")
    return value


async def monthly_summary(
    session: AsyncSession,
    billing_period: str,
    *,
    actor_id: str,
    access: AdminAccessPort | None,
) -> list[MonthlyLine]:
    await require_admin(access, actor_id, "cims.usage.read")
    costs = await event_costs(session, UsageEventRow.billing_period == _period(billing_period))
    totals: dict[tuple[str, str | None], list[int]] = {}
    for event, actual, actual_currency in costs:
        key = (event.provider_id, event.currency or actual_currency)
        total = totals.setdefault(key, [0, 0, 0, 0, 0])
        total[0] += 1
        total[1] += event.estimated_nanos or 0
        total[2] += actual or 0
        total[3] += actual is not None
        total[4] += actual is None and event.estimated_nanos is None
    return [
        MonthlyLine(
            provider_id=provider,
            currency=currency,
            events=t[0],
            estimated=Decimal(t[1]) / NANOS,
            actual=Decimal(t[2]) / NANOS,
            reconciled_events=t[3],
            unknown_events=t[4],
        )
        for (provider, currency), t in sorted(
            totals.items(), key=lambda item: (item[0][0], item[0][1] or "")
        )
    ]


def _cell(value: object) -> str:
    text = "" if value is None else redact_text(str(value))
    return "'" + text if text.startswith(("=", "+", "-", "@", "\t")) else text


def _money(nanos: int | None) -> str:
    return "unknown" if nanos is None else format(Decimal(nanos) / NANOS, "f")


async def export_csv(
    session: AsyncSession,
    billing_period: str,
    *,
    actor_id: str,
    access: AdminAccessPort | None,
) -> str:
    """CSV without subject refs or metadata. Refuses to truncate silently."""
    await require_admin(access, actor_id, "cims.usage.export")
    costs = await event_costs(
        session,
        UsageEventRow.billing_period == _period(billing_period),
        limit=MAX_EXPORT_ROWS + 1,
    )
    if len(costs) > MAX_EXPORT_ROWS:
        raise ValueError("export is too large; narrow it before exporting")
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(
        "event_id provider operation route category status quantity unit occurred_at currency "
        "estimated actual pricing_version correlation_id".split()
    )
    for event, actual, actual_currency in costs:
        writer.writerow(
            [
                _cell(v)
                for v in (
                    event.event_id,
                    event.provider_id,
                    event.operation_id,
                    event.route_type,
                    event.service_category,
                    event.status,
                )
            ]
            + [format(Decimal(event.quantity_micros) / 10**6, "f"), _cell(event.unit)]
            + [event.occurred_at.isoformat(), event.currency or actual_currency or ""]
            + [_money(event.estimated_nanos), _money(actual)]
            + [_cell(event.pricing_version), _cell(event.correlation_id)]
        )
    return out.getvalue()
