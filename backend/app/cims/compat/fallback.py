"""Controlled fallback over the CM1 router. It only decides; WORE executes and recovers."""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum

from sqlalchemy import select

from app.cims.foundation.domain import DecisionOutcome, RouteDecision, RouteType
from app.cims.foundation.ports import ReconciliationPort
from app.cims.foundation.registry import OperationRow
from app.cims.foundation.service import RoutingService


class FallbackOutcome(StrEnum):
    ROUTE_SELECTED = "route_selected"
    MANUAL_REQUIRED = "manual_required"
    MANUAL_RECONCILIATION_REQUIRED = "manual_reconciliation_required"
    ALREADY_APPLIED = "already_applied"


# Answers expected from WORE reconciliation. Anything else counts as uncertain.
NOT_APPLIED = "not_applied"
APPLIED = "applied"


@dataclass(frozen=True, slots=True)
class FallbackDecision:
    outcome: FallbackOutcome
    reason: str
    route: RouteDecision | None = None


class FallbackController:
    def __init__(
        self, routing: RoutingService, reconciliation: ReconciliationPort | None = None
    ) -> None:
        self._routing = routing
        self._reconciliation = reconciliation

    async def evaluate(
        self,
        operation_id: str,
        *,
        failed_route: tuple[str, RouteType],
        subject_id: str,
        correlation_id: str,
        idempotency_key: str | None = None,
    ) -> FallbackDecision:
        operations = list(
            await self._routing.session.scalars(
                select(OperationRow).where(OperationRow.operation_id == operation_id)
            )
        )
        exclude = {failed_route}
        side_effecting = not operations or any(o.side_effecting for o in operations)
        if side_effecting:
            stop = FallbackOutcome.MANUAL_RECONCILIATION_REQUIRED
            if not idempotency_key or self._reconciliation is None:
                return FallbackDecision(stop, "RECONCILIATION_OR_IDEMPOTENCY_MISSING")
            try:
                answer = await self._reconciliation.reconcile(
                    provider_id=failed_route[0],
                    operation_id=operation_id,
                    idempotency_key=idempotency_key,
                    correlation_id=correlation_id,
                )
            except Exception:
                return FallbackDecision(stop, "RECONCILIATION_FAILED")
            if answer == APPLIED:
                return FallbackDecision(FallbackOutcome.ALREADY_APPLIED, "DO_NOT_REPEAT")
            if answer != NOT_APPLIED:
                return FallbackDecision(stop, "PRIOR_OUTCOME_UNCERTAIN")
            exclude |= {
                (o.provider_id, kind)
                for o in operations
                if o.metadata_json.get("idempotency_supported") is not True
                for kind in RouteType
            }
        decision = await self._routing.decide_and_record(
            operation_id,
            subject_id=subject_id,
            correlation_id=correlation_id,
            reconciliation_confirmed=side_effecting,
            exclude=frozenset(exclude),
        )
        if decision.outcome != DecisionOutcome.SELECTED:
            return FallbackDecision(
                FallbackOutcome.MANUAL_REQUIRED, "NO_PERMITTED_ALTERNATIVE", decision
            )
        return FallbackDecision(FallbackOutcome.ROUTE_SELECTED, "ALTERNATIVE_ROUTE", decision)
