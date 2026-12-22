"""Availability-based provider+operation route selection; no API/browser preference."""

from __future__ import annotations

import math
import uuid
from collections.abc import Callable, Iterable

from app.cims.foundation.domain import (
    DecisionOutcome,
    IntegrationStatus,
    LegalStatus,
    OperationRoute,
    RouteDecision,
    RouteType,
)


class OperationRouter:
    def __init__(
        self,
        *,
        rate_limit_available: Callable[[str, str], bool] | None = None,
        suitability_weight: float = 0.4,
        reliability_weight: float = 0.4,
        cost_weight: float = 0.2,
    ) -> None:
        weights = (suitability_weight, reliability_weight, cost_weight)
        if any(not math.isfinite(w) or w < 0 for w in weights) or not math.isclose(
            sum(weights), 1.0
        ):
            raise ValueError("routing weights must be finite, non-negative and sum to 1")
        # Fail closed: without a wired rate-limit manager no automated route is selected.
        self._rate_limit_available = rate_limit_available or (lambda _p, _o: False)
        self._weights = weights

    def _rejection_reasons(
        self,
        route: OperationRoute,
        operation_id: str,
        rate_limit_available: Callable[[str, str], bool],
    ) -> list[str]:
        checks = (
            (route.operation_id != operation_id, "OPERATION_MISMATCH"),
            (route.provider_status != IntegrationStatus.ACTIVE, "PROVIDER_NOT_ACTIVE"),
            (not route.available, "ROUTE_UNAVAILABLE"),
            (not route.authorized, "AASF_AUTHORIZATION_MISSING"),
            (not route.compatible, "COMPATIBILITY_UNVERIFIED"),
            (not route.healthy, "ROUTE_UNHEALTHY"),
            (not route.credentials_ready, "CREDENTIALS_NOT_READY"),
            (not route.approval_satisfied, "APPROVAL_REQUIRED"),
            (route.legal_status != LegalStatus.ALLOWED, "LEGAL_PERMISSION_NOT_ALLOWED"),
            (
                route.route_type == RouteType.BROWSER
                and route.browser_permission != LegalStatus.ALLOWED,
                "BROWSER_AUTOMATION_NOT_PERMITTED",
            ),
        )
        reasons = [code for failed, code in checks if failed]
        if not rate_limit_available(route.provider_id, operation_id):
            reasons.append("RATE_LIMIT_UNAVAILABLE")
        return reasons

    def decide(
        self,
        operation_id: str,
        candidates: Iterable[OperationRoute],
        *,
        correlation_id: str | None = None,
        side_effecting: bool = False,
        previous_route: tuple[str, RouteType] | None = None,
        reconciliation_confirmed: bool = False,
        rate_limit_available: Callable[[str, str], bool] | None = None,
    ) -> RouteDecision:
        """Select a route.

        For a side-effecting operation that already used ``previous_route``, a different
        route is never chosen unless external state was reconciled.
        """
        if not isinstance(operation_id, str) or not operation_id.strip():
            raise ValueError("operation_id is required")
        correlation_id = correlation_id or str(uuid.uuid4())
        accepted: list[OperationRoute] = []
        rejected: list[dict[str, str]] = []
        for candidate in candidates:
            reasons = self._rejection_reasons(
                candidate, operation_id, rate_limit_available or self._rate_limit_available
            )
            if reasons:
                rejected.append(
                    {
                        "provider_id": candidate.provider_id,
                        "route_type": candidate.route_type.value,
                        "reason_codes": ",".join(reasons),
                    }
                )
            else:
                accepted.append(candidate)

        def manual(reason: str) -> RouteDecision:
            return RouteDecision(
                DecisionOutcome.MANUAL_REQUIRED,
                None,
                operation_id,
                None,
                (reason,),
                tuple(rejected),
                correlation_id,
            )

        if not accepted:
            return manual("NO_PERMITTED_AUTOMATED_ROUTE")
        reason = "HIGHEST_CONFIGURED_SUITABILITY_RELIABILITY_COST_SCORE"
        if side_effecting and previous_route is not None and not reconciliation_confirmed:
            accepted = [c for c in accepted if (c.provider_id, c.route_type) == previous_route]
            if not accepted:
                return manual("SIDE_EFFECT_RECONCILIATION_REQUIRED_FOR_ROUTE_SWITCH")
            reason = "PREVIOUS_ROUTE_RETAINED_PENDING_RECONCILIATION"
        # Route type carries no weight; the tie-break below is only for determinism.
        suitability_weight, reliability_weight, cost_weight = self._weights
        winner = max(
            accepted,
            key=lambda c: (
                c.suitability * suitability_weight
                + c.reliability * reliability_weight
                + c.cost_score * cost_weight,
                c.provider_id,
                c.route_type.value,
            ),
        )
        return RouteDecision(
            DecisionOutcome.SELECTED,
            winner.provider_id,
            operation_id,
            winner.route_type,
            (reason,),
            tuple(rejected),
            correlation_id,
        )
