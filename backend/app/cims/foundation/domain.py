"""Typed CIMS provider and operation routing contracts. Unknown policy values fail closed."""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any


class RouteType(StrEnum):
    API = "api"
    BROWSER = "browser"


class IntegrationStatus(StrEnum):
    DISCOVERED = "discovered"
    CONFIGURED = "configured"
    VERIFYING = "verifying"
    ACTIVE = "active"
    DEGRADED = "degraded"
    SUSPENDED = "suspended"
    DISABLED = "disabled"


class LegalStatus(StrEnum):
    ALLOWED = "allowed"
    PENDING = "pending"
    RESTRICTED = "restricted"
    PROHIBITED = "prohibited"
    UNKNOWN = "unknown"


class DecisionOutcome(StrEnum):
    SELECTED = "selected"
    MANUAL_REQUIRED = "manual_required"


class TransportOutcome(StrEnum):
    """Provider-call transport result. ACCEPTED is not proof that the operation succeeded."""

    ACCEPTED = "accepted"
    REJECTED = "rejected"
    FAILED = "failed"
    UNCERTAIN = "uncertain"


@dataclass(frozen=True, slots=True)
class OperationRoute:
    provider_id: str
    operation_id: str
    route_type: RouteType
    available: bool
    authorized: bool
    compatible: bool
    healthy: bool
    credentials_ready: bool
    approval_satisfied: bool
    provider_status: IntegrationStatus = IntegrationStatus.DISCOVERED
    legal_status: LegalStatus = LegalStatus.UNKNOWN
    browser_permission: LegalStatus = LegalStatus.UNKNOWN
    suitability: float = 0.5
    reliability: float = 0.5
    cost_score: float = 0.5
    restrictions: tuple[str, ...] = ()
    metadata: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        for value in (self.provider_id, self.operation_id):
            if not isinstance(value, str) or not value.strip():
                raise ValueError("provider_id and operation_id are required")
        for name in ("suitability", "reliability", "cost_score"):
            score = getattr(self, name)
            if not math.isfinite(score) or not 0 <= score <= 1:
                raise ValueError(f"{name} must be a finite number between 0 and 1")


@dataclass(frozen=True, slots=True)
class RouteDecision:
    outcome: DecisionOutcome
    provider_id: str | None
    operation_id: str
    route_type: RouteType | None
    reason_codes: tuple[str, ...]
    rejected_candidates: tuple[dict[str, Any], ...]
    correlation_id: str


@dataclass(frozen=True, slots=True)
class GatewayResult:
    status: TransportOutcome
    provider_id: str
    operation_id: str
    route_type: RouteType
    correlation_id: str
    data: dict[str, Any] = field(default_factory=dict)
    provider_reference: str | None = None
    retry_after_seconds: float | None = None
