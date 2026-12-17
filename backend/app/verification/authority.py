"""Per-domain source authority, statuses, legal transitions and freshness (decision I1).

Freshness limits are proposed defaults; product owners must confirm them.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import timedelta
from enum import StrEnum


class Domain(StrEnum):
    BOOKING_STATUS = "booking_status"
    REFUND = "refund"
    PAYMENT = "payment"
    CANCELLATION = "cancellation"
    POLICY = "policy"
    GROCERY_ORDER = "grocery_order"
    UTILITY_BILL = "utility_bill"


class SourceKind(StrEnum):
    PROVIDER_API = "provider_api"
    PAYMENT_GATEWAY_API = "payment_gateway_api"
    MERCHANT_API = "merchant_api"
    BILLER_API = "biller_api"
    AUTH_PORTAL = "auth_portal"
    OFFICIAL_WEB = "official_web"
    CONFIRMATION_MESSAGE = "confirmation_message"
    USER_EVIDENCE = "user_evidence"


@dataclass(frozen=True, slots=True)
class Rank:
    priority: int
    authoritative: bool


@dataclass(frozen=True, slots=True)
class DomainRule:
    sources: dict[SourceKind, Rank]
    statuses: frozenset[str]  # empty: free-form value (policy text)
    transitions: frozenset[tuple[str, str]]  # (older, newer) pairs that are not conflicts
    max_age: timedelta
    consequential_max_age: timedelta = timedelta(seconds=60)


def _ladder(*authoritative: SourceKind) -> dict[SourceKind, Rank]:
    """Authoritative sources in order, then official messages, then user evidence."""
    ranks = {kind: Rank(n, True) for n, kind in enumerate(authoritative, 1)}
    ranks[SourceKind.CONFIRMATION_MESSAGE] = Rank(len(authoritative) + 1, False)
    ranks[SourceKind.USER_EVIDENCE] = Rank(len(authoritative) + 2, False)
    return ranks


def _pairs(spec: str) -> frozenset[tuple[str, str]]:
    return frozenset((a, b) for a, b in (item.split(">") for item in spec.split()))


API, GATEWAY = SourceKind.PROVIDER_API, SourceKind.PAYMENT_GATEWAY_API
PORTAL = SourceKind.AUTH_PORTAL

RULES: dict[Domain, DomainRule] = {
    Domain.BOOKING_STATUS: DomainRule(
        _ladder(API, PORTAL),
        frozenset({"pending", "confirmed", "cancelled", "completed"}),
        _pairs(
            "pending>confirmed pending>cancelled pending>completed "
            "confirmed>cancelled confirmed>completed"
        ),
        timedelta(minutes=5),
    ),
    Domain.REFUND: DomainRule(
        _ladder(GATEWAY, API, PORTAL),
        frozenset({"not_initiated", "initiated", "processed", "failed"}),
        _pairs(
            "not_initiated>initiated not_initiated>processed initiated>processed initiated>failed"
        ),
        timedelta(hours=1),
    ),
    Domain.PAYMENT: DomainRule(
        _ladder(GATEWAY, PORTAL),
        frozenset({"pending", "success", "failed", "reversed"}),
        _pairs("pending>success pending>failed pending>reversed success>reversed"),
        timedelta(minutes=5),
    ),
    Domain.CANCELLATION: DomainRule(
        _ladder(API, PORTAL),
        frozenset({"requested", "cancelled", "rejected"}),
        _pairs("requested>cancelled requested>rejected"),
        timedelta(minutes=5),
    ),
    Domain.POLICY: DomainRule(
        {
            SourceKind.OFFICIAL_WEB: Rank(1, True),
            API: Rank(2, True),
            SourceKind.USER_EVIDENCE: Rank(3, False),
        },
        frozenset(),
        frozenset(),
        timedelta(hours=24),
        timedelta(hours=1),
    ),
    Domain.GROCERY_ORDER: DomainRule(
        _ladder(SourceKind.MERCHANT_API, PORTAL),
        frozenset({"placed", "confirmed", "delivered", "cancelled"}),
        _pairs(
            "placed>confirmed placed>delivered placed>cancelled "
            "confirmed>delivered confirmed>cancelled"
        ),
        timedelta(minutes=2),
    ),
    Domain.UTILITY_BILL: DomainRule(
        _ladder(SourceKind.BILLER_API, PORTAL),
        frozenset({"unpaid", "overdue", "paid"}),
        _pairs("unpaid>paid unpaid>overdue overdue>paid"),
        timedelta(minutes=15),
    ),
}
