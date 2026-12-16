"""CIMS ``capability_handler`` for the NEIA bridge (Integration, Step 1).

``async (origin, operation) -> camelCase decision | None``

A decision comes only from a reviewed provider record in a ``CapabilityReviewStore``.
``CIMSProviderRegistry`` (``app/cims/tool_gateway.py``) is an execution binding, not a
capability review record, and is deliberately not used here. This module invents no
provider, origin or "reviewed" status: with an empty store every lookup is ``None``.

Fail closed: unknown or malformed origin, unknown operation, a record that is not
``reviewed``, a reviewed record without ``reviewed_at`` / ``reviewed_by``, a review older than
``MAX_REVIEW_AGE`` (90 days, checked HERE on every lookup, so a delayed expiry job cannot let a
stale review through), more than one reviewed record for the origin, a malformed record, a store
error and a store timeout all return ``None``. The bridge then validates the decision again
with ``validate_cims_decision``; this handler does not replace that check.
"""

from __future__ import annotations

import asyncio
import logging
import uuid
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, Final, Protocol

from app.neia.security import NEIASecurityError, _normalize_http_origin

_LOG = logging.getLogger(__name__)

# Shorter than the 10 s CIMS timeout on the Node side, so Python answers (None) first.
DEFAULT_LOOKUP_TIMEOUT: Final = 8.0
REVIEWED: Final = "reviewed"
# Owner decision 3: a review is valid for at most 90 days and is never renewed automatically.
MAX_REVIEW_AGE: Final = timedelta(days=90)


@dataclass(frozen=True, slots=True)
class CapabilityReview:
    """One reviewed (or not yet reviewed) provider capability record for an origin."""

    provider_ref: str
    origin: str
    automation: str
    route: str
    allowed_operations: tuple[str, ...]
    restricted_operations: tuple[str, ...]
    required_authentication: tuple[str, ...]
    human_steps: tuple[str, ...]
    limitations: tuple[str, ...]
    review_status: str
    reviewed_at: datetime | None = None
    policy_reference: str | None = None
    reviewed_by: str | uuid.UUID | None = None  # the administrator; never sent to the bridge


class CapabilityReviewStore(Protocol):
    """Source of review records. ``origin`` is already normalized (scheme://host[:port])."""

    async def reviews_for_origin(self, origin: str) -> Sequence[CapabilityReview]: ...


class ReviewedCapabilityHandler:
    """Pass as ``NEIABridge(capability_handler=ReviewedCapabilityHandler(store))``."""

    def __init__(
        self,
        store: CapabilityReviewStore,
        *,
        timeout: float = DEFAULT_LOOKUP_TIMEOUT,
        max_age: timedelta = MAX_REVIEW_AGE,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        if max_age <= timedelta(0) or max_age > MAX_REVIEW_AGE:
            raise ValueError("max_age must be between 0 and 90 days")
        self._store = store
        self._timeout = timeout
        self._max_age = max_age
        self._clock = clock or (lambda: datetime.now(UTC))

    async def __call__(self, origin: str, operation: str) -> dict[str, Any] | None:
        try:
            return await asyncio.wait_for(self._lookup(origin, operation), self._timeout)
        except NEIASecurityError as error:
            _LOG.warning("NEIA capability lookup denied: %s", error.code)
        except TimeoutError:
            _LOG.warning("NEIA capability lookup denied: timeout")
        except Exception as error:  # store text may hold secrets: only the type is logged
            _LOG.warning("NEIA capability lookup denied: %s", type(error).__name__)
        return None

    async def _lookup(self, origin: object, operation: object) -> dict[str, Any] | None:
        if not isinstance(origin, str) or not isinstance(operation, str) or not operation.strip():
            return None
        normalized = _normalize_http_origin(origin, error_code="CIMS_REVIEW_REQUIRED")
        records = await self._store.reviews_for_origin(normalized)
        reviewed = [record for record in records if record.review_status == REVIEWED]
        if not reviewed:
            return None  # unknown origin, or only pending / expired reviews
        if len(reviewed) > 1:
            _LOG.warning("NEIA capability lookup denied: ambiguous reviewed records")
            return None
        record = reviewed[0]
        if not self._fresh(record):
            _LOG.warning("NEIA capability lookup denied: review expired or incomplete")
            return None
        decision = _decision(record)  # a malformed record raises and is denied
        if _normalize_http_origin(record.origin, error_code="CIMS_REVIEW_REQUIRED") != normalized:
            return None
        if operation not in record.allowed_operations or operation in record.restricted_operations:
            return None
        return decision

    def _fresh(self, record: CapabilityReview) -> bool:
        """Reviewed by a named administrator, at a real time, no older than ``max_age``."""
        reviewer, reviewed_at = record.reviewed_by, record.reviewed_at
        if isinstance(reviewer, uuid.UUID):
            has_reviewer = True
        else:
            has_reviewer = isinstance(reviewer, str) and bool(reviewer.strip())
        if not has_reviewer or not isinstance(reviewed_at, datetime) or reviewed_at.tzinfo is None:
            return False
        now = self._clock()
        if now.tzinfo is None:
            return False
        # A review dated in the future is as untrustworthy as an old one.
        return timedelta(0) <= now - reviewed_at < self._max_age


def _texts(value: object) -> list[str]:
    if not isinstance(value, (tuple, list)) or not all(isinstance(item, str) for item in value):
        raise NEIASecurityError("CIMS_LOOKUP_MALFORMED")
    return list(value)


def _text(value: object) -> str:
    if not isinstance(value, str) or not value.strip():
        raise NEIASecurityError("CIMS_LOOKUP_MALFORMED")
    return value


def _decision(record: CapabilityReview) -> dict[str, Any]:
    decision: dict[str, Any] = {
        "providerRef": _text(record.provider_ref),
        "origin": _text(record.origin),
        "automation": _text(record.automation),
        "allowedOperations": _texts(record.allowed_operations),
        "restrictedOperations": _texts(record.restricted_operations),
        "requiredAuthentication": _texts(record.required_authentication),
        "route": _text(record.route),
        "humanSteps": _texts(record.human_steps),
        "limitations": _texts(record.limitations),
        "reviewStatus": _text(record.review_status),
    }
    if record.policy_reference is not None:
        decision["policyReference"] = _text(record.policy_reference)
    if record.reviewed_at is not None:
        if not isinstance(record.reviewed_at, datetime) or record.reviewed_at.tzinfo is None:
            raise NEIASecurityError("CIMS_LOOKUP_MALFORMED")
        decision["reviewedAt"] = record.reviewed_at.isoformat()
    return decision
