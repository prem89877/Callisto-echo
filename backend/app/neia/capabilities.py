"""CIMS ``capability_handler`` for the NEIA bridge (Integration, Step 1).

``async (origin, operation) -> camelCase decision | None``

A decision comes only from a reviewed provider record in a ``CapabilityReviewStore``.
``CIMSProviderRegistry`` (``app/cims/tool_gateway.py``) is an execution binding, not a
capability review record, and is deliberately not used here. This module invents no
provider, origin or "reviewed" status: with an empty store every lookup is ``None``.

Fail closed: unknown or malformed origin, unknown operation, a record that is not
``reviewed``, more than one reviewed record for the origin, a malformed record, a store
error and a store timeout all return ``None``. The bridge then validates the decision again
with ``validate_cims_decision``; this handler does not replace that check.
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Final, Protocol

from app.neia.security import NEIASecurityError, _normalize_http_origin

_LOG = logging.getLogger(__name__)

# Shorter than the 10 s CIMS timeout on the Node side, so Python answers (None) first.
DEFAULT_LOOKUP_TIMEOUT: Final = 8.0
REVIEWED: Final = "reviewed"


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


class CapabilityReviewStore(Protocol):
    """Source of review records. ``origin`` is already normalized (scheme://host[:port])."""

    async def reviews_for_origin(self, origin: str) -> Sequence[CapabilityReview]: ...


class ReviewedCapabilityHandler:
    """Pass as ``NEIABridge(capability_handler=ReviewedCapabilityHandler(store))``."""

    def __init__(
        self, store: CapabilityReviewStore, *, timeout: float = DEFAULT_LOOKUP_TIMEOUT
    ) -> None:
        self._store = store
        self._timeout = timeout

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
        decision = _decision(record)  # a malformed record raises and is denied
        if _normalize_http_origin(record.origin, error_code="CIMS_REVIEW_REQUIRED") != normalized:
            return None
        if operation not in record.allowed_operations or operation in record.restricted_operations:
            return None
        return decision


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
