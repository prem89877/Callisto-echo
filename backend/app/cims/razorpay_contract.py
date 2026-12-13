"""Razorpay webhook contract helpers. No payment route or execution is enabled by this module.

The MVP intentionally requires the user to pay on the merchant page. These helpers are
safe building blocks for a separately approved future provider integration; production
idempotency still requires a database uniqueness constraint and transaction.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from typing import Any

STATES = {
    "CREATED": {"PENDING", "PROCESSING", "SUCCESSFUL", "FAILED", "UNKNOWN"},
    "PENDING": {"PROCESSING", "SUCCESSFUL", "FAILED", "UNKNOWN"},
    "PROCESSING": {"SUCCESSFUL", "FAILED", "UNKNOWN"},
    "UNKNOWN": {"PENDING", "PROCESSING", "SUCCESSFUL", "FAILED", "REVERSED"},
    "SUCCESSFUL": {"REVERSED"},
    # A late provider authorization/capture can arrive after a local timeout/failure.
    "FAILED": {"SUCCESSFUL"},
    "REVERSED": set(),
}
PROVIDER_STATUS = {
    "created": "CREATED",
    "authorized": "PROCESSING",
    "captured": "SUCCESSFUL",
    "failed": "FAILED",
    "refunded": "REVERSED",
}
REQUIRED_PAYMENT_FIELDS = ("amount", "currency", "beneficiary", "reference")


def verify_webhook(raw_body: bytes, signature: str, secret: str) -> bool:
    """Verify X-Razorpay-Signature against the exact, unparsed request bytes."""
    if not isinstance(raw_body, bytes) or not secret or not signature:
        return False
    if len(signature) != 64 or any(ch not in "0123456789abcdefABCDEF" for ch in signature):
        return False
    expected = hmac.new(secret.encode(), raw_body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature.lower())


def parse_webhook_event(raw_body: bytes) -> dict[str, Any] | None:
    """Parse only a bounded JSON object after signature verification by the caller.

    This parser does not authenticate the event and must never be called as a substitute
    for ``verify_webhook``. It returns None for malformed or structurally unsafe payloads.
    """
    if not isinstance(raw_body, bytes) or not raw_body or len(raw_body) > 256_000:
        return None
    try:
        payload = json.loads(raw_body)
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None
    if not isinstance(payload, dict):
        return None
    event = payload.get("event")
    if not isinstance(event, str) or not event or len(event) > 128:
        return None
    payload_data = payload.get("payload")
    if not isinstance(payload_data, dict):
        return None
    return payload


def valid_event_id(event_id: str) -> bool:
    return (
        isinstance(event_id, str)
        and 1 <= len(event_id) <= 128
        and event_id.isascii()
        and event_id.isprintable()
    )


def next_state(current: str, provider_status: str) -> str:
    """Unknown states/statuses are rejected; valid out-of-order updates never go backwards."""
    if not isinstance(current, str) or current not in STATES:
        raise ValueError("Unknown current payment state")
    if not isinstance(provider_status, str):
        return current
    new = PROVIDER_STATUS.get(provider_status)
    return new if new in STATES[current] else current


def accept_event(event_id: str, seen: set[str]) -> bool:
    """In-memory helper for unit tests only; production requires DB uniqueness/locking."""
    if not valid_event_id(event_id) or event_id in seen:
        return False
    seen.add(event_id)
    return True


def payment_mismatches(approved: dict, actual: dict) -> list[str]:
    """Compare provider-fetched values to the approved snapshot; any mismatch blocks."""
    mismatches: list[str] = []
    for key in REQUIRED_PAYMENT_FIELDS:
        expected, received = approved.get(key), actual.get(key)
        if (
            expected is None
            or received is None
            or type(expected) is not type(received)
            or expected != received
        ):
            mismatches.append(key)
    return mismatches
