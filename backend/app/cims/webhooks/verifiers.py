"""Provider signature verification adapters and secret references.

Only protocols that are actually known get an adapter. Everything else resolves to "no
verifier" and the gateway rejects the callback. Test doubles must set ``production = False``;
the registry refuses them unless a test opts in.
"""

from __future__ import annotations

import os
import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Final, Protocol

from app.cims.razorpay_contract import verify_webhook

_SECRET_REF: Final = re.compile(r"env:(CIMS_WEBHOOK_SECRET_[A-Z0-9_]{1,80})")


@dataclass(frozen=True, slots=True)
class ExtractedEvent:
    event_id: str
    event_type: str
    occurred_at: datetime | None = None
    entity_ref: str | None = None


class SignatureVerifier(Protocol):
    name: str
    production: bool
    # False when the event id is not covered by the signature: the body hash then dedups.
    event_id_signed: bool
    # True when ``occurred_at`` comes from signed data.
    timestamp_supported: bool

    def verify(self, body: bytes, headers: Mapping[str, str], secret: str) -> bool: ...

    def extract(
        self, payload: Mapping[str, Any], headers: Mapping[str, str]
    ) -> ExtractedEvent | None: ...


class RazorpayVerifier:
    """Uses the contract already in this repository (HMAC-SHA256 of the raw body)."""

    name = "razorpay_hmac_sha256"
    production = True
    event_id_signed = False
    timestamp_supported = True

    def verify(self, body: bytes, headers: Mapping[str, str], secret: str) -> bool:
        return verify_webhook(body, headers.get("x-razorpay-signature", ""), secret)

    def extract(
        self, payload: Mapping[str, Any], headers: Mapping[str, str]
    ) -> ExtractedEvent | None:
        event_type = payload.get("event")
        event_id = headers.get("x-razorpay-event-id", "")
        entities = payload.get("payload")
        if not isinstance(event_type, str) or not isinstance(entities, Mapping) or not event_id:
            return None
        occurred = None
        created = payload.get("created_at")
        if isinstance(created, int) and not isinstance(created, bool):
            try:
                occurred = datetime.fromtimestamp(created, tz=UTC)
            except (OverflowError, OSError, ValueError):
                return None
        entity_ref = None
        for item in entities.values():
            entity = item.get("entity") if isinstance(item, Mapping) else None
            if isinstance(entity, Mapping) and isinstance(entity.get("id"), str):
                entity_ref = entity["id"][:128]
                break
        return ExtractedEvent(event_id, event_type, occurred, entity_ref)


class VerifierRegistry:
    def __init__(self, *verifiers: SignatureVerifier, allow_non_production: bool = False) -> None:
        self._verifiers: dict[str, SignatureVerifier] = {}
        for verifier in verifiers:
            if not verifier.production and not allow_non_production:
                raise ValueError("a test verifier cannot be registered for production")
            self._verifiers[verifier.name] = verifier

    def get(self, name: str) -> SignatureVerifier | None:
        return self._verifiers.get(name)


def default_verifiers() -> VerifierRegistry:
    return VerifierRegistry(RazorpayVerifier())


class SecretResolver(Protocol):
    def resolve(self, ref: str) -> str | None: ...


def valid_secret_ref(ref: str) -> bool:
    return _SECRET_REF.fullmatch(ref) is not None


class EnvSecretResolver:
    """``env:CIMS_WEBHOOK_SECRET_*`` only, so a row cannot point at other process secrets."""

    def resolve(self, ref: str) -> str | None:
        match = _SECRET_REF.fullmatch(ref)
        return (os.environ.get(match.group(1)) or None) if match else None
