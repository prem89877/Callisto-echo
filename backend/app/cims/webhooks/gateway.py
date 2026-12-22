"""CM9 central inbound webhook gateway.

Order matters: limits, then signature over the raw bytes, and only then parsing. Rejected
(unauthenticated) calls are never stored. Authentic but unusable events are quarantined.
An accepted receipt and its outbox row are written in one transaction; the caller commits.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
import uuid
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any, Final

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.cims.db_util import insert_ignore
from app.cims.razorpay_contract import valid_event_id
from app.cims.redaction import AdminAccessPort, redact, require_admin
from app.cims.webhooks.verifiers import (
    ExtractedEvent,
    SecretResolver,
    VerifierRegistry,
    valid_secret_ref,
)
from app.db.models.cims_webhooks_usage import (
    WebhookEndpointRow,
    WebhookOutboxRow,
    WebhookReceiptRow,
)

log = logging.getLogger("callisto.audit")

MAX_BODY_BYTES: Final = 256_000
MAX_FUTURE_SECONDS: Final = 300
TARGET_MODULES: Final = frozenset({"wore", "srem", "aasf", "aisl", "tome", "neia", "brem", "cims"})
_ENDPOINT_ID: Final = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}")


@dataclass(frozen=True, slots=True)
class EndpointSpec:
    endpoint_id: str
    provider_id: str
    verifier: str
    target_module: str
    secret_ref: str | None = None
    previous_secret_ref: str | None = None
    enabled: bool = False
    allowed_event_types: tuple[str, ...] = ()
    required_fields: tuple[str, ...] = ()
    data_fields: tuple[str, ...] = ()
    content_types: tuple[str, ...] = ("application/json",)
    max_body_bytes: int = MAX_BODY_BYTES
    max_age_seconds: int | None = None


@dataclass(frozen=True, slots=True)
class WebhookResult:
    outcome: str  # accepted | duplicate | conflict | quarantined | rejected
    http_status: int
    code: str = ""
    receipt_id: uuid.UUID | None = field(default=None)


async def register_endpoint(
    session: AsyncSession,
    spec: EndpointSpec,
    *,
    actor_id: str,
    access: AdminAccessPort | None,
    verifiers: VerifierRegistry,
) -> None:
    await require_admin(access, actor_id, "cims.webhook.configure")
    if not _ENDPOINT_ID.fullmatch(spec.endpoint_id):
        raise ValueError("invalid endpoint id")
    if spec.target_module not in TARGET_MODULES:
        raise ValueError("unknown target module")
    for ref in (spec.secret_ref, spec.previous_secret_ref):
        if ref is not None and not valid_secret_ref(ref):
            raise ValueError("secret_ref must be env:CIMS_WEBHOOK_SECRET_*, never a secret value")
    if not 0 < spec.max_body_bytes <= MAX_BODY_BYTES:
        raise ValueError("max_body_bytes out of range")
    if spec.max_age_seconds is not None and spec.max_age_seconds <= 0:
        raise ValueError("max_age_seconds must be positive")
    if spec.enabled and (
        verifiers.get(spec.verifier) is None
        or spec.secret_ref is None
        or not spec.allowed_event_types
    ):
        raise ValueError("enabling needs a known verifier, a secret_ref and allowed event types")
    row = await session.get(WebhookEndpointRow, spec.endpoint_id)
    if row is None:
        row = WebhookEndpointRow(id=spec.endpoint_id)
        session.add(row)
    elif row.provider_id != spec.provider_id:
        raise ValueError("an endpoint cannot move to another provider")
    row.provider_id = spec.provider_id
    row.verifier = spec.verifier
    row.secret_ref = spec.secret_ref
    row.previous_secret_ref = spec.previous_secret_ref
    row.target_module = spec.target_module
    row.enabled = spec.enabled
    row.config = {
        "allowed_event_types": list(spec.allowed_event_types),
        "required_fields": list(spec.required_fields),
        "data_fields": list(spec.data_fields),
        "content_types": list(spec.content_types),
        "max_body_bytes": spec.max_body_bytes,
        "max_age_seconds": spec.max_age_seconds,
    }
    row.updated_by = actor_id
    row.updated_at = datetime.now(UTC)
    await session.flush()


def _lookup(payload: Mapping[str, Any], path: str) -> tuple[bool, Any]:
    current: Any = payload
    for part in path.split("."):
        if not isinstance(current, Mapping) or part not in current:
            return False, None
        current = current[part]
    return True, current


class WebhookGateway:
    def __init__(self, verifiers: VerifierRegistry, secrets: SecretResolver) -> None:
        self._verifiers = verifiers
        self._secrets = secrets

    def _reject(self, endpoint_id: str, status: int, code: str) -> WebhookResult:
        # Only fixed codes and the endpoint id: never headers, bodies or signatures.
        log.warning("cims webhook rejected endpoint=%s code=%s", endpoint_id[:64], code)
        return WebhookResult("rejected", status, code)

    async def max_body_bytes(self, session: AsyncSession, endpoint_id: str) -> int:
        row = await session.get(WebhookEndpointRow, endpoint_id)
        return int(row.config["max_body_bytes"]) if row else MAX_BODY_BYTES

    async def receive(
        self,
        session: AsyncSession,
        endpoint_id: str,
        headers: Mapping[str, str],
        body: bytes,
        *,
        now: datetime | None = None,
    ) -> WebhookResult:
        now = now or datetime.now(UTC)
        headers = {k.lower(): v for k, v in headers.items()}
        endpoint = await session.get(WebhookEndpointRow, endpoint_id)
        if endpoint is None:
            return self._reject(endpoint_id, 404, "endpoint_unknown")
        if not endpoint.enabled:
            return self._reject(endpoint_id, 503, "endpoint_disabled")
        config = endpoint.config
        if len(body) > int(config["max_body_bytes"]):
            return self._reject(endpoint_id, 413, "body_too_large")
        content_type = headers.get("content-type", "").split(";")[0].strip().lower()
        if content_type not in config["content_types"]:
            return self._reject(endpoint_id, 415, "content_type_not_allowed")
        verifier = self._verifiers.get(endpoint.verifier)
        if verifier is None:
            return self._reject(endpoint_id, 503, "verifier_unsupported")
        secrets = [
            secret
            for ref in (endpoint.secret_ref, endpoint.previous_secret_ref)
            if ref and (secret := self._secrets.resolve(ref))
        ]
        if not secrets:
            return self._reject(endpoint_id, 503, "secret_unconfigured")
        if not any(verifier.verify(body, headers, secret) for secret in secrets):
            return self._reject(endpoint_id, 401, "invalid_signature")
        try:
            payload = json.loads(body)
        except (UnicodeDecodeError, ValueError, RecursionError):
            return self._reject(endpoint_id, 400, "malformed_payload")
        if not isinstance(payload, dict):
            return self._reject(endpoint_id, 400, "malformed_payload")
        event = verifier.extract(payload, headers)
        if (
            event is None
            or not valid_event_id(event.event_id)
            or not event.event_type
            or len(event.event_type) > 64
        ):
            return self._reject(endpoint_id, 400, "invalid_event")

        reason = None
        max_age = config.get("max_age_seconds")
        if event.event_type not in config["allowed_event_types"]:
            reason = "event_type_not_allowed"
        elif not all(_lookup(payload, path)[0] for path in config["required_fields"]):
            reason = "schema_mismatch"
        elif verifier.timestamp_supported and max_age is not None:
            if event.occurred_at is None:
                reason = "timestamp_missing"
            elif now - event.occurred_at > timedelta(seconds=max_age):
                reason = "stale_event"
            elif event.occurred_at - now > timedelta(seconds=MAX_FUTURE_SECONDS):
                reason = "future_event"
        return await self._store(
            session, endpoint, event, payload, body, verifier.event_id_signed, reason, now
        )

    async def _store(
        self,
        session: AsyncSession,
        endpoint: WebhookEndpointRow,
        event: ExtractedEvent,
        payload: Mapping[str, Any],
        body: bytes,
        event_id_signed: bool,
        reason: str | None,
        now: datetime,
    ) -> WebhookResult:
        payload_sha = hashlib.sha256(body).hexdigest()
        dedup = hashlib.sha256(event.event_id.encode()).hexdigest()
        if not event_id_signed:
            # A replay with a fresh unsigned id still has the same signed bytes.
            dedup = payload_sha
        data = {}
        if reason is None:
            for path in endpoint.config["data_fields"]:
                found, value = _lookup(payload, path)
                if found:
                    data[path] = redact({path.rsplit(".", 1)[-1]: value}).popitem()[1]
        out_of_order = False
        if event.entity_ref and event.occurred_at:
            newer = await session.execute(
                select(WebhookReceiptRow.id)
                .where(
                    WebhookReceiptRow.endpoint_id == endpoint.id,
                    WebhookReceiptRow.entity_ref == event.entity_ref,
                    WebhookReceiptRow.occurred_at > event.occurred_at,
                    WebhookReceiptRow.status != "quarantined",
                )
                .limit(1)
            )
            out_of_order = newer.first() is not None
        receipt_id = uuid.uuid4()
        inserted = await insert_ignore(
            session,
            WebhookReceiptRow,
            {
                "id": receipt_id,
                "endpoint_id": endpoint.id,
                "provider_id": endpoint.provider_id,
                "event_id": event.event_id,
                "dedup_hash": dedup,
                "payload_sha256": payload_sha,
                "event_type": event.event_type,
                "entity_ref": event.entity_ref,
                "occurred_at": event.occurred_at,
                "received_at": now,
                "status": "quarantined" if reason else "accepted",
                "reason_code": reason,
                "out_of_order": out_of_order,
                "data": data,
            },
        )
        if not inserted:
            return await self._duplicate(session, endpoint.id, event.event_id, payload_sha)
        if reason:
            log.warning("cims webhook quarantined endpoint=%s code=%s", endpoint.id, reason)
            return WebhookResult("quarantined", 202, reason, receipt_id)
        await insert_ignore(
            session,
            WebhookOutboxRow,
            {
                "receipt_id": receipt_id,
                "target_module": endpoint.target_module,
                "status": "pending",
                "attempts": 0,
                "next_attempt_at": now,
            },
        )
        return WebhookResult("accepted", 200, receipt_id=receipt_id)

    async def _duplicate(
        self, session: AsyncSession, endpoint_id: str, event_id: str, payload_sha: str
    ) -> WebhookResult:
        same_id = (
            await session.execute(
                select(WebhookReceiptRow).where(
                    WebhookReceiptRow.endpoint_id == endpoint_id,
                    WebhookReceiptRow.event_id == event_id,
                )
            )
        ).scalar_one_or_none()
        if same_id is not None and same_id.payload_sha256 != payload_sha:
            log.warning("cims webhook event id reused endpoint=%s", endpoint_id)
            return WebhookResult("conflict", 409, "event_id_payload_mismatch", same_id.id)
        return WebhookResult("duplicate", 200, receipt_id=same_id.id if same_id else None)
