"""TOME-facing Google connector over the CIMS ``GoogleOperationPort``.

TOME holds no tokens, secrets or provider registry. The repository verifies no Google
operation id, scope or API path (NOT_SPECIFIED_IN_DOCUMENT), so the deployment must supply
the ``(resource, capability) -> CIMS operation_id`` map; with none, everything is disabled.

[PROPOSED] normalized reply data a CIMS Google adapter must return:

* object: ``external_id``, ``object_kind``, ``content_hash?``, ``changed_at?``, ``deleted?``
* page: ``changes`` (objects), ``next_page_token?``, ``next_cursor?``
* expired sync token: ``cursor_invalid: true``
* watch: ``channel_ref``, ``expires_at``
"""

import re
import uuid
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from app.cims.foundation.domain import TransportOutcome
from app.cims.module_ports import GoogleOperationPort
from app.shared_types.failures import FailureClass

RESOURCES: dict[str, tuple[str, ...]] = {
    "gmail": ("gmail_message", "gmail_thread"),
    "drive": ("drive_file",),
    "calendar": ("calendar_event",),
}
_HASH = re.compile(r"[0-9a-f]{64}")


class Capability(StrEnum):
    CREATE = "create"
    UPDATE = "update"
    DELETE = "delete"
    LIST_CHANGES = "list_changes"  # incremental, from a cursor
    LIST_ALL = "list_all"  # full resynchronization
    WATCH = "watch"  # register or renew a push channel


_MESSAGES = {
    "not_available": "This Google feature is not available yet.",
    "account_required": "Choose a connected Google account.",
    "scope_missing": "Reconnect Google and allow the required permission.",
    "reauth_required": "Reconnect your Google account.",
    "not_permitted": "Access to this Google item is not permitted.",
    "rate_limited": "Google is busy. Try again later.",
    "outcome_uncertain": "The change may not have been applied. Check in Google.",
    "cursor_invalid": "A full refresh from Google is needed.",
    "not_google_item": "This task is not a Google item.",
    "invalid_response": "Google returned an unexpected response.",
    "failed": "Google could not be reached.",
}
# These need a person or a deployment change; retrying cannot fix them.
BLOCKING = frozenset({"not_available", "scope_missing", "reauth_required", "not_permitted"})


class ConnectorError(Exception):
    """Carries a fixed state and safe message only, never provider text or credentials."""

    def __init__(self, state: str, retry_after_seconds: float | None = None) -> None:
        super().__init__(state)
        self.state = state
        self.user_message = _MESSAGES.get(state, _MESSAGES["failed"])
        self.retry_after_seconds = retry_after_seconds


def parse_time(value: Any) -> datetime:
    try:
        parsed = datetime.fromisoformat(value)
    except (TypeError, ValueError):
        raise ConnectorError("invalid_response") from None
    if parsed.tzinfo is None:
        raise ConnectorError("invalid_response")
    return parsed.astimezone(UTC)


def text_field(data: Mapping[str, Any], key: str, limit: int, *, required: bool) -> str | None:
    value = data.get(key)
    if value is None and not required:
        return None
    if not isinstance(value, str) or not value or len(value) > limit:
        raise ConnectorError("invalid_response")
    return value


@dataclass(frozen=True, slots=True)
class ObjectMeta:
    """Allow-listed metadata. Any other field in a reply is dropped, never stored."""

    external_id: str
    object_kind: str
    content_hash: str | None
    changed_at: datetime | None
    deleted: bool

    @classmethod
    def parse(cls, data: Any, *, require_time: bool) -> "ObjectMeta":
        if not isinstance(data, Mapping):
            raise ConnectorError("invalid_response")
        external_id = text_field(data, "external_id", 512, required=True)
        kind = text_field(data, "object_kind", 30, required=True)
        digest = text_field(data, "content_hash", 64, required=False)
        if digest is not None and not _HASH.fullmatch(digest):
            raise ConnectorError("invalid_response")
        changed = data.get("changed_at")
        if changed is None and require_time:
            raise ConnectorError("invalid_response")
        assert external_id is not None and kind is not None
        return cls(
            external_id,
            kind,
            digest,
            None if changed is None else parse_time(changed),
            data.get("deleted") is True,
        )


class GoogleConnector:
    def __init__(
        self,
        port: GoogleOperationPort | None = None,
        operations: Mapping[tuple[str, Capability], str] | None = None,
    ) -> None:
        self._port = port
        self._operations = dict(operations or {})

    def supports(self, resource: str, capability: Capability) -> bool:
        return self._port is not None and (resource, capability) in self._operations

    async def call(
        self,
        *,
        user_id: uuid.UUID,
        account_ref: str,
        resource: str,
        capability: Capability,
        payload: dict[str, Any],
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        if self._port is None or not self.supports(resource, capability):
            raise ConnectorError("not_available")
        # UNRESOLVED: CIMS picks the OAuth credential by subject only; ``account_ref`` is
        # passed as an opaque reference and multi-account selection is not guaranteed.
        result = await self._port.call(
            service=resource,
            operation_id=self._operations[(resource, capability)],
            subject_id=str(user_id),
            payload={**payload, "account_ref": account_ref},
            correlation_id=f"tome-{uuid.uuid4()}",
            idempotency_key=idempotency_key,
        )
        data = result.data if isinstance(result.data, Mapping) else {}
        if data.get("cursor_invalid") is True:
            raise ConnectorError("cursor_invalid")
        if result.status == TransportOutcome.ACCEPTED:
            return dict(data)
        raise self._error(result)

    @staticmethod
    def _error(result: Any) -> ConnectorError:
        reason = result.reason or ""
        failure = result.error.failure if result.error else None
        retry_after = result.retry_after_seconds
        if reason == "insufficient_scope":
            return ConnectorError("scope_missing")
        if reason in ("reauth_required", "credential_expired"):
            return ConnectorError("reauth_required")
        if reason in ("service_not_configured", "operation_not_verified"):
            return ConnectorError("not_available")
        if result.status == TransportOutcome.UNCERTAIN:
            return ConnectorError("outcome_uncertain")
        if failure == FailureClass.AUTHORIZATION:
            return ConnectorError("not_permitted")
        if failure == FailureClass.RATE_LIMIT or reason == "rate_limited":
            return ConnectorError("rate_limited", retry_after)
        return ConnectorError("failed", retry_after)
