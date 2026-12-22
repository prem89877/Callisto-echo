"""Redacted admin views. AASF decides RBAC; an audit record is mandatory."""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
from typing import Any, Protocol

from app.cims.redaction import AdminAccessPort, redact, require_admin

_MAX_ROWS = 32  # matches the redactor's bound, so truncation is reported, never silent


class AdminViewName(StrEnum):
    PROVIDER_STATUS = "provider_status"
    HEALTH = "health"
    COMPATIBILITY = "compatibility"
    DIAGNOSTICS = "diagnostics"
    USAGE_COST = "usage_cost"
    WEBHOOKS = "webhooks"
    PROVIDER_METADATA = "provider_metadata"


class AdminDataSource(Protocol):
    async def rows(
        self, view: AdminViewName, *, provider_id: str | None, limit: int, offset: int
    ) -> list[dict[str, Any]]: ...


class AdminAuditPort(Protocol):
    async def record(
        self, *, actor_id: str, action: str, provider_id: str | None, correlation_id: str
    ) -> None: ...


@dataclass(frozen=True, slots=True)
class AdminView:
    view: AdminViewName
    rows: tuple[dict[str, Any], ...]
    next_offset: int | None
    correlation_id: str


class AdminReadService:
    def __init__(
        self,
        source: AdminDataSource,
        *,
        access: AdminAccessPort | None = None,
        audit: AdminAuditPort | None = None,
    ) -> None:
        self._source, self._access, self._audit = source, access, audit

    async def read(
        self,
        view: AdminViewName,
        *,
        actor_id: str,
        correlation_id: str,
        provider_id: str | None = None,
        offset: int = 0,
    ) -> AdminView:
        view = AdminViewName(view)
        action = f"cims.ops.{view.value}.read"
        await require_admin(self._access, actor_id, action)
        if self._audit is None:
            raise PermissionError("audit port is not wired; admin read denied")
        if not correlation_id or offset < 0:
            raise ValueError("invalid correlation_id or offset")
        # Audit first: if it cannot be written, no data leaves.
        await self._audit.record(
            actor_id=actor_id,
            action=action,
            provider_id=provider_id,
            correlation_id=correlation_id,
        )
        found = await self._source.rows(
            view, provider_id=provider_id, limit=_MAX_ROWS + 1, offset=offset
        )
        rows = tuple(redact(row) for row in found[:_MAX_ROWS])
        more = offset + _MAX_ROWS if len(found) > _MAX_ROWS else None
        return AdminView(view, rows, more, correlation_id)
