"""Read/write provider metadata on the existing registry. Writes need AASF admin access.

The caller commits.
"""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, date, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.cims.foundation.domain import LegalStatus, RouteType
from app.cims.foundation.registry import ProviderRow, RouteRow, reject_secrets
from app.cims.metadata.models import (
    BrowserPermissionRecord,
    ResidencyMetadata,
    SandboxMetadata,
    read_browser_permission,
    read_residency,
    read_sandbox,
)
from app.cims.redaction import AdminAccessPort, require_admin
from app.db.models.cims_provider_metadata import ProviderMetadataEventRow
from app.db.models.cims_registry import LegalEvidenceRefRow

Today = Callable[[], date]


def _today() -> date:
    return datetime.now(UTC).date()


async def _evidence_applies(
    session: AsyncSession, record: BrowserPermissionRecord, provider_id: str, operation_id: str
) -> bool:
    """Every cited reference must exist for this provider and, if scoped, this operation."""
    for ref_id in record.evidence_ref_ids:
        row = await session.get(LegalEvidenceRefRow, ref_id)
        if (
            row is None
            or row.provider_id != provider_id
            or row.operation_id not in (None, operation_id)
        ):
            return False
    return True


async def browser_permitted(
    session: AsyncSession, provider_id: str, operation_id: str, *, today: date | None = None
) -> bool:
    """True only for a reviewed, evidence-backed ``allowed`` record. Everything else is False."""
    provider = await session.get(ProviderRow, provider_id, populate_existing=True)
    if provider is None:
        return False
    record = read_browser_permission(provider.legal_metadata, operation_id)
    return record.permits(today or _today()) and await _evidence_applies(
        session, record, provider_id, operation_id
    )


class DatabaseBrowserPolicy:
    """``BrowserPolicyPort`` for the Integration Gateway."""

    def __init__(self, sessions: async_sessionmaker[AsyncSession], today: Today = _today) -> None:
        self._sessions, self._today = sessions, today

    async def permitted(self, provider_id: str, operation_id: str) -> bool:
        async with self._sessions() as session:
            return await browser_permitted(session, provider_id, operation_id, today=self._today())


class ProviderMetadataStore:
    def __init__(self, session: AsyncSession, *, access: AdminAccessPort | None = None) -> None:
        self._session, self._access = session, access

    async def set_sandbox(self, provider_id: str, value: SandboxMetadata, *, actor_id: str) -> None:
        provider = await self._locked(provider_id, actor_id, "cims.provider.sandbox.set")
        provider.sandbox_metadata = self._record(provider_id, None, "sandbox", value, actor_id)
        await self._session.flush()

    async def set_residency(
        self, provider_id: str, value: ResidencyMetadata, *, actor_id: str
    ) -> None:
        provider = await self._locked(provider_id, actor_id, "cims.provider.residency.set")
        provider.residency_metadata = self._record(provider_id, None, "residency", value, actor_id)
        await self._session.flush()

    async def set_browser_permission(
        self,
        provider_id: str,
        operation_id: str,
        value: BrowserPermissionRecord,
        *,
        actor_id: str,
    ) -> None:
        provider = await self._locked(provider_id, actor_id, "cims.provider.browser_permission.set")
        if value.status == LegalStatus.ALLOWED and not await _evidence_applies(
            self._session, value, provider_id, operation_id
        ):
            raise ValueError("evidence reference does not exist for this provider and operation")
        data = self._record(provider_id, operation_id, "browser_permission", value, actor_id)
        legal = dict(provider.legal_metadata or {})
        legal["browser_permission"] = {**legal.get("browser_permission", {}), operation_id: data}
        provider.legal_metadata = legal  # reassigned so the JSON change is detected
        route = await self._session.scalar(
            select(RouteRow).where(
                RouteRow.provider_id == provider_id,
                RouteRow.operation_id == operation_id,
                RouteRow.route_type == RouteType.BROWSER.value,
            )
        )
        if route is not None:
            route.browser_permission = value.status.value
        await self._session.flush()

    async def sandbox(self, provider_id: str) -> SandboxMetadata:
        return read_sandbox((await self._provider(provider_id)).sandbox_metadata)

    async def residency(self, provider_id: str) -> ResidencyMetadata:
        return read_residency((await self._provider(provider_id)).residency_metadata)

    async def browser_permission(
        self, provider_id: str, operation_id: str
    ) -> BrowserPermissionRecord:
        provider = await self._provider(provider_id)
        return read_browser_permission(provider.legal_metadata, operation_id)

    async def _provider(self, provider_id: str) -> ProviderRow:
        row = await self._session.get(ProviderRow, provider_id)
        if row is None:
            raise LookupError("unknown provider")
        return row

    async def _locked(self, provider_id: str, actor_id: str, action: str) -> ProviderRow:
        await require_admin(self._access, actor_id, action)
        row = await self._session.get(
            ProviderRow, provider_id, with_for_update=True, populate_existing=True
        )
        if row is None:
            raise LookupError("unknown provider")
        return row

    def _record(
        self,
        provider_id: str,
        operation_id: str | None,
        kind: str,
        value: SandboxMetadata | BrowserPermissionRecord | ResidencyMetadata,
        actor_id: str,
    ) -> dict[str, Any]:
        data = value.model_dump(mode="json")
        reject_secrets(data)
        self._session.add(
            ProviderMetadataEventRow(
                provider_id=provider_id,
                operation_id=operation_id,
                kind=kind,
                value=data,
                actor_id=actor_id,
            )
        )
        return data
