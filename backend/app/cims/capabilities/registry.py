"""The single CIMS capability registry. Device capabilities belong to DREM and are refused.

Compatibility is read from ``CompatibilityStore`` (CM7), never copied here, so the two
cannot disagree. The caller commits.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.cims.compat.store import CompatibilityStore
from app.cims.foundation.domain import LegalStatus, RouteType
from app.cims.foundation.registry import ProviderRegistryRepository
from app.cims.metadata.store import browser_permitted
from app.cims.redaction import AdminAccessPort, require_admin
from app.db.models.cims_registry import CapabilityRow, RegistryAuditRow

_DEVICE_CATEGORIES = frozenset({"device", "device_control"})


class CapabilityStatus(StrEnum):
    DISABLED = "disabled"
    AVAILABLE = "available"
    DEPRECATED = "deprecated"


@dataclass(frozen=True, slots=True)
class CapabilitySpec:
    capability_id: str
    version: str
    name: str
    provider_id: str
    operation_id: str
    input_schema_ref: str
    output_schema_ref: str
    route_types: tuple[RouteType, ...]
    scope_refs: tuple[str, ...] = ()
    authorization_ref: str | None = None
    security_ref: str | None = None


@dataclass(frozen=True, slots=True)
class CapabilityView:
    """What consumers may hold: references and state, no credentials."""

    capability_id: str
    version: str
    provider_id: str
    operation_id: str
    status: CapabilityStatus
    input_schema_ref: str
    output_schema_ref: str
    scope_refs: tuple[str, ...]
    security_ref: str | None
    compatibility: dict[str, str]
    usable_routes: tuple[RouteType, ...]


class CapabilityRegistry:
    def __init__(self, session: AsyncSession, access: AdminAccessPort | None = None) -> None:
        self._session, self._access = session, access
        self._providers = ProviderRegistryRepository(session)

    async def register(self, spec: CapabilitySpec, *, actor_id: str) -> None:
        """New versions start disabled."""
        await require_admin(self._access, actor_id, "cims.capability.register")
        for name in (
            "capability_id",
            "version",
            "name",
            "input_schema_ref",
            "output_schema_ref",
        ):
            if not getattr(spec, name).strip():
                raise ValueError(f"{name} is required")
        provider = await self._providers.get_provider(spec.provider_id)
        if provider is None:
            raise ValueError("unknown provider")
        if provider.category.lower() in _DEVICE_CATEGORIES:
            raise ValueError("device capabilities are owned by DREM")
        if await self._providers.get_operation(spec.provider_id, spec.operation_id) is None:
            raise ValueError("operation is not registered for this provider")
        registered = {r.route_type for r in await self._routes(spec.provider_id, spec.operation_id)}
        kinds = [RouteType(kind).value for kind in spec.route_types]
        if not kinds or not set(kinds) <= registered:
            raise ValueError("route references must name registered routes")
        self._session.add(
            CapabilityRow(
                capability_id=spec.capability_id,
                version=spec.version,
                name=spec.name,
                provider_id=spec.provider_id,
                operation_id=spec.operation_id,
                input_schema_ref=spec.input_schema_ref,
                output_schema_ref=spec.output_schema_ref,
                route_types=kinds,
                scope_refs=list(spec.scope_refs),
                authorization_ref=spec.authorization_ref,
                security_ref=spec.security_ref,
                status=CapabilityStatus.DISABLED.value,
            )
        )
        self._audit(spec.capability_id, spec.version, "registered", actor_id, {})
        await self._session.flush()

    async def set_status(
        self, capability_id: str, version: str, status: CapabilityStatus, *, actor_id: str
    ) -> None:
        await require_admin(self._access, actor_id, "cims.capability.status")
        row = await self._row(capability_id, version)
        target = CapabilityStatus(status)
        if row.status == CapabilityStatus.DEPRECATED.value:
            raise ValueError("a deprecated version cannot be changed")
        self._audit(
            capability_id, version, "status", actor_id, {"from": row.status, "to": target.value}
        )
        row.status = target.value
        await self._session.flush()

    async def set_security_ref(
        self, capability_id: str, version: str, security_ref: str, *, actor_id: str
    ) -> None:
        """Attach an AISL assessment reference. AISL does not own the entry."""
        await require_admin(self._access, actor_id, "cims.capability.security")
        row = await self._row(capability_id, version)
        self._audit(capability_id, version, "security_ref", actor_id, {"ref": security_ref[:500]})
        row.security_ref = security_ref[:500]
        await self._session.flush()

    async def resolve(self, capability_id: str, version: str) -> CapabilityView:
        """Usable routes are empty unless the version and provider are both live."""
        row = await self._row(capability_id, version)
        provider = await self._providers.get_provider(row.provider_id)
        operation = await self._providers.get_operation(row.provider_id, row.operation_id)
        side_effecting = operation is None or operation.side_effecting
        store = CompatibilityStore(self._session)
        blocked = await store.blocked_routes(row.operation_id, side_effecting=side_effecting)
        routes = {r.route_type: r for r in await self._routes(row.provider_id, row.operation_id)}
        states, usable = {}, []
        live = (
            row.status == CapabilityStatus.AVAILABLE.value
            and provider is not None
            and provider.status == "active"
        )
        for kind in row.route_types:
            route_type = RouteType(kind)
            state = await store.state((row.provider_id, row.operation_id, route_type))
            states[kind] = state.value
            route = routes.get(kind)
            if (
                live
                and route is not None
                and route.available
                and route.compatible
                and route.healthy
                and route.legal_status == LegalStatus.ALLOWED.value
                and (row.provider_id, kind) not in blocked
                and (
                    route_type != RouteType.BROWSER
                    or (
                        route.browser_permission == LegalStatus.ALLOWED.value
                        and await browser_permitted(
                            self._session, row.provider_id, row.operation_id
                        )
                    )
                )
            ):
                usable.append(route_type)
        return CapabilityView(
            row.capability_id,
            row.version,
            row.provider_id,
            row.operation_id,
            CapabilityStatus(row.status),
            row.input_schema_ref,
            row.output_schema_ref,
            tuple(row.scope_refs),
            row.security_ref,
            states,
            tuple(usable),
        )

    async def history(self, capability_id: str, version: str) -> list[RegistryAuditRow]:
        statement = (
            select(RegistryAuditRow)
            .where(
                RegistryAuditRow.registry_name == "capability",
                RegistryAuditRow.entry_key == f"{capability_id}@{version}",
            )
            .order_by(RegistryAuditRow.created_at)
        )
        return list((await self._session.scalars(statement)).all())

    async def _routes(self, provider_id: str, operation_id: str) -> list:
        rows = await self._providers.list_operation_routes(operation_id)
        return [r for r in rows if r.provider_id == provider_id]

    async def _row(self, capability_id: str, version: str) -> CapabilityRow:
        row = await self._session.get(CapabilityRow, (capability_id, version))
        if row is None:
            raise LookupError("unknown capability version")
        return row

    def _audit(
        self, capability_id: str, version: str, action: str, actor_id: str, details: dict
    ) -> None:
        self._session.add(
            RegistryAuditRow(
                registry_name="capability",
                entry_key=f"{capability_id}@{version}",
                action=action,
                actor_id=actor_id,
                details=details,
            )
        )
