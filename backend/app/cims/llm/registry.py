"""LLM Model Registry. Holds models, never tools. CIMS does not pick a model."""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.cims.foundation.registry import ProviderRegistryRepository
from app.cims.redaction import AdminAccessPort, require_admin
from app.db.models.cims_registry import LlmModelRow, RegistryAuditRow


class ModelLifecycle(StrEnum):
    DISABLED = "disabled"
    AVAILABLE = "available"
    UNAVAILABLE = "unavailable"
    DEPRECATED = "deprecated"


@dataclass(frozen=True, slots=True)
class ModelSpec:
    provider_id: str
    model_id: str
    version: str
    modalities: tuple[str, ...]
    features: tuple[str, ...] = ()
    context_limit: int | None = None  # None = unverified
    input_limit: int | None = None
    output_limit: int | None = None
    limits_source_ref: str | None = None
    pricing_ref: str | None = None
    security_ref: str | None = None


@dataclass(frozen=True, slots=True)
class ModelView:
    provider_id: str
    model_id: str
    version: str
    modalities: tuple[str, ...]
    features: tuple[str, ...]
    context_limit: int | None
    input_limit: int | None
    output_limit: int | None
    pricing_ref: str | None
    security_ref: str | None
    lifecycle: ModelLifecycle


def _view(row: LlmModelRow) -> ModelView:
    return ModelView(
        row.provider_id,
        row.model_id,
        row.version,
        tuple(row.modalities),
        tuple(row.features),
        row.context_limit,
        row.input_limit,
        row.output_limit,
        row.pricing_ref,
        row.security_ref,
        ModelLifecycle(row.lifecycle),
    )


class LlmModelRegistry:
    def __init__(self, session: AsyncSession, access: AdminAccessPort | None = None) -> None:
        self._session, self._access = session, access

    async def register(self, spec: ModelSpec, *, actor_id: str) -> None:
        await require_admin(self._access, actor_id, "cims.llm_model.register")
        if not (spec.model_id.strip() and spec.version.strip() and spec.modalities):
            raise ValueError("model_id, version and modalities are required")
        limits = (spec.context_limit, spec.input_limit, spec.output_limit)
        if any(v is not None and v <= 0 for v in limits):
            raise ValueError("limits must be positive")
        if any(v is not None for v in limits) and not (spec.limits_source_ref or "").strip():
            raise ValueError("limits need a verification source: never invent them")
        if await ProviderRegistryRepository(self._session).get_provider(spec.provider_id) is None:
            raise ValueError("unknown provider")
        self._session.add(
            LlmModelRow(
                provider_id=spec.provider_id,
                model_id=spec.model_id,
                version=spec.version,
                modalities=list(spec.modalities),
                features=list(spec.features),
                context_limit=spec.context_limit,
                input_limit=spec.input_limit,
                output_limit=spec.output_limit,
                limits_source_ref=spec.limits_source_ref,
                pricing_ref=spec.pricing_ref,
                security_ref=spec.security_ref,
                lifecycle=ModelLifecycle.DISABLED.value,
            )
        )
        self._audit((spec.provider_id, spec.model_id, spec.version), "registered", actor_id, {})
        await self._session.flush()

    async def set_lifecycle(
        self, key: tuple[str, str, str], lifecycle: ModelLifecycle, *, actor_id: str
    ) -> None:
        await require_admin(self._access, actor_id, "cims.llm_model.lifecycle")
        row = await self._session.get(LlmModelRow, key)
        if row is None:
            raise LookupError("unknown model")
        target = ModelLifecycle(lifecycle)
        if row.lifecycle == ModelLifecycle.DEPRECATED.value:
            raise ValueError("a deprecated model cannot be changed")
        self._audit(key, "lifecycle", actor_id, {"from": row.lifecycle, "to": target.value})
        row.lifecycle = target.value
        await self._session.flush()

    async def get(self, key: tuple[str, str, str]) -> ModelView | None:
        row = await self._session.get(LlmModelRow, key)
        return None if row is None else _view(row)

    async def list_models(self, provider_id: str | None = None) -> list[ModelView]:
        statement = select(LlmModelRow).order_by(
            LlmModelRow.provider_id, LlmModelRow.model_id, LlmModelRow.version
        )
        if provider_id is not None:
            statement = statement.where(LlmModelRow.provider_id == provider_id)
        return [_view(row) for row in await self._session.scalars(statement)]

    def _audit(self, key: tuple[str, str, str], action: str, actor_id: str, details: dict) -> None:
        self._session.add(
            RegistryAuditRow(
                registry_name="llm_model",
                entry_key="/".join(key),
                action=action,
                actor_id=actor_id,
                details=details,
            )
        )
