"""Narrow contracts with other modules. CIMS imports none of them; unwired means deny.

AASF authorization reuses ``foundation.ports.AuthorizationPort`` (runtime) and
``redaction.AdminAccessPort`` (admin changes). Modules depend on these CIMS types,
never the other way round, so there is no cycle.
"""

from __future__ import annotations

from typing import Any, Protocol


class ModelSecurityPort(Protocol):
    """AISL: model security approval. CIMS stores only the reference."""

    async def model_approved(self, *, provider_id: str, model_id: str, version: str) -> bool: ...


class CapabilityCatalog(Protocol):
    """Read-only view for WORE, TOME and SREM; they keep references, not copies."""

    async def resolve(self, capability_id: str, version: str) -> Any: ...


class ModelCatalog(Protocol):
    """Read-only view for IARE, which chooses the model. CIMS never chooses."""

    async def list_models(self, provider_id: str | None = None) -> list[Any]: ...


class LlmInvocationPort(Protocol):
    """IARE calls CIMS with an explicit model; there is no default or fallback model."""

    async def generate(self, request: Any) -> Any: ...


class GoogleOperationPort(Protocol):
    """TOME and SREM call Google only through this."""

    async def call(
        self,
        *,
        service: str,
        operation_id: str,
        subject_id: str,
        payload: dict[str, Any],
        correlation_id: str,
        idempotency_key: str | None = None,
    ) -> Any: ...
