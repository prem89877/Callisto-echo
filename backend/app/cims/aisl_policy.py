"""CIMS -> AISL model-use adapter.

Asks AISL's ModelSecurityRegistry whether an exact (provider, model, version) is
security-validated. Neither registry is copied, and this is not AASF authorization.
"""

from __future__ import annotations

from app.aisl.supply_chain import ModelHosting, ModelSecurityRegistry


class AISLRegistryModelUsePolicy:
    def __init__(self, registry: ModelSecurityRegistry) -> None:
        self._registry = registry

    async def authorize_model_use(
        self,
        *,
        provider_id: str,
        model_id: str,
        model_version: str,
        task_class: str,
        privacy_tier: str,
    ) -> bool:
        try:
            record = self._registry.require_security_validation(
                provider_id, model_id, model_version
            )
        except PermissionError:
            return False
        if privacy_tier == "local_only":
            return record.hosting is ModelHosting.SELF_HOSTED_ARTIFACT
        return True
