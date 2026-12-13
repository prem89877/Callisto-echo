"""Model-specific context-window configuration.

Historical Gemini planning values (3.8 Flash / 3.6 Flash / 3 Flash / 2.5 Flash
with RPM 5, TPM 250_000, RPD 20) are recorded as UNVERIFIED placeholders from
the original planning document. They are NOT validated against current Google
documentation and MUST NOT be treated as production facts.

Ownership:
- UMCS exposes model metadata only for budget planning.
- CIMS owns provider integration, routing, registry and gateway policy.
- UMCS never implements a competing provider registry.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

VerificationStatus = Literal["VERIFIED", "UNVERIFIED"]


@dataclass(frozen=True)
class ModelContextConfig:
    """Immutable description of a model's context-window capabilities.

    `context_window_tokens` is the total prompt budget the model accepts.
    `max_output_tokens` is the largest single completion the model will emit.
    RPM/TPM/RPD are API-rate quotas and are intentionally kept SEPARATE from
    the context-window capacity — they are not interchangeable.
    """

    model_id: str
    context_window_tokens: int
    max_output_tokens: int | None = None
    rpm: int | None = None
    tpm: int | None = None
    rpd: int | None = None
    verification: VerificationStatus = "UNVERIFIED"
    notes: str = ""

    @property
    def is_verified(self) -> bool:
        return self.verification == "VERIFIED"


# ---------------------------------------------------------------------------
# Historical planning values — UNVERIFIED.
# These mirror the original planning document and are preserved verbatim so
# that the gap between "recorded" and "verified" is explicit. Operators MUST
# validate each value against current official documentation before relying
# on it in production.
# ---------------------------------------------------------------------------
_GEMINI_UNVERIFIED_NOTES = (
    "Historical planning value from the original UMCS design document. "
    "UNVERIFIED: verify against current Google AI Studio / Vertex documentation before use. "
    "Context-window capacity and API quotas (RPM/TPM/RPD) may differ per model."
)

GEMINI_3_8_FLASH = ModelContextConfig(
    model_id="gemini-3.8-flash",
    context_window_tokens=1_000_000,
    max_output_tokens=65_536,
    rpm=5,
    tpm=250_000,
    rpd=20,
    verification="UNVERIFIED",
    notes=_GEMINI_UNVERIFIED_NOTES,
)

GEMINI_3_6_FLASH = ModelContextConfig(
    model_id="gemini-3.6-flash",
    context_window_tokens=1_000_000,
    max_output_tokens=65_536,
    rpm=5,
    tpm=250_000,
    rpd=20,
    verification="UNVERIFIED",
    notes=_GEMINI_UNVERIFIED_NOTES,
)

GEMINI_3_FLASH = ModelContextConfig(
    model_id="gemini-3-flash",
    context_window_tokens=1_000_000,
    max_output_tokens=65_536,
    rpm=5,
    tpm=250_000,
    rpd=20,
    verification="UNVERIFIED",
    notes=_GEMINI_UNVERIFIED_NOTES,
)

GEMINI_2_5_FLASH = ModelContextConfig(
    model_id="gemini-2.5-flash",
    context_window_tokens=1_000_000,
    max_output_tokens=65_536,
    rpm=5,
    tpm=250_000,
    rpd=20,
    verification="UNVERIFIED",
    notes=_GEMINI_UNVERIFIED_NOTES,
)

# Conservative default used when no model is selected. Also UNVERIFIED because
# no provider has been chosen for production yet.
DEFAULT_MODEL_CONFIG = ModelContextConfig(
    model_id="default",
    context_window_tokens=32_000,
    max_output_tokens=8_192,
    verification="UNVERIFIED",
    notes=(
        "UNVERIFIED fallback placeholder. Replace with a verified provider model before "
        "production traffic. Gemini is intended for MVP testing only."
    ),
)


_REGISTRY: dict[str, ModelContextConfig] = {
    cfg.model_id: cfg
    for cfg in (
        GEMINI_3_8_FLASH,
        GEMINI_3_6_FLASH,
        GEMINI_3_FLASH,
        GEMINI_2_5_FLASH,
        DEFAULT_MODEL_CONFIG,
    )
}


def get_model_config(model_id: str | None) -> ModelContextConfig:
    """Return the registered config for `model_id`, or the default.

    Unknown model IDs fall back to `DEFAULT_MODEL_CONFIG` rather than raising,
    so a misconfigured client cannot crash context assembly. The returned
    config's `verification` field makes the trust level explicit to callers.
    """
    if not model_id:
        return DEFAULT_MODEL_CONFIG
    return _REGISTRY.get(model_id, DEFAULT_MODEL_CONFIG)


def list_known_models() -> list[ModelContextConfig]:
    """Return all registered model configs (for diagnostics / admin UIs)."""
    return list(_REGISTRY.values())
