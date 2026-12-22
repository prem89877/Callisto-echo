"""Normalized LLM request/response contracts. Message text is kept out of ``repr``."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Protocol

from app.cims.auth.types import Environment, Secret
from app.cims.compat.errors import CanonicalError
from app.cims.foundation.domain import TransportOutcome


@dataclass(frozen=True, slots=True)
class LlmMessage:
    role: str  # system | user | assistant
    content: str = field(repr=False)


@dataclass(frozen=True, slots=True)
class LlmRequest:
    request_id: str  # unique per attempt: it keys the usage events
    provider_id: str
    model_id: str
    model_version: str
    messages: tuple[LlmMessage, ...]
    correlation_id: str
    subject_id: str | None = None
    environment: Environment = Environment.SANDBOX
    modalities: tuple[str, ...] = ("text",)
    max_output_tokens: int | None = None
    timeout_seconds: float = 30.0


@dataclass(frozen=True, slots=True)
class LlmProviderReply:
    """What an adapter returns. ``status`` other than ACCEPTED carries error metadata."""

    status: TransportOutcome
    text: str | None = field(default=None, repr=False)
    input_tokens: int | None = None
    output_tokens: int | None = None
    finish_reason: str | None = None
    provider_reference: str | None = None
    http_status: int | None = None
    provider_error_code: str | None = None
    retry_after_seconds: float | None = None


class LlmProviderAdapter(Protocol):
    """One per verified provider. The only place a secret is revealed."""

    async def generate(self, request: LlmRequest, api_key: Secret) -> LlmProviderReply: ...


@dataclass(frozen=True, slots=True)
class LlmResponse:
    status: TransportOutcome
    request_id: str
    correlation_id: str
    text: str | None = field(default=None, repr=False)
    input_tokens: int | None = None
    output_tokens: int | None = None
    finish_reason: str | None = None
    provider_reference: str | None = None
    retry_after_seconds: float | None = None
    error: CanonicalError | None = None
    reason: str | None = None
    usage_recorded: bool = False
