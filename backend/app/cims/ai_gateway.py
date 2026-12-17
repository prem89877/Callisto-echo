"""CIMS-owned, provider-independent LLM gateway for Callisto Echo Prompt 3.

Adapters are the only code allowed to understand provider-specific APIs. This module
contains operational provider/model records; AISL maintains a separate security policy
registry and UMCS remains a consumer of context, never a provider integration owner.

Model inference has no external side effect, so a timed-out call may be retried.
Side effects must use ``RetryState.mark_uncertain`` and reconciliation instead.
"""

from __future__ import annotations

import asyncio
import json
import logging
import math
import time
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, Protocol

from app.cims.provider_status import ProviderStatusPort
from app.cims.response_schema import SchemaViolation, check_schema_supported, validate
from app.cims.retry import (
    MAX_BACKOFF_SECONDS,
    MAX_TASK_ID_LENGTH,
    RetryState,
    backoff_seconds,
)

logger = logging.getLogger(__name__)

MAX_SYSTEM_CHARS = 20_000
MAX_USER_CHARS = 200_000
MAX_OUTPUT_TOKENS = 65_536


class Capability(StrEnum):
    LANGUAGE_UNDERSTANDING = "language_understanding"
    EXTRACTION = "extraction"
    STRUCTURED_OUTPUT = "structured_output"
    LONG_CONTEXT = "long_context"
    COMPLEX_REASONING = "complex_reasoning"
    LOW_LATENCY = "low_latency"
    LOCAL_INFERENCE = "local_inference"


class TaskClass(StrEnum):
    SIMPLE_EXTRACTION = "simple_extraction"
    SEMANTIC_INTERPRETATION = "semantic_interpretation"
    DOCUMENT_INTERPRETATION = "document_interpretation"
    COMPLEX_REASONING = "complex_reasoning"


class PrivacyTier(StrEnum):
    STANDARD = "standard"
    RESTRICTED = "restricted"
    LOCAL_ONLY = "local_only"


class FinishReason(StrEnum):
    """Adapters must translate provider values into this set."""

    STOP = "stop"
    LENGTH = "length"
    CONTENT_FILTER = "content_filter"
    TOOL_CALL = "tool_call"
    ERROR = "error"
    UNKNOWN = "unknown"


TASK_MINIMUM_CAPABILITIES: Mapping[TaskClass, frozenset[Capability]] = {
    TaskClass.SIMPLE_EXTRACTION: frozenset({Capability.EXTRACTION}),
    TaskClass.SEMANTIC_INTERPRETATION: frozenset({Capability.LANGUAGE_UNDERSTANDING}),
    TaskClass.DOCUMENT_INTERPRETATION: frozenset(
        {Capability.LANGUAGE_UNDERSTANDING, Capability.EXTRACTION}
    ),
    TaskClass.COMPLEX_REASONING: frozenset({Capability.COMPLEX_REASONING}),
}


class ProviderErrorCode(StrEnum):
    RATE_LIMIT = "rate_limit"
    TIMEOUT = "timeout"
    UNAVAILABLE = "unavailable"
    AUTHENTICATION = "authentication"
    INVALID_REQUEST = "invalid_request"
    INVALID_RESPONSE = "invalid_response"
    PRIVACY_REJECTED = "privacy_rejected"
    UNKNOWN = "unknown"


RETRYABLE_CODES = frozenset(
    {ProviderErrorCode.RATE_LIMIT, ProviderErrorCode.TIMEOUT, ProviderErrorCode.UNAVAILABLE}
)


@dataclass(frozen=True, slots=True)
class Usage:
    input_tokens: int | None = None
    output_tokens: int | None = None
    total_tokens: int | None = None


@dataclass(frozen=True, slots=True)
class UsageMetadata:
    provider_id: str | None
    model_id: str | None
    latency_ms: int
    usage: Usage
    estimated_cost_usd: float | None
    request_id: str
    provider_request_id: str | None = None
    error_code: str | None = None


class GatewayError(RuntimeError):
    def __init__(
        self,
        code: ProviderErrorCode,
        message: str,
        *,
        retryable: bool | None = None,
        retry_after_seconds: float | None = None,
    ):
        super().__init__(message)
        self.code = code
        # Only transient codes can ever be retryable, whatever an adapter claims.
        self.retryable = code in RETRYABLE_CODES and retryable is not False
        self.retry_after_seconds = retry_after_seconds
        self.metadata: UsageMetadata | None = None
        self.retry_state: RetryState | None = None


@dataclass(frozen=True, slots=True)
class ModelRequirements:
    task_class: TaskClass
    required_capabilities: frozenset[Capability] = frozenset()
    minimum_context_tokens: int = 0
    max_latency_ms: int | None = None
    privacy_tier: str = PrivacyTier.STANDARD
    critical: bool = False
    allow_local: bool = True
    min_reliability: float | None = None
    max_cost_usd: float | None = None

    def __post_init__(self) -> None:
        if self.minimum_context_tokens < 0:
            raise ValueError("minimum_context_tokens cannot be negative")
        if self.max_latency_ms is not None and self.max_latency_ms <= 0:
            raise ValueError("max_latency_ms must be positive")
        if self.min_reliability is not None and not 0 <= self.min_reliability <= 1:
            raise ValueError("min_reliability must be between 0 and 1")
        if self.max_cost_usd is not None and not self.max_cost_usd >= 0:
            raise ValueError("max_cost_usd cannot be negative")
        PrivacyTier(self.privacy_tier)


@dataclass(frozen=True, slots=True)
class OperationalModel:
    provider_id: str
    model_id: str
    model_version: str
    capabilities: frozenset[Capability]
    context_window_tokens: int
    max_output_tokens: int
    supports_json_schema: bool
    privacy_tiers: frozenset[str] = frozenset({PrivacyTier.STANDARD})
    max_latency_ms: int | None = None
    enabled: bool = True
    estimated_input_cost_per_million: float | None = None
    estimated_output_cost_per_million: float | None = None
    critical_approved: bool = False  # CIMS operator declares fitness for critical tasks
    reliability: float | None = None  # measured success rate; never guessed

    def __post_init__(self) -> None:
        if not self.provider_id or not self.model_id or not self.model_version:
            raise ValueError("provider_id, model_id and model_version are required")
        if self.context_window_tokens <= 0 or self.max_output_tokens <= 0:
            raise ValueError("model token limits must be positive")
        for cost in (self.estimated_input_cost_per_million, self.estimated_output_cost_per_million):
            if cost is not None and cost < 0:
                raise ValueError("cost estimates cannot be negative")
        if self.reliability is not None and not 0 <= self.reliability <= 1:
            raise ValueError("reliability must be between 0 and 1")
        if not self.privacy_tiers:
            raise ValueError("at least one privacy tier is required")
        for tier in self.privacy_tiers:
            PrivacyTier(tier)


@dataclass(frozen=True, slots=True)
class NormalizedRequest:
    task_id: str
    task_class: TaskClass
    system_instruction: str
    user_content: str
    context: tuple[Mapping[str, Any], ...] = ()
    response_schema: Mapping[str, Any] | None = None
    max_output_tokens: int = 2048
    privacy_tier: str = PrivacyTier.STANDARD
    metadata: Mapping[str, str] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class NormalizedResponse:
    text: str
    structured: Mapping[str, Any] | None
    finish_reason: str | None
    usage: Usage = Usage()
    provider_request_id: str | None = None


@dataclass(frozen=True, slots=True)
class GatewayResult:
    response: NormalizedResponse
    metadata: UsageMetadata


class ProviderAdapter(Protocol):
    """Provider-specific transport and response translation lives behind this interface."""

    provider_id: str

    async def generate(
        self, model: OperationalModel, request: NormalizedRequest, *, credential_ref: str
    ) -> NormalizedResponse: ...


class SecurityUsagePolicy(Protocol):
    """AISL policy check. Only the literal ``True`` approves."""

    async def authorize_model_use(
        self,
        *,
        provider_id: str,
        model_id: str,
        model_version: str,
        task_class: str,
        privacy_tier: str,
    ) -> bool: ...


class CredentialResolver(Protocol):
    async def resolve(self, provider_id: str) -> str: ...


class UsageSink(Protocol):
    async def record(self, metadata: UsageMetadata) -> None: ...


def estimate_input_tokens(request: NormalizedRequest) -> int:
    """Conservative provider-neutral heuristic (2 UTF-8 bytes per token), not a tokenizer."""
    parts = [request.system_instruction, request.user_content]
    for value in (list(request.context), request.response_schema):
        if value:
            parts.append(
                json.dumps(
                    value,
                    ensure_ascii=False,
                    default=lambda o: dict(o) if isinstance(o, Mapping) else str(o),
                )
            )
    return math.ceil(sum(len(p.encode("utf-8", "replace")) for p in parts) / 2) + 16


def _cost(model: OperationalModel, input_tokens: int, output_tokens: int) -> float | None:
    rate_in = model.estimated_input_cost_per_million
    rate_out = model.estimated_output_cost_per_million
    if rate_in is None or rate_out is None:
        return None
    return (input_tokens * rate_in + output_tokens * rate_out) / 1_000_000


class ModelRouter:
    """CIMS operational capability registry and deterministic candidate selector."""

    def __init__(self, models: Sequence[OperationalModel]) -> None:
        self._models = tuple(models)

    def provider_models(self, provider_id: str) -> frozenset[tuple[str, str]]:
        return frozenset(
            (m.provider_id, m.model_id) for m in self._models if m.provider_id == provider_id
        )

    def select(
        self,
        requirements: ModelRequirements,
        *,
        input_tokens: int = 0,
        output_tokens: int = 0,
        needs_json_schema: bool = False,
        exclude: frozenset[tuple[str, str]] = frozenset(),
    ) -> OperationalModel:
        """Every argument is a hard filter: fallback can never pick a weaker model."""
        needed = (
            requirements.required_capabilities | TASK_MINIMUM_CAPABILITIES[requirements.task_class]
        )
        if requirements.critical or needs_json_schema:
            needed |= {Capability.STRUCTURED_OUTPUT}
        if requirements.privacy_tier == PrivacyTier.LOCAL_ONLY:
            needed |= {Capability.LOCAL_INFERENCE}
        context = max(requirements.minimum_context_tokens, input_tokens + output_tokens)
        candidates = []
        for model in self._models:
            if not model.enabled or (model.provider_id, model.model_id) in exclude:
                continue
            if not needed <= model.capabilities:
                continue
            if model.context_window_tokens < context or model.max_output_tokens < output_tokens:
                continue
            if requirements.privacy_tier not in model.privacy_tiers:
                continue
            if not requirements.allow_local and Capability.LOCAL_INFERENCE in model.capabilities:
                continue
            if (needs_json_schema or requirements.critical) and not model.supports_json_schema:
                continue
            if requirements.critical and not model.critical_approved:
                continue
            # Unknown metrics cannot satisfy a hard requirement.
            if requirements.max_latency_ms is not None and (
                model.max_latency_ms is None or model.max_latency_ms > requirements.max_latency_ms
            ):
                continue
            if requirements.min_reliability is not None and (
                model.reliability is None or model.reliability < requirements.min_reliability
            ):
                continue
            if requirements.max_cost_usd is not None:
                worst = _cost(model, input_tokens, output_tokens)
                if worst is None or worst > requirements.max_cost_usd:
                    continue
            candidates.append(model)
        if not candidates:
            raise GatewayError(
                ProviderErrorCode.UNAVAILABLE, "no_model_meets_requirements", retryable=False
            )

        def score(m: OperationalModel) -> tuple[bool, float, bool, float, str, str]:
            cost = _cost(m, 1_000_000, 1_000_000)
            return (
                m.max_latency_ms is None,
                float(m.max_latency_ms or 0),
                cost is None,
                cost or 0.0,
                m.provider_id,
                m.model_id,
            )

        return min(candidates, key=score)


class CIMSModelGateway:
    def __init__(
        self,
        *,
        router: ModelRouter,
        adapters: Mapping[str, ProviderAdapter],
        credentials: CredentialResolver,
        security_policy: SecurityUsagePolicy,
        usage_sink: UsageSink | None = None,
        provider_status: ProviderStatusPort | None = None,
        timeout_seconds: float = 30.0,
        dependency_timeout_seconds: float = 5.0,
    ) -> None:
        if timeout_seconds <= 0 or dependency_timeout_seconds <= 0:
            raise ValueError("timeouts must be positive")
        self.router = router
        self.adapters = dict(adapters)
        self.credentials = credentials
        self.security_policy = security_policy
        self.usage_sink = usage_sink
        self.provider_status = provider_status
        self.timeout_seconds = timeout_seconds
        self.dependency_timeout_seconds = dependency_timeout_seconds

    async def complete(
        self,
        request: NormalizedRequest,
        requirements: ModelRequirements,
        *,
        exclude: frozenset[tuple[str, str]] = frozenset(),
    ) -> GatewayResult:
        """One dispatch attempt. Success and failure are both recorded."""
        started = time.monotonic()
        model: OperationalModel | None = None
        response: NormalizedResponse | None = None
        try:
            self._validate_request(request, requirements)
            model = await self._admitted_model(request, requirements, exclude)
            response = await self._dispatch(model, request)
            self._validate_response(request, response)
        except GatewayError as error:
            error.metadata = self._metadata(request, model, response, started, error.code)
            await self._record(error.metadata)
            raise
        metadata = self._metadata(request, model, response, started, None)
        await self._record(metadata)
        return GatewayResult(response=response, metadata=metadata)

    async def complete_with_retry(
        self,
        request: NormalizedRequest,
        requirements: ModelRequirements,
        state: RetryState,
        *,
        persist: Callable[[RetryState], Awaitable[None]],
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
    ) -> tuple[GatewayResult, RetryState]:
        """Bounded automatic retry with fallback.

        Every attempt re-runs routing and AISL approval. For a manual retry, call
        again with the persisted RETRYABLE_FAILURE state. ``persist`` is awaited
        before each dispatch and after each outcome.
        """
        if state.task_id != request.task_id:
            raise GatewayError(ProviderErrorCode.INVALID_REQUEST, "retry_state_task_mismatch")
        failed: frozenset[tuple[str, str]] = frozenset()
        resume_at: datetime | None = None
        while True:
            try:
                state = state.begin(now=resume_at)
            except ValueError as exc:
                raise GatewayError(ProviderErrorCode.INVALID_REQUEST, str(exc)) from None
            await persist(state)
            try:
                result = await self.complete(request, requirements, exclude=failed)
            except GatewayError as error:
                state = state.fail(
                    error.code.value,
                    retryable=error.retryable,
                    retry_after_seconds=error.retry_after_seconds,
                )
                await persist(state)
                error.retry_state = state
                if not state.can_retry or state.retry_not_before is None:
                    raise
                failed, switched = self._fallback_exclusions(request, requirements, failed, error)
                if switched:  # another provider: its predecessor's retry_after does not apply
                    delay = backoff_seconds(state.retry_count)
                else:
                    delay = (state.retry_not_before - datetime.now(UTC)).total_seconds()
                if delay > MAX_BACKOFF_SECONDS:
                    raise  # too long to hold the request; retry manually later
                await sleep(max(delay, 0.0))
                resume_at = state.retry_not_before  # the wait was done by ``sleep``
                continue
            state = state.complete()
            await persist(state)
            return result, state

    def _fallback_exclusions(
        self,
        request: NormalizedRequest,
        requirements: ModelRequirements,
        failed: frozenset[tuple[str, str]],
        error: GatewayError,
    ) -> tuple[frozenset[tuple[str, str]], bool]:
        """Return the new exclusion set and whether the next provider differs."""
        meta = error.metadata
        if meta is None or meta.provider_id is None or meta.model_id is None:
            return failed, False
        excluded = {(meta.provider_id, meta.model_id)}
        if error.code in {ProviderErrorCode.RATE_LIMIT, ProviderErrorCode.UNAVAILABLE}:
            excluded |= self.router.provider_models(meta.provider_id)
        candidate = failed | excluded
        try:
            model = self._select(request, requirements, candidate)
        except GatewayError:
            return failed, False  # no other eligible model: retry under the same rules
        return candidate, model.provider_id != meta.provider_id

    def _select(
        self,
        request: NormalizedRequest,
        requirements: ModelRequirements,
        exclude: frozenset[tuple[str, str]],
    ) -> OperationalModel:
        return self.router.select(
            requirements,
            input_tokens=estimate_input_tokens(request),
            output_tokens=request.max_output_tokens,
            needs_json_schema=request.response_schema is not None,
            exclude=exclude,
        )

    async def _admitted_model(
        self,
        request: NormalizedRequest,
        requirements: ModelRequirements,
        exclude: frozenset[tuple[str, str]],
    ) -> OperationalModel:
        waits: list[float] = []
        rate_limited = denied = False
        while True:
            try:
                model = self._select(request, requirements, exclude)
            except GatewayError:
                if rate_limited:
                    raise GatewayError(
                        ProviderErrorCode.RATE_LIMIT,
                        "all_eligible_providers_rate_limited",
                        retry_after_seconds=min(waits) if waits else None,
                    ) from None
                if denied:  # an outage is transient, unlike a requirements mismatch
                    raise GatewayError(
                        ProviderErrorCode.UNAVAILABLE, "all_eligible_providers_unavailable"
                    ) from None
                raise
            if self.provider_status is None:
                return model
            admission = await self._guarded(
                self.provider_status.admit(
                    provider_id=model.provider_id,
                    model_id=model.model_id,
                    input_tokens=estimate_input_tokens(request),
                ),
                ProviderErrorCode.UNAVAILABLE,
                "provider_status_unavailable",
            )
            if admission.allowed is True:
                return model
            denied = True
            rate_limited = rate_limited or admission.rate_limited
            if admission.retry_after_seconds is not None:
                waits.append(admission.retry_after_seconds)
            exclude = exclude | {(model.provider_id, model.model_id)}

    async def _guarded(self, call: Awaitable[Any], code: ProviderErrorCode, message: str) -> Any:
        """Bound a dependency call and hide its exception text."""
        try:
            return await asyncio.wait_for(call, timeout=self.dependency_timeout_seconds)
        except Exception as exc:
            logger.warning("gateway dependency failed: %s (%s)", message, type(exc).__name__)
            raise GatewayError(code, message, retryable=False) from None

    async def _dispatch(
        self, model: OperationalModel, request: NormalizedRequest
    ) -> NormalizedResponse:
        adapter = self.adapters.get(model.provider_id)
        if adapter is None or getattr(adapter, "provider_id", None) != model.provider_id:
            raise GatewayError(
                ProviderErrorCode.UNAVAILABLE,
                "provider_adapter_unavailable_or_mismatched",
                retryable=False,
            )
        approved = await self._guarded(
            self.security_policy.authorize_model_use(
                provider_id=model.provider_id,
                model_id=model.model_id,
                model_version=model.model_version,
                task_class=request.task_class.value,
                privacy_tier=str(request.privacy_tier),
            ),
            ProviderErrorCode.PRIVACY_REJECTED,
            "aisl_policy_unavailable",
        )
        if approved is not True:
            raise GatewayError(ProviderErrorCode.PRIVACY_REJECTED, "aisl_model_use_denied")
        credential = await self._guarded(
            self.credentials.resolve(model.provider_id),
            ProviderErrorCode.AUTHENTICATION,
            "credential_resolution_failed",
        )
        try:
            return await asyncio.wait_for(
                adapter.generate(model, request, credential_ref=credential),
                timeout=self.timeout_seconds,
            )
        except TimeoutError:
            raise GatewayError(ProviderErrorCode.TIMEOUT, "provider_request_timeout") from None
        except GatewayError:
            raise
        except Exception as exc:
            logger.warning("provider adapter failed (%s)", type(exc).__name__)
            raise GatewayError(ProviderErrorCode.UNKNOWN, "provider_adapter_failure") from None

    @staticmethod
    def _validate_request(request: NormalizedRequest, requirements: ModelRequirements) -> None:
        def bad(message: str) -> GatewayError:
            return GatewayError(ProviderErrorCode.INVALID_REQUEST, message)

        if request.task_class is not requirements.task_class:
            raise bad("task_class_requirement_mismatch")
        if request.privacy_tier != requirements.privacy_tier:
            raise GatewayError(
                ProviderErrorCode.PRIVACY_REJECTED, "privacy_tier_requirement_mismatch"
            )
        if not isinstance(request.task_id, str) or not (
            0 < len(request.task_id) <= MAX_TASK_ID_LENGTH
        ):
            raise bad("task_id_invalid")
        for text, limit in (
            (request.system_instruction, MAX_SYSTEM_CHARS),
            (request.user_content, MAX_USER_CHARS),
        ):
            if not isinstance(text, str) or len(text) > limit:
                raise bad("content_invalid_or_too_long")
        if not all(isinstance(item, Mapping) for item in request.context):
            raise bad("context_invalid")
        if type(request.max_output_tokens) is not int or not (
            0 < request.max_output_tokens <= MAX_OUTPUT_TOKENS
        ):
            raise bad("max_output_tokens_invalid")
        if not all(isinstance(k, str) and isinstance(v, str) for k, v in request.metadata.items()):
            raise bad("metadata_invalid")
        if request.response_schema is not None:
            try:
                check_schema_supported(request.response_schema)
            except SchemaViolation:
                raise bad("unsupported_response_schema") from None
        try:
            estimate_input_tokens(request)
        except (TypeError, ValueError, RecursionError):
            raise bad("context_not_serializable") from None

    @staticmethod
    def _valid_usage(usage: object) -> bool:
        if not isinstance(usage, Usage):
            return False
        values = (usage.input_tokens, usage.output_tokens, usage.total_tokens)
        if any(v is not None and (type(v) is not int or v < 0) for v in values):
            return False
        return (
            usage.input_tokens is None
            or usage.output_tokens is None
            or usage.total_tokens is None
            or usage.total_tokens >= usage.input_tokens + usage.output_tokens
        )

    def _validate_response(self, request: NormalizedRequest, response: object) -> None:
        def bad(message: str) -> GatewayError:
            return GatewayError(ProviderErrorCode.INVALID_RESPONSE, message)

        if not isinstance(response, NormalizedResponse) or not isinstance(response.text, str):
            raise bad("normalized_response_invalid")
        if not self._valid_usage(response.usage):
            raise bad("usage_metadata_invalid")
        if response.finish_reason != FinishReason.STOP:
            known = response.finish_reason in tuple(FinishReason)
            raise bad(f"incomplete_response_{response.finish_reason if known else 'unknown'}")
        if response.structured is not None and not isinstance(response.structured, Mapping):
            raise bad("structured_response_invalid")
        if request.response_schema is not None:
            if response.structured is None:
                raise bad("structured_response_missing")
            try:
                validate(response.structured, request.response_schema)
            except SchemaViolation as exc:
                raise bad(f"structured_response_schema_{exc}") from None

    def _metadata(
        self,
        request: NormalizedRequest,
        model: OperationalModel | None,
        response: object,
        started: float,
        code: ProviderErrorCode | None,
    ) -> UsageMetadata:
        usage, provider_request_id, cost = Usage(), None, None
        if isinstance(response, NormalizedResponse):
            provider_request_id = response.provider_request_id
            if self._valid_usage(response.usage):
                usage = response.usage
                if (
                    model is not None
                    and usage.input_tokens is not None
                    and usage.output_tokens is not None
                ):
                    cost = _cost(model, usage.input_tokens, usage.output_tokens)
        return UsageMetadata(
            provider_id=model.provider_id if model else None,
            model_id=model.model_id if model else None,
            latency_ms=max(0, round((time.monotonic() - started) * 1000)),
            usage=usage,
            estimated_cost_usd=cost,
            request_id=str(request.task_id)[:MAX_TASK_ID_LENGTH],
            provider_request_id=provider_request_id,
            error_code=code.value if code else None,
        )

    async def _record(self, metadata: UsageMetadata) -> None:
        if self.usage_sink is None:
            return
        try:
            await asyncio.wait_for(
                self.usage_sink.record(metadata), timeout=self.dependency_timeout_seconds
            )
        except Exception as exc:  # telemetry must not change the outcome
            logger.warning("usage sink failed (%s)", type(exc).__name__)
