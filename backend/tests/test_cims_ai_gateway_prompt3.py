from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta

import pytest

from app.cims.ai_gateway import (
    Capability,
    CIMSModelGateway,
    GatewayError,
    ModelRequirements,
    ModelRouter,
    NormalizedRequest,
    NormalizedResponse,
    OperationalModel,
    ProviderErrorCode,
    TaskClass,
    Usage,
)
from app.cims.evidence import EvidenceClass, EvidenceItem, classify_evidence
from app.cims.retry import RetryState, RetryStatus, stable_idempotency_key


class Adapter:
    provider_id = "test-provider"

    async def generate(self, model, request, *, credential_ref):
        return NormalizedResponse("ok", {"ok": True}, "stop", Usage(10, 5, 15))


class Credentials:
    async def resolve(self, provider_id):
        return "credential-reference-not-secret"


class Policy:
    def __init__(self, allowed=True):
        self.allowed = allowed

    async def authorize_model_use(self, **kwargs):
        return self.allowed


def model(**overrides):
    values = dict(
        provider_id="test-provider",
        model_id="test-model",
        model_version="v1",
        critical_approved=True,
        capabilities=frozenset({Capability.STRUCTURED_OUTPUT, Capability.COMPLEX_REASONING}),
        context_window_tokens=32000,
        max_output_tokens=4096,
        supports_json_schema=True,
        privacy_tiers=frozenset({"standard", "restricted"}),
        estimated_input_cost_per_million=1.0,
        estimated_output_cost_per_million=2.0,
    )
    values.update(overrides)
    return OperationalModel(**values)


def request():
    return NormalizedRequest("task-1", TaskClass.COMPLEX_REASONING, "system", "user")


def requirements():
    return ModelRequirements(
        TaskClass.COMPLEX_REASONING,
        frozenset({Capability.COMPLEX_REASONING, Capability.STRUCTURED_OUTPUT}),
        critical=True,
    )


def test_gateway_normalizes_and_records_metadata():
    gateway = CIMSModelGateway(
        router=ModelRouter([model()]),
        adapters={"test-provider": Adapter()},
        credentials=Credentials(),
        security_policy=Policy(),
    )
    result = asyncio.run(gateway.complete(request(), requirements()))
    assert result.response.structured == {"ok": True}
    assert result.metadata.provider_id == "test-provider"
    assert result.metadata.model_id == "test-model"
    assert result.metadata.usage.total_tokens == 15
    assert result.metadata.estimated_cost_usd == pytest.approx(0.00002)


def test_gateway_fails_closed_when_aisl_denies():
    gateway = CIMSModelGateway(
        router=ModelRouter([model()]),
        adapters={"test-provider": Adapter()},
        credentials=Credentials(),
        security_policy=Policy(False),
    )
    with pytest.raises(GatewayError) as error:
        asyncio.run(gateway.complete(request(), requirements()))
    assert error.value.code == ProviderErrorCode.PRIVACY_REJECTED


def test_critical_task_never_downgrades_to_model_without_json_schema():
    router = ModelRouter([model(supports_json_schema=False)])
    with pytest.raises(GatewayError):
        router.select(requirements())


def test_router_rejects_insufficient_context_or_capabilities():
    router = ModelRouter([model(context_window_tokens=100)])
    with pytest.raises(GatewayError):
        router.select(ModelRequirements(TaskClass.COMPLEX_REASONING, minimum_context_tokens=1000))


def test_evidence_classification_four_categories():
    now = datetime.now(UTC)
    authoritative = EvidenceItem("a", "42", "ledger", "AUTHORITATIVE", True, now)
    same = EvidenceItem("b", "42", "provider", "AUTHORITATIVE", True, now)
    different = EvidenceItem("c", "43", "provider", "AUTHORITATIVE", True, now)
    assert classify_evidence([authoritative], now=now).classification == EvidenceClass.VERIFIED
    assert (
        classify_evidence([authoritative, different], now=now).classification
        == EvidenceClass.CONFLICT
    )
    assert (
        classify_evidence(
            [EvidenceItem("x", "42", "web", "TRUSTED", False, now)], now=now
        ).classification
        == EvidenceClass.PARTIALLY_VERIFIED
    )
    assert classify_evidence([], now=now).classification == EvidenceClass.UNVERIFIED
    assert (
        classify_evidence([authoritative, same], now=now).classification == EvidenceClass.VERIFIED
    )


def test_stale_evidence_is_not_verified():
    now = datetime.now(UTC)
    stale = EvidenceItem("old", "42", "ledger", "AUTHORITATIVE", True, now - timedelta(days=2))
    assert classify_evidence([stale], now=now).classification == EvidenceClass.UNVERIFIED


def test_retry_is_bounded_and_completion_cannot_be_replayed():
    state = RetryState("task-1", "default", max_retries=1)
    running = state.begin()
    assert running.idempotency_key == stable_idempotency_key("task-1", "default")
    failed = running.fail("temporary", retryable=True)
    assert failed.status == RetryStatus.RETRYABLE_FAILURE
    retry_running = failed.begin(now=failed.retry_not_before)
    final = retry_running.fail("again", retryable=True)
    assert final.status == RetryStatus.TERMINAL_FAILURE
    with pytest.raises(ValueError):
        final.begin()


def test_completed_task_cannot_be_manually_retried():
    done = RetryState("task-2", "default").begin().complete()
    with pytest.raises(ValueError):
        done.begin()


def test_router_does_not_treat_unknown_cost_as_free():
    unknown_cost = model(
        model_id="unknown-cost",
        estimated_input_cost_per_million=None,
        estimated_output_cost_per_million=None,
    )
    priced = model(
        model_id="priced",
        estimated_input_cost_per_million=1.0,
        estimated_output_cost_per_million=2.0,
    )
    assert ModelRouter([unknown_cost, priced]).select(requirements()).model_id == "priced"


def test_router_hard_latency_requirement_rejects_unknown_latency():
    unknown = model(max_latency_ms=None)
    with pytest.raises(GatewayError):
        ModelRouter([unknown]).select(
            ModelRequirements(TaskClass.COMPLEX_REASONING, max_latency_ms=1000)
        )


def test_gateway_rejects_privacy_and_task_requirement_mismatch():
    gateway = CIMSModelGateway(
        router=ModelRouter([model()]),
        adapters={"test-provider": Adapter()},
        credentials=Credentials(),
        security_policy=Policy(),
    )
    with pytest.raises(GatewayError) as error:
        asyncio.run(
            gateway.complete(
                request(), ModelRequirements(TaskClass.COMPLEX_REASONING, privacy_tier="restricted")
            )
        )
    assert error.value.code == ProviderErrorCode.PRIVACY_REJECTED


def test_gateway_rejects_adapter_identity_mismatch():
    class WrongAdapter(Adapter):
        provider_id = "other-provider"

    gateway = CIMSModelGateway(
        router=ModelRouter([model()]),
        adapters={"test-provider": WrongAdapter()},
        credentials=Credentials(),
        security_policy=Policy(),
    )
    with pytest.raises(GatewayError) as error:
        asyncio.run(gateway.complete(request(), requirements()))
    assert error.value.code == ProviderErrorCode.UNAVAILABLE


def test_gateway_rejects_invalid_usage_metadata():
    class InvalidUsageAdapter(Adapter):
        async def generate(self, model, request, *, credential_ref):
            return NormalizedResponse("ok", None, "stop", Usage(10, 5, 12))

    gateway = CIMSModelGateway(
        router=ModelRouter([model()]),
        adapters={"test-provider": InvalidUsageAdapter()},
        credentials=Credentials(),
        security_policy=Policy(),
    )
    with pytest.raises(GatewayError) as error:
        asyncio.run(gateway.complete(request(), requirements()))
    assert error.value.code == ProviderErrorCode.INVALID_RESPONSE


def test_evidence_rejects_duplicate_ids_and_empty_source_type():
    now = datetime.now(UTC)
    first = EvidenceItem("same", "A", "ledger", "AUTHORITATIVE", True, now)
    duplicate = EvidenceItem("same", "B", "ledger", "AUTHORITATIVE", True, now)
    assert classify_evidence([first, duplicate], now=now).classification == EvidenceClass.UNVERIFIED
    invalid = EvidenceItem("bad", "A", "", "AUTHORITATIVE", True, now)
    assert classify_evidence([invalid], now=now).classification == EvidenceClass.UNVERIFIED


def test_retry_rejects_invalid_idempotency_key_and_blank_reason():
    with pytest.raises(ValueError):
        RetryState("task", "default", idempotency_key="not-a-hash")
    with pytest.raises(ValueError):
        RetryState("task", "default").begin().fail("  ", retryable=True)


def test_evidence_rejects_non_boolean_verification_flags():
    now = datetime.now(UTC)
    malformed = EvidenceItem("bad-flag", "A", "ledger", "AUTHORITATIVE", "yes", now)
    assert classify_evidence([malformed], now=now).classification == EvidenceClass.UNVERIFIED
