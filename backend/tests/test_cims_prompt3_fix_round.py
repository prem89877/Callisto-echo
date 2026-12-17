"""Regression tests for the Prompt 3 fix round."""

from __future__ import annotations

import asyncio
import dataclasses
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from app.aisl.supply_chain import ModelHosting, ModelSecurityRecord, ModelSecurityRegistry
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
    UsageMetadata,
)
from app.cims.aisl_policy import AISLRegistryModelUsePolicy
from app.cims.evidence import EvidenceClass, EvidenceItem, classify_evidence
from app.cims.provider_status import InMemoryProviderStatus
from app.cims.retry import Reconciliation, RetryState, RetryStatus, stable_idempotency_key
from app.verification.authority import Domain

NOW = datetime(2026, 12, 16, tzinfo=UTC)
SCHEMA = {
    "type": "object",
    "required": ["amount"],
    "additionalProperties": False,
    "properties": {"amount": {"type": "integer"}},
}


def item(key, value="42", authority="AUTHORITATIVE", verified=True, complete=True, age=0):
    when = NOW - timedelta(seconds=age)
    return EvidenceItem(key, value, "src", authority, verified, when, complete)


def kind(items, **kwargs):
    return classify_evidence(items, now=NOW, **kwargs).classification


@pytest.mark.parametrize(
    "other",
    [
        item("b", "43", "TRUSTED"),
        item("b", "43", verified=False),
        item("b", "43", complete=False),
    ],
)
def test_official_disagreement_is_conflict(other):
    assert kind([item("a"), other]) == EvidenceClass.CONFLICT


def test_two_trusted_disagreeing_is_conflict():
    pair = [item("a", "1", "TRUSTED"), item("b", "2", "TRUSTED")]
    assert kind(pair) == EvidenceClass.CONFLICT


def test_untrusted_disagreement_blocks_only_consequential():
    items = [item("a"), item("b", "43", "UNTRUSTED")]
    assert kind(items) == EvidenceClass.VERIFIED
    assert kind(items, consequential=True) == EvidenceClass.CONFLICT


def test_domain_freshness_history_and_clock_skew():
    assert kind([item("a", age=600)]) == EvidenceClass.VERIFIED
    assert kind([item("a", age=600)], domain=Domain.PAYMENT) == EvidenceClass.UNVERIFIED
    history = [item("a", "success"), item("b", "pending", "TRUSTED", age=30)]
    assert kind(history, domain=Domain.PAYMENT) == EvidenceClass.VERIFIED
    assert kind([item("a", age=-2)]) == EvidenceClass.VERIFIED
    assert kind([item("a", age=-60)]) == EvidenceClass.UNVERIFIED


def model(provider="p1", **overrides):
    values = dict(
        provider_id=provider,
        model_id=f"{provider}-model",
        model_version="v1",
        capabilities=frozenset({Capability.STRUCTURED_OUTPUT, Capability.COMPLEX_REASONING}),
        context_window_tokens=32_000,
        max_output_tokens=4096,
        supports_json_schema=True,
        critical_approved=True,
        estimated_input_cost_per_million=1.0,
        estimated_output_cost_per_million=2.0,
    )
    values.update(overrides)
    return OperationalModel(**values)


class Adapter:
    def __init__(self, provider="p1", *, error=None, response=None):
        self.provider_id = provider
        self.error = error
        self.response = response or NormalizedResponse("ok", {"amount": 1}, "stop", Usage(1, 1, 2))
        self.calls = 0

    async def generate(self, model, request, *, credential_ref):
        self.calls += 1
        if self.error:
            raise self.error
        return self.response


class Credentials:
    async def resolve(self, provider_id):
        return "ref"


class Policy:
    def __init__(self, answer=True):
        self.answer = answer
        self.seen = []

    async def authorize_model_use(self, **kwargs):
        self.seen.append(kwargs["provider_id"])
        if isinstance(self.answer, Exception):
            raise self.answer
        return self.answer


class Sink:
    def __init__(self):
        self.rows: list[UsageMetadata] = []

    async def record(self, metadata):
        self.rows.append(metadata)


def gateway(models=None, adapters=None, **kwargs):
    models = models or [model()]
    adapters = adapters or [Adapter()]
    kwargs.setdefault("security_policy", Policy())
    kwargs.setdefault("credentials", Credentials())
    return CIMSModelGateway(
        router=ModelRouter(models), adapters={a.provider_id: a for a in adapters}, **kwargs
    )


def request(**overrides):
    values = dict(
        task_id="t1",
        task_class=TaskClass.COMPLEX_REASONING,
        system_instruction="s",
        user_content="u",
    )
    values.update(overrides)
    return NormalizedRequest(**values)


NEEDS = ModelRequirements(TaskClass.COMPLEX_REASONING)


def failure(gw, req=None, needs=NEEDS) -> GatewayError:
    with pytest.raises(GatewayError) as caught:
        asyncio.run(gw.complete(req or request(), needs))
    return caught.value


@pytest.mark.parametrize("answer", ["denied", 1, None, ConnectionError("secret-host")])
def test_only_literal_true_approves_and_errors_are_sanitized(answer):
    adapter = Adapter()
    error = failure(gateway(adapters=[adapter], security_policy=Policy(answer)))
    assert error.code == ProviderErrorCode.PRIVACY_REJECTED
    assert "secret" not in str(error) and adapter.calls == 0


def test_credential_failure_and_timeout_fail_closed():
    class Slow(Credentials):
        async def resolve(self, provider_id):
            await asyncio.sleep(1)

    error = failure(gateway(credentials=Slow(), dependency_timeout_seconds=0.01))
    assert error.code == ProviderErrorCode.AUTHENTICATION and not error.retryable


@pytest.mark.parametrize("structured", [{"amount": "1"}, {}, {"amount": 1, "x": 2}, None])
def test_schema_violations_rejected(structured):
    adapter = Adapter(response=NormalizedResponse("ok", structured, "stop"))
    error = failure(gateway(adapters=[adapter]), request(response_schema=SCHEMA))
    assert error.code == ProviderErrorCode.INVALID_RESPONSE


@pytest.mark.parametrize("reason", ["length", "content_filter", None, "MAX_TOKENS"])
def test_incomplete_finish_reasons_rejected(reason):
    adapter = Adapter(response=NormalizedResponse("ok", None, reason))
    assert failure(gateway(adapters=[adapter])).code == ProviderErrorCode.INVALID_RESPONSE


def test_unsupported_schema_keyword_rejected_before_dispatch():
    error = failure(gateway(), request(response_schema={"type": "string", "minLength": 3}))
    assert error.code == ProviderErrorCode.INVALID_REQUEST


def test_non_integer_usage_is_invalid_response():
    adapter = Adapter(response=NormalizedResponse("ok", None, "stop", Usage("1", 2, 3)))
    assert failure(gateway(adapters=[adapter])).code == ProviderErrorCode.INVALID_RESPONSE


def test_router_hard_filters():
    weak = model(capabilities=frozenset())
    cloud = model(privacy_tiers=frozenset({"local_only"}))
    local = ModelRequirements(TaskClass.COMPLEX_REASONING, privacy_tier="local_only")
    critical = ModelRequirements(TaskClass.COMPLEX_REASONING, critical=True)
    for candidate, needs in [
        (weak, NEEDS),
        (cloud, local),
        (model(critical_approved=False), critical),
        (model(), ModelRequirements(TaskClass.COMPLEX_REASONING, min_reliability=0.9)),
    ]:
        with pytest.raises(GatewayError):
            ModelRouter([candidate]).select(needs)
    costly = ModelRequirements(TaskClass.COMPLEX_REASONING, max_cost_usd=0.000001)
    with pytest.raises(GatewayError):
        ModelRouter([model()]).select(costly, input_tokens=100, output_tokens=100)


def test_context_window_uses_request_size():
    error = failure(gateway([model(context_window_tokens=100)]), request(user_content="x " * 500))
    assert error.code == ProviderErrorCode.UNAVAILABLE


def test_output_limit_selects_another_eligible_model():
    small = model("p0", max_output_tokens=10)
    result = asyncio.run(
        gateway([small, model()], [Adapter("p0"), Adapter()]).complete(request(), NEEDS)
    )
    assert result.metadata.provider_id == "p1"


def test_failures_are_recorded_with_metadata():
    sink = Sink()
    adapter = Adapter(error=GatewayError(ProviderErrorCode.TIMEOUT, "slow"))
    error = failure(gateway(adapters=[adapter], usage_sink=sink))
    assert sink.rows == [error.metadata]
    assert (error.metadata.provider_id, error.metadata.error_code) == ("p1", "timeout")


def test_adapter_cannot_mark_authentication_retryable():
    error = GatewayError(ProviderErrorCode.AUTHENTICATION, "no", retryable=True)
    assert not error.retryable


def run_retry(gw, state):
    saved, delays = [], []

    async def persist(value):
        saved.append(value)

    async def sleep(seconds):
        delays.append(seconds)

    async def go():
        return await gw.complete_with_retry(request(), NEEDS, state, persist=persist, sleep=sleep)

    return go, saved, delays


def test_retry_falls_back_and_reapproves():
    limited = GatewayError(ProviderErrorCode.RATE_LIMIT, "429", retry_after_seconds=600)
    policy = Policy()
    gw = gateway(
        [model("p1"), model("p2")],
        [Adapter("p1", error=limited), Adapter("p2")],
        security_policy=policy,
    )
    go, saved, delays = run_retry(gw, RetryState("t1", "infer"))
    result, state = asyncio.run(go())
    assert result.metadata.provider_id == "p2" and policy.seen == ["p1", "p2"]
    assert state.status == RetryStatus.COMPLETED and state.retry_count == 1
    assert delays == [1.0] and saved[0].status == RetryStatus.IN_PROGRESS


def test_retry_is_bounded_and_long_retry_after_goes_manual():
    down = Adapter(error=GatewayError(ProviderErrorCode.TIMEOUT, "slow"))
    go, saved, _ = run_retry(gateway(adapters=[down]), RetryState("t1", "infer"))
    with pytest.raises(GatewayError):
        asyncio.run(go())
    assert down.calls == 3 and saved[-1].status == RetryStatus.TERMINAL_FAILURE

    limited = Adapter(
        error=GatewayError(ProviderErrorCode.RATE_LIMIT, "429", retry_after_seconds=600)
    )
    go, saved, delays = run_retry(gateway(adapters=[limited]), RetryState("t1", "infer"))
    with pytest.raises(GatewayError) as caught:
        asyncio.run(go())
    assert not delays and caught.value.retry_state.can_retry
    with pytest.raises(ValueError, match="retry_backoff_active"):
        caught.value.retry_state.begin()


def test_provider_status_skips_outage_and_reports_rate_limit():
    status = InMemoryProviderStatus()
    status.set_outage("p1")
    gw = gateway([model("p1"), model("p2")], [Adapter("p1"), Adapter("p2")], provider_status=status)
    assert asyncio.run(gw.complete(request(), NEEDS)).metadata.provider_id == "p2"
    status.set_rate_limited("p2", 60)
    error = failure(gw)
    assert error.code == ProviderErrorCode.RATE_LIMIT and error.retry_after_seconds > 0


def test_idempotency_keys_are_operation_bound():
    assert stable_idempotency_key("a:b", "c") != stable_idempotency_key("a", "b:c")
    assert RetryState("t", "pay").idempotency_key != RetryState("t", "notify").idempotency_key
    with pytest.raises(ValueError):
        RetryState("t", "pay", idempotency_key=stable_idempotency_key("t", "notify"))


def test_uncertain_requires_reconciliation():
    uncertain = RetryState("t", "pay").begin().mark_uncertain("timeout")
    with pytest.raises(ValueError):
        uncertain.begin()
    assert uncertain.reconcile(Reconciliation.APPLIED).status == RetryStatus.COMPLETED
    assert uncertain.reconcile(Reconciliation.STILL_UNKNOWN) == uncertain
    assert uncertain.reconcile(Reconciliation.NOT_APPLIED).can_retry


def test_aisl_registry_adapter():
    registry = ModelSecurityRegistry()
    registry.register(
        ModelSecurityRecord(
            provider_ref="p1",
            model_id="p1-model",
            model_version="v1",
            capabilities=("reasoning",),
            deployment_location="test",
            data_processing_terms="terms",
            security_configuration={"tls": True},
            context_limit=1000,
            supports_tool_calling=False,
            hosting=ModelHosting.HOSTED_API,
        )
    )
    policy = AISLRegistryModelUsePolicy(registry)

    def ask(version="v1", tier="standard"):
        return asyncio.run(
            policy.authorize_model_use(
                provider_id="p1",
                model_id="p1-model",
                model_version=version,
                task_class="complex_reasoning",
                privacy_tier=tier,
            )
        )

    assert ask() is False  # registered but not validated
    registry.validate("p1", "p1-model", provider_risk="LOW")
    assert ask() is True
    assert ask("v2") is False
    assert ask(tier="local_only") is False


@pytest.mark.parametrize(
    ("name", "contract"),
    [
        ("ai_gateway", NormalizedRequest),
        ("ai_gateway_response", NormalizedResponse),
        ("usage_metadata", UsageMetadata),
        ("model_requirements", ModelRequirements),
        ("retry_state", RetryState),
    ],
)
def test_json_contracts_match_dataclasses(name, contract):
    path = Path(__file__).resolve().parents[1] / f"app/cims/{name}.schema.json"
    properties = json.loads(path.read_text())["properties"]
    assert set(properties) == {f.name for f in dataclasses.fields(contract)}


def test_total_outage_is_retryable():
    status = InMemoryProviderStatus()
    status.set_outage("p1")
    error = failure(gateway(provider_status=status))
    assert error.code == ProviderErrorCode.UNAVAILABLE and error.retryable
