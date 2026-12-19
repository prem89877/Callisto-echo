"""Fix 5: usage aggregation and privacy of cost telemetry."""

from __future__ import annotations

import dataclasses

import pytest

from app.cims import ai_gateway as gw
from app.cims.usage_aggregation import (
    UsageRecordRejected,
    aggregate_task_usage,
    make_usage_record,
)

pytestmark = pytest.mark.p2_case(
    suite="cost_usage",
    requirement_id="P6-FIX5",
    fixture_version="1",
    provider_validation="SYNTHETIC",
)


def meta(cost, tin=10, tout=5, latency=100, error=None, provider="prov-a", model="m1"):
    fields = {f.name for f in dataclasses.fields(gw.UsageMetadata)}
    values = {
        "request_id": "r",
        "provider_id": provider,
        "model_id": model,
        "estimated_cost_usd": cost,
        "latency_ms": latency,
        "error_code": error,
        "usage": gw.Usage(
            input_tokens=tin, output_tokens=tout, total_tokens=None if tin is None else tin + tout
        ),
    }
    return gw.UsageMetadata(**{k: v for k, v in values.items() if k in fields})


def rec(cost, attempt=1, retry=False, outcome="success", source="provider_measured", **kw):
    return make_usage_record(
        meta(cost, **kw),
        task_id="t1",
        execution_id="e1",
        attempt=attempt,
        task_class="simple_extraction",
        privacy_tier="standard",
        is_retry=retry,
        outcome=outcome,
        token_source=source,
    )


def summary(records):
    return aggregate_task_usage(records)[("t1", "e1")]


def test_all_known_cost():
    s = summary([rec(0.5), rec(0.25)])
    assert s["known_cost_usd"] == 0.75 and s["cost_complete"] is True
    assert s["total_tokens"] == 30 and s["call_count"] == 2


def test_mixed_known_unknown_cost_is_never_zero_summed():
    s = summary([rec(0.5), rec(None)])
    assert s["known_cost_usd"] == 0.5 and s["unknown_cost_call_count"] == 1
    assert s["cost_complete"] is False


def test_retries_counted_separately_and_failed_calls_included():
    s = summary([rec(1.0), rec(2.0, attempt=2, retry=True, outcome="failure", error="timeout")])
    assert s["retry_call_count"] == 1 and s["retry_known_cost_usd"] == 2.0
    assert s["failed_call_count"] == 1 and s["known_cost_usd"] == 3.0
    assert s["error_category_counts"] == {"timeout": 1}


def test_empty_input_and_zero_token_call():
    assert aggregate_task_usage([]) == {}
    s = summary([rec(0.0, tin=0, tout=0)])
    assert s["total_tokens"] == 0 and s["cost_complete"] is True


def test_unknown_token_counts_are_not_summed_as_zero_silently():
    s = summary([rec(None, tin=None, tout=None)])
    assert s["unknown_token_call_count"] == 1 and s["cost_complete"] is False


def test_estimate_and_measured_are_separated():
    s = summary([rec(1.0), rec(9.0, source="preflight_estimate")])
    assert s["known_cost_usd"] == 1.0 and s["call_count"] == 1
    assert s["preflight_estimate"]["known_cost_usd"] == 9.0


def test_latency_nearest_rank_p95():
    s = summary([rec(0.1, latency=v) for v in range(1, 21)])
    lat = s["latency"]
    got = (lat["count"], lat["min_ms"], lat["mean_ms"], lat["p95_ms_nearest_rank"])
    assert got == (20, 1, 10.5, 19)


@pytest.mark.parametrize("key", ["prompt", "response", "api_key", "authorization"])
def test_record_with_body_or_credential_keys_is_rejected(key):
    with pytest.raises(UsageRecordRejected):
        make_usage_record(
            meta(0.1),
            task_id="t",
            execution_id="e",
            attempt=1,
            task_class="simple_extraction",
            privacy_tier="standard",
            is_retry=False,
            outcome="success",
            token_source="provider_measured",
            extras={key: "x"},
        )


def test_record_fields_contain_no_body_field():
    names = {f.name for f in dataclasses.fields(gw.UsageMetadata)}
    assert not names & {"prompt", "response", "messages", "content"}
