"""Per-task usage aggregation over CIMS ``UsageMetadata`` (pure functions only).

CIMS owns provider telemetry. This module WRAPS ``UsageMetadata`` in a ``UsageRecord`` that
adds task linkage; it does not change the gateway, the existing metadata schema, or any
provider behaviour. There is no dashboard, no database table and no price table here.

Cost rules:

* ``estimated_cost_usd`` stays ``None`` when unknown. ``None`` is never summed as ``0``.
* A summary exposes ``cost_complete: False`` whenever any call has an unknown cost, and
  ``known_cost_usd`` is then a LOWER BOUND covering only the known calls.
* Pre-flight estimates are kept in separate ``preflight_estimate_*`` fields and are never
  mixed into measured (``provider_measured``) totals.

Records hold identifiers, counts and codes only. A record carrying a prompt/response body or
a credential-like key is rejected (``UsageRecordRejected``).

Alert categories are CONFIGURATION-DRIVEN. This module defines the names only and ships NO
default numeric threshold; an operator supplies thresholds in deployment configuration:
``outage``, ``rate_limit``, ``latency``, ``schema_failure``, ``privacy_rejection``,
``retry_amplification``, ``missing_usage_metadata``, ``cost_anomaly``.
"""

from __future__ import annotations

import math
from collections import Counter
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any, Final, Literal

from app.cims.ai_gateway import PrivacyTier, TaskClass, UsageMetadata
from app.security.forbidden_fields import find_forbidden_keys

TokenSource = Literal["provider_measured", "preflight_estimate"]
OutcomeCategory = Literal["success", "failure", "unknown"]
_TOKEN_SOURCES: Final = ("provider_measured", "preflight_estimate")
_OUTCOMES: Final = ("success", "failure", "unknown")

ALERT_CATEGORIES: Final = (
    "outage",
    "rate_limit",
    "latency",
    "schema_failure",
    "privacy_rejection",
    "retry_amplification",
    "missing_usage_metadata",
    "cost_anomaly",
)

_BODY_KEYS: Final = frozenset(
    {
        "prompt",
        "response",
        "completion",
        "messages",
        "content",
        "body",
        "text",
        "output",
        "input",
        "transcript",
        "utterance",
        "authorization",
        "cookie",
        "credentials",
    }
)


class UsageRecordRejected(ValueError):
    """Record refused. The message is a fixed code and never contains a value."""


@dataclass(frozen=True, slots=True)
class UsageRecord:
    metadata: UsageMetadata
    task_id: str
    execution_id: str
    attempt: int
    task_class: str
    privacy_tier: str
    is_retry: bool
    outcome: OutcomeCategory
    token_source: TokenSource
    extras: Mapping[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not isinstance(self.metadata, UsageMetadata):
            raise UsageRecordRejected("USAGE_RECORD_METADATA_TYPE")
        for name in ("task_id", "execution_id"):
            value = getattr(self, name)
            if not isinstance(value, str) or not value.strip():
                raise UsageRecordRejected(f"USAGE_RECORD_MISSING:{name}")
        if isinstance(self.attempt, bool) or not isinstance(self.attempt, int) or self.attempt < 1:
            raise UsageRecordRejected("USAGE_RECORD_ATTEMPT_INVALID")
        if not isinstance(self.is_retry, bool):
            raise UsageRecordRejected("USAGE_RECORD_IS_RETRY_INVALID")
        if self.outcome not in _OUTCOMES:
            raise UsageRecordRejected("USAGE_RECORD_OUTCOME_INVALID")
        if self.token_source not in _TOKEN_SOURCES:
            raise UsageRecordRejected("USAGE_RECORD_TOKEN_SOURCE_INVALID")
        try:
            TaskClass(self.task_class)
            PrivacyTier(self.privacy_tier)
        except ValueError:
            raise UsageRecordRejected("USAGE_RECORD_CLASS_OR_TIER_INVALID") from None
        if self.extras:
            if find_forbidden_keys(dict(self.extras)) or any(
                str(key).lower() in _BODY_KEYS for key in self.extras
            ):
                raise UsageRecordRejected("USAGE_RECORD_FORBIDDEN_EXTRA_KEY")


def make_usage_record(
    metadata: UsageMetadata,
    *,
    task_id: str,
    execution_id: str,
    attempt: int,
    task_class: str,
    privacy_tier: str,
    is_retry: bool,
    outcome: OutcomeCategory,
    token_source: TokenSource,
    extras: Mapping[str, Any] | None = None,
) -> UsageRecord:
    """Validated constructor. ``extras`` exist only so an unsafe record is rejected loudly."""
    return UsageRecord(
        metadata,
        task_id,
        execution_id,
        attempt,
        task_class,
        privacy_tier,
        is_retry,
        outcome,
        token_source,
        dict(extras or {}),
    )


def _p95_nearest_rank(values: list[int]) -> int | None:
    if not values:
        return None
    ordered = sorted(values)
    rank = max(1, math.ceil(0.95 * len(ordered)))
    return ordered[rank - 1]


def _known(value: int | None) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) else 0


def _empty_bucket() -> dict[str, Any]:
    return {
        "call_count": 0,
        "input_tokens": 0,
        "output_tokens": 0,
        "total_tokens": 0,
        "known_cost_usd": 0.0,
        "unknown_cost_call_count": 0,
    }


def _add(bucket: dict[str, Any], record: UsageRecord) -> None:
    usage = record.metadata.usage
    cost = record.metadata.estimated_cost_usd
    bucket["call_count"] += 1
    bucket["input_tokens"] += _known(usage.input_tokens)
    bucket["output_tokens"] += _known(usage.output_tokens)
    bucket["total_tokens"] += _known(usage.total_tokens)
    if cost is None:
        bucket["unknown_cost_call_count"] += 1
    else:
        bucket["known_cost_usd"] += float(cost)


def aggregate_task_usage(records: Iterable[UsageRecord]) -> dict[tuple[str, str], dict[str, Any]]:
    """Summaries keyed by ``(task_id, execution_id)``. Empty input returns ``{}``.

    Token counts sum KNOWN values only (a ``None`` token count adds nothing and is counted in
    ``unknown_token_call_count``). Failed calls are included. Latency percentile uses the
    nearest-rank method. ``provider_measured`` and ``preflight_estimate`` records are
    aggregated into separate sections and never merged.
    """
    groups: dict[tuple[str, str], list[UsageRecord]] = {}
    for record in records:
        if not isinstance(record, UsageRecord):
            raise UsageRecordRejected("USAGE_RECORD_TYPE")
        groups.setdefault((record.task_id, record.execution_id), []).append(record)
    return {key: _summarize(items) for key, items in groups.items()}


def _summarize(items: list[UsageRecord]) -> dict[str, Any]:
    measured = [r for r in items if r.token_source == "provider_measured"]
    estimated = [r for r in items if r.token_source == "preflight_estimate"]
    totals = _empty_bucket()
    retry = _empty_bucket()
    by_provider_model: dict[str, dict[str, Any]] = {}
    errors: Counter[str] = Counter()
    latencies: list[int] = []
    unknown_token_calls = 0
    failed_calls = 0
    for record in measured:
        _add(totals, record)
        if record.is_retry:
            _add(retry, record)
        provider = record.metadata.provider_id or "unknown"
        label = f"{provider}/{record.metadata.model_id or 'unknown'}"
        _add(by_provider_model.setdefault(label, _empty_bucket()), record)
        usage = record.metadata.usage
        if usage.input_tokens is None or usage.output_tokens is None or usage.total_tokens is None:
            unknown_token_calls += 1
        if record.outcome == "failure":
            failed_calls += 1
        if record.metadata.error_code:
            errors[str(record.metadata.error_code)] += 1
        latency = record.metadata.latency_ms
        if isinstance(latency, int) and not isinstance(latency, bool) and latency >= 0:
            latencies.append(latency)
    estimate_bucket = _empty_bucket()
    for record in estimated:
        _add(estimate_bucket, record)
    return {
        "call_count": totals["call_count"],
        "failed_call_count": failed_calls,
        "provider_model_breakdown": by_provider_model,
        "input_tokens": totals["input_tokens"],
        "output_tokens": totals["output_tokens"],
        "total_tokens": totals["total_tokens"],
        "unknown_token_call_count": unknown_token_calls,
        "known_cost_usd": totals["known_cost_usd"],
        "unknown_cost_call_count": totals["unknown_cost_call_count"],
        "cost_complete": totals["unknown_cost_call_count"] == 0,
        "retry_call_count": retry["call_count"],
        "retry_input_tokens": retry["input_tokens"],
        "retry_output_tokens": retry["output_tokens"],
        "retry_total_tokens": retry["total_tokens"],
        "retry_known_cost_usd": retry["known_cost_usd"],
        "retry_unknown_cost_call_count": retry["unknown_cost_call_count"],
        "latency": {
            "count": len(latencies),
            "min_ms": min(latencies) if latencies else None,
            "mean_ms": (sum(latencies) / len(latencies)) if latencies else None,
            "p95_ms_nearest_rank": _p95_nearest_rank(latencies),
        },
        "error_category_counts": dict(errors),
        "preflight_estimate": {
            "call_count": estimate_bucket["call_count"],
            "input_tokens": estimate_bucket["input_tokens"],
            "output_tokens": estimate_bucket["output_tokens"],
            "total_tokens": estimate_bucket["total_tokens"],
            "known_cost_usd": estimate_bucket["known_cost_usd"],
            "unknown_cost_call_count": estimate_bucket["unknown_cost_call_count"],
            "note": "Estimates are never included in measured totals above.",
        },
    }
