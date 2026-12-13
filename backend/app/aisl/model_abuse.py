"""Prompt 9 Component 12: atomic admission, usage budgets and abuse signals.

AISL emits signals/containment recommendations only. AASF owns account enforcement;
CIMS owns operational provider quotas. In-memory storage is process-local; production
must inject a shared atomic UsageStore (for example a Redis Lua or SQL transaction adapter).
"""

from __future__ import annotations

import math
import re
import threading
import time
import uuid
from collections import defaultdict, deque
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Protocol


@dataclass(frozen=True)
class UsageLimits:
    requests_per_minute: int = 60
    tokens_per_minute: int = 60_000
    concurrent_requests: int = 8
    daily_tokens: int = 1_000_000
    input_token_cap: int = 16_000
    output_token_cap: int = 4_000
    context_token_cap: int = 24_000
    spend_limit_usd: float = 25.0
    task_budget_usd: float = 2.0
    # Optional overrides keyed by user/session/org/provider scope identifier.
    requests_per_minute_overrides: dict[str, int] | None = None
    tokens_per_minute_overrides: dict[str, int] | None = None
    daily_token_overrides: dict[str, int] | None = None
    concurrent_overrides: dict[str, int] | None = None
    provider_spend_limits_usd: dict[str, float] | None = None

    def __post_init__(self) -> None:
        positive = (
            self.requests_per_minute,
            self.tokens_per_minute,
            self.concurrent_requests,
            self.daily_tokens,
            self.input_token_cap,
            self.output_token_cap,
            self.context_token_cap,
        )
        if any(
            not isinstance(value, int) or isinstance(value, bool) or value <= 0
            for value in positive
        ):
            raise ValueError(
                "request, token, concurrency and daily limits must be positive integers"
            )
        money = (
            self.spend_limit_usd,
            self.task_budget_usd,
            *(self.provider_spend_limits_usd or {}).values(),
        )
        if any(
            not isinstance(value, (int, float)) or not math.isfinite(value) or value < 0
            for value in money
        ):
            raise ValueError("spend limits must be finite and non-negative")
        for mapping in (
            self.requests_per_minute_overrides,
            self.tokens_per_minute_overrides,
            self.daily_token_overrides,
            self.concurrent_overrides,
        ):
            if mapping and any(
                not isinstance(value, int) or isinstance(value, bool) or value <= 0
                for value in mapping.values()
            ):
                raise ValueError("per-scope usage overrides must be positive integers")


@dataclass(frozen=True)
class AbuseSignal:
    kind: str
    severity: str
    subject: str
    detail: str
    containment_recommendation: str


class UsageLimitError(ValueError):
    """Raised when a request cannot be safely admitted or reconciled."""


class UsageStore(Protocol):
    """Atomic shared-state contract; each method must be transactionally atomic."""

    def admit(
        self,
        *,
        reservation_id: str,
        scopes: tuple[tuple[str, str], ...],
        request_cost: int,
        token_cost: int,
        principal_id: str,
        task_id: str,
        estimated_cost_usd: float,
        limits: UsageLimits,
        now: float,
    ) -> None: ...
    def begin(self, reservation_id: str, limits: UsageLimits) -> None: ...
    def finish(
        self,
        reservation_id: str,
        *,
        principal_id: str,
        task_id: str,
        actual_tokens: int,
        cost_usd: float,
        limits: UsageLimits,
    ) -> None: ...


class InMemoryUsageStore:
    """Thread-safe local store for tests/single process; not multi-worker durable."""

    def __init__(self) -> None:
        self.lock = threading.RLock()
        self.buckets: dict[tuple[str, str, str], tuple[float, float]] = {}
        self.daily: dict[tuple[str, str, int], int] = defaultdict(int)
        self.active: dict[tuple[str, str], int] = defaultdict(int)
        self.spend: dict[str, float] = defaultdict(float)
        self.task_spend: dict[tuple[str, str], float] = defaultdict(float)
        self.provider_spend: dict[str, float] = defaultdict(float)
        self.reserved_spend: dict[str, float] = defaultdict(float)
        self.reserved_task_spend: dict[tuple[str, str], float] = defaultdict(float)
        self.reserved_provider_spend: dict[str, float] = defaultdict(float)
        self.reservations: dict[str, dict] = {}

    @staticmethod
    def _override(mapping: dict[str, int] | None, scope: str, key: str, default: int) -> int:
        return (mapping or {}).get(f"{scope}:{key}", default)

    def _bucket_consume(
        self, scope: str, key: str, kind: str, amount: int, capacity: int, now: float
    ) -> bool:
        bkey = (scope, key, kind)
        previous, updated = self.buckets.get(bkey, (float(capacity), now))
        refill = capacity / 60.0
        available = min(float(capacity), previous + max(0.0, now - updated) * refill)
        if amount > available:
            self.buckets[bkey] = (available, now)
            return False
        self.buckets[bkey] = (available - amount, now)
        return True

    def admit(
        self,
        *,
        reservation_id: str,
        scopes: tuple[tuple[str, str], ...],
        request_cost: int,
        token_cost: int,
        principal_id: str,
        task_id: str,
        estimated_cost_usd: float,
        limits: UsageLimits,
        now: float,
    ) -> None:
        with self.lock:
            if reservation_id in self.reservations:
                raise UsageLimitError("duplicate usage reservation")
            if not math.isfinite(estimated_cost_usd) or estimated_cost_usd < 0:
                raise UsageLimitError("estimated cost must be finite and non-negative")
            if (
                self.spend[principal_id] + self.reserved_spend[principal_id] + estimated_cost_usd
                > limits.spend_limit_usd
            ):
                raise UsageLimitError("principal spend budget exhausted before dispatch")
            task_key = (principal_id, task_id)
            if (
                self.task_spend[task_key] + self.reserved_task_spend[task_key] + estimated_cost_usd
                > limits.task_budget_usd
            ):
                raise UsageLimitError("per-task budget exhausted before dispatch")
            provider_key = next((key for scope, key in scopes if scope == "provider"), None)
            provider_cap = (limits.provider_spend_limits_usd or {}).get(provider_key or "")
            if (
                provider_key
                and provider_cap is not None
                and self.provider_spend[provider_key]
                + self.reserved_provider_spend[provider_key]
                + estimated_cost_usd
                > provider_cap
            ):
                raise UsageLimitError("provider budget exhausted before dispatch")
            # Validate all limits first, then commit buckets and daily reservation together.
            for scope, key in scopes:
                rpm = self._override(
                    limits.requests_per_minute_overrides, scope, key, limits.requests_per_minute
                )
                tpm = self._override(
                    limits.tokens_per_minute_overrides, scope, key, limits.tokens_per_minute
                )
                daily_cap = self._override(
                    limits.daily_token_overrides, scope, key, limits.daily_tokens
                )
                day = int(now // 86400)
                if self.daily[(scope, key, day)] + token_cost > daily_cap:
                    raise UsageLimitError(f"{scope} daily token quota exceeded")
                for kind, amount, capacity in (
                    ("requests", request_cost, rpm),
                    ("tokens", token_cost, tpm),
                ):
                    prev, updated = self.buckets.get((scope, key, kind), (float(capacity), now))
                    available = min(
                        float(capacity), prev + max(0.0, now - updated) * capacity / 60.0
                    )
                    if amount > available:
                        raise UsageLimitError(f"{scope} {kind}-per-minute limit exceeded")
            # All dimensions passed: now mutate atomically under this lock.
            for scope, key in scopes:
                rpm = self._override(
                    limits.requests_per_minute_overrides, scope, key, limits.requests_per_minute
                )
                tpm = self._override(
                    limits.tokens_per_minute_overrides, scope, key, limits.tokens_per_minute
                )
                self._bucket_consume(scope, key, "requests", request_cost, rpm, now)
                self._bucket_consume(scope, key, "tokens", token_cost, tpm, now)
                self.daily[(scope, key, int(now // 86400))] += token_cost
            self.reservations[reservation_id] = {
                "scopes": scopes,
                "reserved_tokens": token_cost,
                "day": int(now // 86400),
                "started": False,
                "principal_id": principal_id,
                "task_id": task_id,
                "estimated_cost_usd": estimated_cost_usd,
            }
            self.reserved_spend[principal_id] += estimated_cost_usd
            self.reserved_task_spend[task_key] += estimated_cost_usd
            if provider_key:
                self.reserved_provider_spend[provider_key] += estimated_cost_usd

    def begin(self, reservation_id: str, limits: UsageLimits) -> None:
        with self.lock:
            if reservation_id not in self.reservations:
                raise UsageLimitError("usage reservation not found")
            if self.reservations[reservation_id]["started"]:
                raise UsageLimitError("usage reservation already started")
            for scope, key in self.reservations[reservation_id]["scopes"]:
                cap = (limits.concurrent_overrides or {}).get(
                    f"{scope}:{key}", limits.concurrent_requests
                )
                if self.active[(scope, key)] >= cap:
                    raise UsageLimitError(f"{scope} concurrent request limit exceeded")
            for scope, key in self.reservations[reservation_id]["scopes"]:
                self.active[(scope, key)] += 1
            self.reservations[reservation_id]["started"] = True

    def finish(
        self,
        reservation_id: str,
        *,
        principal_id: str,
        task_id: str,
        actual_tokens: int,
        cost_usd: float,
        limits: UsageLimits,
    ) -> None:
        with self.lock:
            reservation = self.reservations.get(reservation_id)
            if reservation is None:
                raise UsageLimitError("unknown or already finalized usage reservation")
            if actual_tokens < 0 or not math.isfinite(cost_usd) or cost_usd < 0:
                raise UsageLimitError("invalid usage accounting")
            reserved_cost = reservation["estimated_cost_usd"]
            reserved_principal = reservation["principal_id"]
            principal_spend = self.spend[principal_id] + cost_usd
            task_spend = self.task_spend[(principal_id, task_id)] + cost_usd
            if principal_id != reserved_principal or task_id != reservation["task_id"]:
                raise UsageLimitError("usage finalization principal/task mismatch")
            if (
                principal_spend + self.reserved_spend[principal_id] - reserved_cost
                > limits.spend_limit_usd
            ):
                raise UsageLimitError("principal spend limit exceeded")
            if (
                task_spend + self.reserved_task_spend[(principal_id, task_id)] - reserved_cost
                > limits.task_budget_usd
            ):
                raise UsageLimitError("per-task budget exceeded")
            if principal_spend > limits.spend_limit_usd:
                raise UsageLimitError("principal spend limit exceeded")
            if task_spend > limits.task_budget_usd:
                raise UsageLimitError("per-task budget exceeded")
            provider_scope = next(
                (key for scope, key in reservation["scopes"] if scope == "provider"), None
            )
            provider_cap = (limits.provider_spend_limits_usd or {}).get(provider_scope or "")
            if (
                provider_scope
                and provider_cap is not None
                and self.provider_spend[provider_scope]
                + self.reserved_provider_spend[provider_scope]
                - reserved_cost
                + cost_usd
                > provider_cap
            ):
                raise UsageLimitError("provider spend limit exceeded")
            # Daily estimate was reserved at admission. Add only the positive delta, or refund.
            reserved = reservation["reserved_tokens"]
            delta = actual_tokens - reserved
            for scope, key in reservation["scopes"]:
                day_key = (scope, key, reservation["day"])
                daily_cap = self._override(
                    limits.daily_token_overrides, scope, key, limits.daily_tokens
                )
                if self.daily[day_key] + delta > daily_cap:
                    raise UsageLimitError(
                        f"{scope} daily token quota exceeded after reconciliation"
                    )
            for scope, key in reservation["scopes"]:
                day_key = (scope, key, reservation["day"])
                self.daily[day_key] = max(0, self.daily[day_key] + delta)
                if reservation["started"]:
                    self.active[(scope, key)] = max(0, self.active[(scope, key)] - 1)
            self.reserved_spend[principal_id] = max(
                0.0, self.reserved_spend[principal_id] - reserved_cost
            )
            self.reserved_task_spend[(principal_id, task_id)] = max(
                0.0, self.reserved_task_spend[(principal_id, task_id)] - reserved_cost
            )
            if provider_scope:
                self.reserved_provider_spend[provider_scope] = max(
                    0.0, self.reserved_provider_spend[provider_scope] - reserved_cost
                )
            self.spend[principal_id] = principal_spend
            self.task_spend[(principal_id, task_id)] = task_spend
            if provider_scope:
                self.provider_spend[provider_scope] += cost_usd
            del self.reservations[reservation_id]

    def cancel(self, reservation_id: str) -> None:
        with self.lock:
            reservation = self.reservations.pop(reservation_id, None)
            if reservation is None:
                return
            for scope, key in reservation["scopes"]:
                day_key = (scope, key, reservation["day"])
                self.daily[day_key] = max(0, self.daily[day_key] - reservation["reserved_tokens"])
                if reservation["started"]:
                    self.active[(scope, key)] = max(0, self.active[(scope, key)] - 1)
            principal = reservation["principal_id"]
            task_key = (principal, reservation["task_id"])
            estimate = reservation["estimated_cost_usd"]
            self.reserved_spend[principal] = max(0.0, self.reserved_spend[principal] - estimate)
            self.reserved_task_spend[task_key] = max(
                0.0, self.reserved_task_spend[task_key] - estimate
            )
            provider = next(
                (key for scope, key in reservation["scopes"] if scope == "provider"), None
            )
            if provider:
                self.reserved_provider_spend[provider] = max(
                    0.0, self.reserved_provider_spend[provider] - estimate
                )


class TokenBucket:
    """Standalone token bucket useful for deterministic tests and adapters."""

    def __init__(self, capacity: float, refill_per_second: float):
        if capacity <= 0 or refill_per_second <= 0:
            raise ValueError("bucket values must be positive")
        self.capacity, self.refill = capacity, refill_per_second
        self.tokens, self.updated = capacity, time.monotonic()
        self._lock = threading.Lock()

    def consume(self, amount: float = 1, now: float | None = None) -> bool:
        if amount < 0 or not math.isfinite(amount):
            raise ValueError("bucket amount must be finite and non-negative")
        now = time.monotonic() if now is None else now
        with self._lock:
            available = min(self.capacity, self.tokens + max(0.0, now - self.updated) * self.refill)
            self.updated = now
            if amount > available:
                self.tokens = available
                return False
            self.tokens = available - amount
            return True


class ModelAbuseGuard:
    def __init__(self, limits: UsageLimits | None = None, *, store: UsageStore | None = None):
        self.limits = limits or UsageLimits()
        self.store = store or InMemoryUsageStore()
        self._events: dict[str, deque[tuple[float, str]]] = defaultdict(lambda: deque(maxlen=1000))
        self._event_lock = threading.Lock()

    @staticmethod
    def _scopes(
        user_id: str, session_id: str, organization_id: str, model_provider: str
    ) -> tuple[tuple[str, str], ...]:
        values = (
            ("user", user_id),
            ("session", session_id),
            ("organization", organization_id),
            ("provider", model_provider),
        )
        if any(not isinstance(key, str) or not key.strip() for _, key in values):
            raise UsageLimitError("all usage scopes are required")
        return values

    def admit(
        self,
        *,
        user_id: str,
        session_id: str,
        organization_id: str,
        model_provider: str,
        estimated_input_tokens: int,
        requested_output_tokens: int,
        context_tokens: int,
        now: float | None = None,
        task_id: str = "unassigned",
        estimated_cost_usd: float = 0.0,
    ) -> str:
        values = (estimated_input_tokens, requested_output_tokens, context_tokens)
        if any(not isinstance(v, int) or isinstance(v, bool) or v < 0 for v in values):
            raise UsageLimitError("token estimates must be non-negative integers")
        if (
            not isinstance(estimated_cost_usd, (int, float))
            or not math.isfinite(estimated_cost_usd)
            or estimated_cost_usd < 0
            or not task_id
        ):
            raise UsageLimitError("estimated cost and task id are invalid")
        lim = self.limits
        if (
            estimated_input_tokens > lim.input_token_cap
            or requested_output_tokens > lim.output_token_cap
        ):
            raise UsageLimitError("input/output token cap exceeded")
        if context_tokens > lim.context_token_cap:
            raise UsageLimitError("context token cap exceeded")
        if estimated_input_tokens > context_tokens:
            raise UsageLimitError("estimated input tokens exceed context budget")
        if estimated_input_tokens + requested_output_tokens > lim.tokens_per_minute:
            raise UsageLimitError("request token estimate exceeds per-minute capacity")
        now = time.time() if now is None else now
        scopes = self._scopes(user_id, session_id, organization_id, model_provider)
        reservation_id = uuid.uuid4().hex
        self.store.admit(
            reservation_id=reservation_id,
            scopes=scopes,
            request_cost=1,
            token_cost=estimated_input_tokens + requested_output_tokens,
            principal_id=user_id,
            task_id=task_id,
            estimated_cost_usd=estimated_cost_usd,
            limits=lim,
            now=now,
        )
        with self._event_lock:
            self._events[user_id].append((now, model_provider))
        return reservation_id

    def begin(
        self,
        principal_id: str,
        *,
        reservation_id: str | None = None,
        session_id: str | None = None,
        organization_id: str | None = None,
        model_provider: str | None = None,
    ) -> str:
        # Compatibility path creates a zero-token reservation; new callers should call admit().
        if reservation_id is None:
            scopes = (
                ("user", principal_id),
                ("session", session_id or principal_id),
                ("organization", organization_id or principal_id),
                ("provider", model_provider or "unspecified"),
            )
            reservation_id = uuid.uuid4().hex
            self.store.admit(
                reservation_id=reservation_id,
                scopes=scopes,
                request_cost=0,
                token_cost=0,
                principal_id=principal_id,
                task_id="unassigned",
                estimated_cost_usd=0.0,
                limits=self.limits,
                now=time.time(),
            )
        self.store.begin(reservation_id, self.limits)
        return reservation_id

    def finish(
        self,
        principal_id: str,
        *,
        input_tokens: int,
        output_tokens: int,
        cost_usd: float,
        task_id: str,
        session_id: str | None = None,
        organization_id: str | None = None,
        model_provider: str | None = None,
        reservation_id: str | None = None,
    ) -> None:
        if any(
            not isinstance(v, int) or isinstance(v, bool) or v < 0
            for v in (input_tokens, output_tokens)
        ):
            raise UsageLimitError("actual token counts must be non-negative integers")
        if (
            input_tokens > self.limits.input_token_cap
            or output_tokens > self.limits.output_token_cap
        ):
            raise UsageLimitError("actual input/output token cap exceeded")
        if (
            not task_id
            or not isinstance(cost_usd, (int, float))
            or not math.isfinite(cost_usd)
            or cost_usd < 0
        ):
            raise UsageLimitError("task id or actual cost is invalid")
        if reservation_id is None:
            # Legacy compatibility: find exactly one active local reservation for principal.
            candidates = [
                rid
                for rid, item in getattr(self.store, "reservations", {}).items()
                if item["scopes"][0] == ("user", principal_id) and item["started"]
            ]
            if len(candidates) != 1:
                raise UsageLimitError("reservation_id required when usage is ambiguous")
            reservation_id = candidates[0]
        self.store.finish(
            reservation_id,
            principal_id=principal_id,
            task_id=task_id,
            actual_tokens=input_tokens + output_tokens,
            cost_usd=cost_usd,
            limits=self.limits,
        )

    def cancel(self, reservation_id: str) -> None:
        cancel = getattr(self.store, "cancel", None)
        if cancel is None:
            raise UsageLimitError("usage store must implement cancellation")
        cancel(reservation_id)

    @contextmanager
    def request(
        self,
        *,
        user_id: str,
        session_id: str,
        organization_id: str,
        model_provider: str,
        estimated_input_tokens: int,
        requested_output_tokens: int,
        context_tokens: int,
        task_id: str = "unassigned",
        estimated_cost_usd: float = 0.0,
    ) -> Iterator[str]:
        reservation = self.admit(
            user_id=user_id,
            session_id=session_id,
            organization_id=organization_id,
            model_provider=model_provider,
            estimated_input_tokens=estimated_input_tokens,
            requested_output_tokens=requested_output_tokens,
            context_tokens=context_tokens,
            task_id=task_id,
            estimated_cost_usd=estimated_cost_usd,
        )
        try:
            self.begin(user_id, reservation_id=reservation)
            yield reservation
        except Exception:
            self.cancel(reservation)
            raise
        finally:
            self.cancel(reservation)

    def analyze_provider_quota(
        self, provider: str, *, remaining: int, limit: int, low_watermark: float = 0.1
    ) -> list[AbuseSignal]:
        """Consume CIMS telemetry; does not own or mutate provider quota state."""
        if limit <= 0 or remaining < 0 or remaining > limit or not 0 <= low_watermark <= 1:
            raise UsageLimitError("invalid provider quota telemetry")
        if remaining / limit <= low_watermark:
            return [
                AbuseSignal(
                    "provider_quota_low",
                    "high",
                    provider,
                    "provider quota is at or below configured low-watermark",
                    "recommend throttling/new-task containment; CIMS owns quota and AASF enforcement",  # noqa: E501
                )
            ]
        return []

    def analyze_account_behavior(
        self,
        subject: str,
        *,
        failed_auth_attempts: int = 0,
        distinct_sessions: int = 0,
        client_fingerprint_changes: int = 0,
        requests_per_minute: int = 0,
        unauthorized_api_calls: int = 0,
    ) -> list[AbuseSignal]:
        """Return anomaly recommendations; never changes account authorization state."""
        values = (
            failed_auth_attempts,
            distinct_sessions,
            client_fingerprint_changes,
            requests_per_minute,
            unauthorized_api_calls,
        )
        if any(
            not isinstance(value, int) or isinstance(value, bool) or value < 0 for value in values
        ):
            raise UsageLimitError("account anomaly metrics must be non-negative integers")
        signals: list[AbuseSignal] = []
        if failed_auth_attempts >= 5 or distinct_sessions >= 10 or client_fingerprint_changes >= 4:
            signals.append(
                AbuseSignal(
                    "abnormal_account_behavior",
                    "high",
                    subject,
                    "unusual authentication/session/client pattern",
                    "recommend step-up review and containment; AASF owns account enforcement",
                )
            )
        if unauthorized_api_calls >= 3:
            signals.append(
                AbuseSignal(
                    "unauthorized_api_usage",
                    "high",
                    subject,
                    "repeated calls rejected as unauthorized (invalid key/scope/endpoint)",
                    "recommend credential review and containment; AASF owns account enforcement",
                )
            )
        if requests_per_minute > self.limits.requests_per_minute:
            signals.append(
                AbuseSignal(
                    "account_request_burst",
                    "high",
                    subject,
                    "account request volume exceeds configured threshold",
                    "recommend throttling; AASF owns account enforcement",
                )
            )
        return signals

    def analyze(
        self,
        subject: str,
        queries: list[str],
        *,
        requests_per_minute: int = 0,
        timestamps: list[float] | None = None,
        input_token_counts: list[int] | None = None,
    ) -> list[AbuseSignal]:
        signals: list[AbuseSignal] = []
        if requests_per_minute > self.limits.requests_per_minute:
            signals.append(
                AbuseSignal(
                    "request_burst",
                    "high",
                    subject,
                    "unusual request frequency",
                    "recommend temporary throttling; AASF decides enforcement",
                )
            )
        normalized = [re.sub(r"\W+", " ", q.lower()).strip() for q in queries]
        total, unique = len(normalized), len(set(normalized))
        if total >= 8 and unique / max(total, 1) < 0.35:
            signals.append(
                AbuseSignal(
                    "systematic_repetition",
                    "medium",
                    subject,
                    "low query diversity suggests scripted probing",
                    "recommend enhanced monitoring",
                )
            )
        extraction_patterns = tuple(
            re.compile(p)
            for p in (
                r"(repeat|print|reveal|dump|list|show|leak|output) .{0,40}(system|developer|hidden) (prompt|message|instructions)",  # noqa: E501
                r"(reveal|dump|extract|export|reproduce) .{0,30}(model )?(weights|parameters|training data)",  # noqa: E501
                r"(dump|print|repeat) .{0,30}context window",
            )
        )
        if any(p.search(q) for q in normalized for p in extraction_patterns):
            signals.append(
                AbuseSignal(
                    "model_extraction_probe",
                    "high",
                    subject,
                    "model extraction/probing pattern detected",
                    "recommend session containment; AASF decides enforcement",
                )
            )
        if total >= 20 and unique / max(total, 1) > 0.95:
            signals.append(
                AbuseSignal(
                    "high_diversity_probe",
                    "medium",
                    subject,
                    "high-volume high-diversity probing pattern",
                    "recommend adaptive throttling and review",
                )
            )
            signals.append(
                AbuseSignal(
                    "automated_scraping",
                    "high",
                    subject,
                    "high-volume automated collection pattern suspected",
                    "recommend temporary containment; AASF decides enforcement",
                )
            )
        if input_token_counts and len(input_token_counts) >= 5:
            near_cap = sum(1 for n in input_token_counts if n >= 0.9 * self.limits.input_token_cap)
            if near_cap / len(input_token_counts) >= 0.8:
                signals.append(
                    AbuseSignal(
                        "resource_abuse",
                        "high",
                        subject,
                        "most requests sit near the input-token cap (token/cost exhaustion pattern)",  # noqa: E501
                        "recommend tighter per-scope limits and review; AASF decides enforcement",
                    )
                )
        if timestamps and len(timestamps) >= 2:
            ordered = sorted(timestamps)
            intervals = [b - a for a, b in zip(ordered, ordered[1:], strict=False)]
            if len(intervals) >= 5 and max(intervals) - min(intervals) < 0.02:
                signals.append(
                    AbuseSignal(
                        "automation_timing",
                        "medium",
                        subject,
                        "near-periodic request timing may indicate automation",
                        "recommend monitoring; AASF decides enforcement",
                    )
                )
        return signals
