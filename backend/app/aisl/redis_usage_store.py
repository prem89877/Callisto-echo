"""Redis-backed atomic UsageStore for multi-worker deployments.

Uses a Redis distributed lock around a single JSON state record. This is deliberately
simple and serializable for moderate request volume. For high throughput, replace it
with an equivalent Redis Lua or transactional SQL adapter implementing UsageStore.
Requires redis-py compatible `lock`, `get`, and `set` methods; errors fail closed.
"""

from __future__ import annotations

import json
from typing import Any

from app.aisl.model_abuse import InMemoryUsageStore, UsageLimitError, UsageLimits


class RedisUsageStore:
    def __init__(
        self,
        client: Any,
        *,
        prefix: str = "callisto:aisl:usage",
        lock_timeout_seconds: int = 60,
        blocking_timeout_seconds: int = 10,
    ) -> None:
        if not all(hasattr(client, name) for name in ("lock", "get", "set")):
            raise ValueError("Redis client must provide lock(), get() and set()")
        if not prefix or lock_timeout_seconds < 5 or blocking_timeout_seconds < 0:
            raise ValueError("invalid Redis usage-store configuration")
        self.client = client
        self.state_key = f"{prefix}:state"
        self.lock_key = f"{prefix}:lock"
        self.lock_timeout_seconds = lock_timeout_seconds
        self.blocking_timeout_seconds = blocking_timeout_seconds

    @staticmethod
    def _encode(store: InMemoryUsageStore) -> str:
        return json.dumps(
            {
                "buckets": [[*key, value[0], value[1]] for key, value in store.buckets.items()],
                "daily": [[*key, value] for key, value in store.daily.items()],
                "active": [[*key, value] for key, value in store.active.items()],
                "spend": list(store.spend.items()),
                "task_spend": [[*key, value] for key, value in store.task_spend.items()],
                "provider_spend": list(store.provider_spend.items()),
                "reserved_spend": list(store.reserved_spend.items()),
                "reserved_task_spend": [
                    [*key, value] for key, value in store.reserved_task_spend.items()
                ],
                "reserved_provider_spend": list(store.reserved_provider_spend.items()),
                "reservations": {
                    key: {**value, "scopes": [list(scope) for scope in value["scopes"]]}
                    for key, value in store.reservations.items()
                },
            },
            separators=(",", ":"),
        )

    @staticmethod
    def _decode(raw: Any) -> InMemoryUsageStore:
        store = InMemoryUsageStore()
        if not raw:
            return store
        if isinstance(raw, bytes):
            raw = raw.decode("utf-8")
        data = json.loads(raw)
        store.buckets = {
            (a, b, c): (float(tokens), float(updated))
            for a, b, c, tokens, updated in data.get("buckets", [])
        }
        store.daily.update(
            {(a, b, int(day)): int(value) for a, b, day, value in data.get("daily", [])}
        )
        store.active.update({(a, b): int(value) for a, b, value in data.get("active", [])})
        store.spend.update({key: float(value) for key, value in data.get("spend", [])})
        store.task_spend.update(
            {(a, b): float(value) for a, b, value in data.get("task_spend", [])}
        )
        store.provider_spend.update(
            {key: float(value) for key, value in data.get("provider_spend", [])}
        )
        store.reserved_spend.update(
            {key: float(value) for key, value in data.get("reserved_spend", [])}
        )
        store.reserved_task_spend.update(
            {(a, b): float(value) for a, b, value in data.get("reserved_task_spend", [])}
        )
        store.reserved_provider_spend.update(
            {key: float(value) for key, value in data.get("reserved_provider_spend", [])}
        )
        store.reservations = data.get("reservations", {})
        for value in store.reservations.values():
            value["scopes"] = tuple(tuple(scope) for scope in value["scopes"])
        return store

    def _transaction(self, method: str, *args: Any, **kwargs: Any) -> Any:
        lock = self.client.lock(
            self.lock_key,
            timeout=self.lock_timeout_seconds,
            blocking_timeout=self.blocking_timeout_seconds,
        )
        acquired = lock.acquire(blocking=True)
        if not acquired:
            raise UsageLimitError("shared usage store lock unavailable; request denied")
        try:
            state = self._decode(self.client.get(self.state_key))
            result = getattr(state, method)(*args, **kwargs)
            self.client.set(self.state_key, self._encode(state))
            return result
        finally:
            lock.release()

    def admit(self, **kwargs: Any) -> None:
        self._transaction("admit", **kwargs)

    def begin(self, reservation_id: str, limits: UsageLimits) -> None:
        self._transaction("begin", reservation_id, limits)

    def finish(self, reservation_id: str, **kwargs: Any) -> None:
        self._transaction("finish", reservation_id, **kwargs)

    def cancel(self, reservation_id: str) -> None:
        self._transaction("cancel", reservation_id)
