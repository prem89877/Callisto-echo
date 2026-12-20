"""UMCS Prompt 9 — memory save recovery.

Guarantees:
- a save is reported successful only after the database response is validated AND the
  persisted record is re-read and matches (persistence verification);
- failures are retried a bounded number of times with the SAME idempotency key, so a retry can
  never create a second memory;
- extracted memory is held in a bounded, in-process, TTL'd buffer until it is confirmed saved
  (never written to logs, never silently dropped: expiry/eviction is logged);
- the user-facing failure text is exactly ``FAILURE_MESSAGE``.

Standard-library only; the database is reached through the ``PersistPort``/``VerifyPort``
protocols (bound to the real repository in ``recovery_adapters.py``).
"""

from __future__ import annotations

import asyncio
import hashlib
import logging
import time
from collections import OrderedDict
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from enum import Enum
from typing import Any, Protocol, cast

logger = logging.getLogger("callisto.umcs.save_recovery")

FAILURE_MESSAGE = "Something went wrong. Try again."
SUCCESS_MESSAGE = "Memory saved."

# Failure codes (safe to log and return; never contain content or database details)
DB_UNAVAILABLE = "db_unavailable"
DB_API_FAILURE = "db_api_failure"
TRANSACTION_FAILED = "transaction_failed"
SAVE_TIMEOUT = "save_timeout"
INVALID_SCHEMA = "invalid_schema"
INVALID_DATA = "invalid_data"
INVALID_DB_RESPONSE = "invalid_db_response"
PERSISTENCE_UNVERIFIED = "persistence_unverified"
STORAGE_LIMIT = "storage_limit"
CONCURRENT_WRITE = "concurrent_write"
UNIQUE_VIOLATION = "unique_violation"
IDEMPOTENCY_KEY_REUSE = "idempotency_key_reuse"
SECRET_REJECTED = "secret_rejected"
OWNERSHIP_REQUIRED = "ownership_required"
UNEXPECTED_ERROR = "unexpected_error"


class SaveError(Exception):
    """Raised by ports. ``retryable`` decides whether the coordinator may try again."""

    def __init__(self, code: str, *, retryable: bool) -> None:
        super().__init__(code)
        self.code = code
        self.retryable = retryable


class SaveState(str, Enum):  # noqa: UP042 - keep str() of members unchanged
    PENDING = "PENDING"
    SAVING = "SAVING"
    SAVED = "SAVED"
    FAILED_RETRYABLE = "FAILED_RETRYABLE"  # content still held in the buffer
    FAILED_PERMANENT = "FAILED_PERMANENT"


@dataclass(frozen=True)
class SaveRequest:
    owner_user_id: str
    idempotency_key: str
    content_sha256: str
    payload: Any  # opaque to this module; handed to the persist port
    memory_type: str = "FACT"
    # Server-side security attributes (provenance); never taken from the client body.
    security: Any = None


@dataclass(frozen=True)
class PersistedRef:
    """What the database layer says it stored; validated before it is trusted."""

    memory_id: str
    owner_user_id: str
    content_sha256: str
    embedding_pending: bool = False  # embedding generation failed; memory itself is saved


class PersistPort(Protocol):
    async def persist(self, request: SaveRequest) -> PersistedRef: ...


class VerifyPort(Protocol):
    async def verify(self, request: SaveRequest, ref: PersistedRef) -> bool: ...


@dataclass(frozen=True)
class SaveOutcome:
    ok: bool
    state: SaveState
    message: str
    attempts: int
    memory_id: str | None = None
    failure_code: str | None = None
    preserved: bool = False  # unsaved content is still held for retry
    embedding_pending: bool = False


def derive_idempotency_key(owner_user_id: str, content_sha256: str, scope: str = "") -> str:
    """Stable key: the same owner + content (+ scope) can only ever map to one memory."""
    digest = hashlib.sha256(f"{owner_user_id}|{scope}|{content_sha256}".encode()).hexdigest()
    return f"umcs-save-{digest[:48]}"


@dataclass(frozen=True)
class RetryPolicy:
    max_attempts: int = 3
    attempt_timeout: float = 15.0
    backoff_base: float = 0.2
    backoff_cap: float = 2.0

    def delay(self, attempt: int) -> float:
        return cast(float, min(self.backoff_cap, self.backoff_base * (2 ** (attempt - 1))))


class SaveStatusTracker:
    """Backend save-status tracking (content-free; bounded; in-process).

    Durable cross-process tracking would need a new table; none is added here (documented as
    a remaining dependency).
    """

    def __init__(self, *, max_entries: int = 5000) -> None:
        self._entries: OrderedDict[tuple[str, str], dict[str, Any]] = OrderedDict()
        self._max = max_entries

    def update(
        self,
        owner: str,
        key: str,
        state: SaveState,
        *,
        attempts: int = 0,
        failure_code: str | None = None,
        memory_id: str | None = None,
    ) -> None:
        entry_key = (owner, key)
        self._entries[entry_key] = {
            "state": state,
            "attempts": attempts,
            "failure_code": failure_code,
            "memory_id": memory_id,
            "updated_at": time.time(),
        }
        self._entries.move_to_end(entry_key)
        while len(self._entries) > self._max:
            for old_key, value in self._entries.items():  # evict oldest finished entry
                if value["state"] in (SaveState.SAVED, SaveState.FAILED_PERMANENT):
                    del self._entries[old_key]
                    break
            else:
                self._entries.popitem(last=False)
                logger.warning("UMCS save tracker evicted an unfinished entry")
                break

    def get(self, owner: str, key: str) -> dict[str, Any] | None:
        entry = self._entries.get((owner, key))
        return dict(entry) if entry else None

    def ui_status(self, owner: str, key: str) -> dict[str, Any]:
        """What the UI may show. Failures always use the fixed failure text."""
        entry = self.get(owner, key)
        if entry is None:
            return {"state": "UNKNOWN", "message": None}
        state: SaveState = entry["state"]
        if state is SaveState.SAVED:
            return {"state": state.value, "message": SUCCESS_MESSAGE}
        if state in (SaveState.FAILED_RETRYABLE, SaveState.FAILED_PERMANENT):
            return {"state": state.value, "message": FAILURE_MESSAGE}
        return {"state": state.value, "message": None}


class UnsavedMemoryBuffer:
    """Bounded, in-process, TTL'd hold for memory that is not yet confirmed saved.

    Never persisted to disk and never logged. Full/expired buffers are reported loudly.
    """

    def __init__(
        self,
        *,
        max_per_owner: int = 50,
        max_total: int = 1000,
        ttl_seconds: float = 900.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._items: OrderedDict[tuple[str, str], tuple[float, SaveRequest]] = OrderedDict()
        self._max_owner = max_per_owner
        self._max_total = max_total
        self._ttl = ttl_seconds
        self._clock = clock

    def _expire(self) -> None:
        now = self._clock()
        expired = [k for k, (at, _) in self._items.items() if now - at > self._ttl]
        for k in expired:
            del self._items[k]
        if expired:
            logger.warning("UMCS unsaved-memory buffer expired %d item(s)", len(expired))

    def hold(self, request: SaveRequest) -> bool:
        self._expire()
        entry_key = (request.owner_user_id, request.idempotency_key)
        if entry_key not in self._items:
            owner_count = sum(1 for o, _ in self._items if o == request.owner_user_id)
            if owner_count >= self._max_owner or len(self._items) >= self._max_total:
                logger.error("UMCS unsaved-memory buffer full; preservation refused")
                return False
        self._items[entry_key] = (self._clock(), request)
        return True

    def release(self, owner: str, key: str) -> None:
        self._items.pop((owner, key), None)

    def get(self, owner: str, key: str) -> SaveRequest | None:
        self._expire()
        item = self._items.get((owner, key))
        return item[1] if item else None

    def pending_for(self, owner: str) -> list[SaveRequest]:
        self._expire()
        return [req for (o, _), (_, req) in self._items.items() if o == owner]

    def __len__(self) -> int:
        self._expire()
        return len(self._items)


def validate_persisted_ref(request: SaveRequest, ref: object) -> str | None:
    """Database response validation; returns a failure code or None."""
    if not isinstance(ref, PersistedRef):
        return INVALID_DB_RESPONSE
    if not isinstance(ref.memory_id, str) or not ref.memory_id.strip():
        return INVALID_DB_RESPONSE
    if ref.owner_user_id != request.owner_user_id:
        return INVALID_DB_RESPONSE
    if ref.content_sha256 != request.content_sha256:
        return INVALID_DB_RESPONSE
    return None


Sleep = Callable[[float], Awaitable[None]]


class MemorySaveCoordinator:
    """Save with validation, verification, bounded idempotent retry and safe preservation."""

    def __init__(
        self,
        persist: PersistPort,
        verify: VerifyPort,
        *,
        tracker: SaveStatusTracker | None = None,
        buffer: UnsavedMemoryBuffer | None = None,
        policy: RetryPolicy | None = None,
        sleep: Sleep = asyncio.sleep,
    ) -> None:
        self._persist = persist
        self._verify = verify
        self.tracker = tracker if tracker is not None else SaveStatusTracker()
        self.buffer = buffer if buffer is not None else UnsavedMemoryBuffer()
        self._policy = policy if policy is not None else RetryPolicy()
        self._sleep = sleep
        self._locks: dict[tuple[str, str], list[Any]] = {}  # key -> [lock, waiters]

    async def save(self, request: SaveRequest) -> SaveOutcome:
        lock_key = (request.owner_user_id, request.idempotency_key)
        slot = self._locks.setdefault(lock_key, [asyncio.Lock(), 0])
        slot[1] += 1
        try:
            async with slot[0]:  # same key never runs twice at once
                return await self._save_locked(request)
        finally:
            slot[1] -= 1
            if slot[1] == 0:
                self._locks.pop(lock_key, None)

    async def retry_pending(self, owner_user_id: str) -> list[SaveOutcome]:
        """Re-attempt everything still held for the owner (same keys => no duplicates)."""
        return [await self.save(req) for req in self.buffer.pending_for(owner_user_id)]

    async def _save_locked(self, request: SaveRequest) -> SaveOutcome:
        owner, key = request.owner_user_id, request.idempotency_key
        previous = self.tracker.get(owner, key)
        if previous and previous["state"] is SaveState.SAVED and previous["memory_id"]:
            return SaveOutcome(
                True, SaveState.SAVED, SUCCESS_MESSAGE, previous["attempts"], previous["memory_id"]
            )  # idempotent repeat: no second write

        preserved = self.buffer.hold(request)  # keep it BEFORE touching the database
        if not preserved:
            logger.error("UMCS save proceeding without temporary preservation")
        self.tracker.update(owner, key, SaveState.PENDING)

        failure = UNEXPECTED_ERROR
        retryable = False
        attempts = 0
        for attempt in range(1, self._policy.max_attempts + 1):
            attempts = attempt
            self.tracker.update(owner, key, SaveState.SAVING, attempts=attempt)
            try:
                ref = await asyncio.wait_for(
                    self._persist.persist(request), timeout=self._policy.attempt_timeout
                )
                invalid = validate_persisted_ref(request, ref)
                if invalid:
                    raise SaveError(invalid, retryable=True)
                verified = await asyncio.wait_for(
                    self._verify.verify(request, ref), timeout=self._policy.attempt_timeout
                )
                if verified is not True:
                    raise SaveError(PERSISTENCE_UNVERIFIED, retryable=True)
            except TimeoutError:
                failure, retryable = (
                    SAVE_TIMEOUT,
                    True,
                )  # write may have landed: key makes retry safe
            except SaveError as exc:
                failure, retryable = exc.code, exc.retryable
            except Exception as exc:
                logger.error("UMCS save unexpected error (%s)", type(exc).__name__)
                failure, retryable = UNEXPECTED_ERROR, False
            else:
                self.buffer.release(owner, key)
                self.tracker.update(
                    owner, key, SaveState.SAVED, attempts=attempt, memory_id=ref.memory_id
                )
                return SaveOutcome(
                    True,
                    SaveState.SAVED,
                    SUCCESS_MESSAGE,
                    attempt,
                    ref.memory_id,
                    embedding_pending=ref.embedding_pending,
                )
            logger.warning(
                "UMCS save attempt %d/%d failed: %s (retryable=%s)",
                attempt,
                self._policy.max_attempts,
                failure,
                retryable,
            )
            if not retryable or attempt >= self._policy.max_attempts:
                break
            await self._sleep(self._policy.delay(attempt))

        if retryable:
            state, still_held = SaveState.FAILED_RETRYABLE, preserved
        else:  # permanent: drop the held copy (may be invalid/secret) but never hide the failure
            state, still_held = SaveState.FAILED_PERMANENT, False
            self.buffer.release(owner, key)
        self.tracker.update(owner, key, state, attempts=attempts, failure_code=failure)
        logger.error(
            "UMCS memory save failed: code=%s state=%s attempts=%d", failure, state.value, attempts
        )
        return SaveOutcome(
            False, state, FAILURE_MESSAGE, attempts, failure_code=failure, preserved=still_held
        )
