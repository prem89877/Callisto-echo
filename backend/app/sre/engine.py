"""Suggestion creation and lifecycle. SRE cannot execute or authorize anything."""

from __future__ import annotations

import hashlib
import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from typing import Protocol

from app.aasf.flows import FLOW_APPROVAL_ACTIONS, FLOW_AUTOMATIC_ACTIONS
from app.aisl.types import AISLOutcome
from app.language.responses import render
from app.task_records import AcceptedIntent, RecordKind, Statement
from app.umcs.identity import uuid7

MAX_OPEN = 3
DEFAULT_TTL = timedelta(days=7)
_SAFE_VALUE = re.compile(r"[A-Za-z0-9₹._:/-]{1,64}")  # no spaces: never free text
_CLEARED = (AISLOutcome.ALLOW, AISLOutcome.ALLOW_WITH_RESTRICTIONS)


class Basis(StrEnum):
    INCOMPLETE_TASK = "incomplete_task"  # order is also the priority
    PENDING_WORK = "pending_work"
    NEXT_STEP = "next_step"
    PREFERENCE = "preference"
    INFERENCE = "inference"


class State(StrEnum):
    PROPOSED = "proposed"
    DEFERRED = "deferred"
    ACCEPTED = "accepted"
    HANDED_OFF = "handed_off"
    HANDOFF_FAILED = "handoff_failed"
    DISMISSED = "dismissed"
    EXPIRED = "expired"


TRANSITIONS: dict[State, frozenset[State]] = {
    State.PROPOSED: frozenset({State.ACCEPTED, State.DISMISSED, State.DEFERRED, State.EXPIRED}),
    State.DEFERRED: frozenset({State.PROPOSED, State.ACCEPTED, State.DISMISSED, State.EXPIRED}),
    State.ACCEPTED: frozenset({State.HANDED_OFF, State.HANDOFF_FAILED}),
    State.HANDOFF_FAILED: frozenset({State.ACCEPTED, State.DISMISSED, State.EXPIRED}),
    State.HANDED_OFF: frozenset(),
    State.DISMISSED: frozenset(),
    State.EXPIRED: frozenset(),
}


@dataclass(frozen=True, slots=True)
class Opportunity:
    basis: Basis
    flow: str
    action: str
    record_id: str
    parameters: Mapping[str, str] = field(default_factory=dict)
    evidence_ids: tuple[str, ...] = ()
    from_untrusted: bool = False
    aisl_outcome: AISLOutcome | None = None  # required when from_untrusted


@dataclass(frozen=True, slots=True)
class Suggestion:
    suggestion_id: str
    owner_user_id: str
    conversation_ref: str
    dedupe_key: str
    basis: Basis
    flow: str
    action: str
    record_id: str
    language: str
    statement: Statement  # always kind=PROACTIVE_SUGGESTION
    state: State
    created_at: datetime
    expires_at: datetime
    parameters: Mapping[str, str] = field(default_factory=dict)
    evidence_ids: tuple[str, ...] = ()
    deferred_until: datetime | None = None
    version: int = 1
    history: tuple[tuple[str, str], ...] = ()  # (state, iso time)


class SuggestionStore(Protocol):
    async def list_for(self, *, owner_user_id: str) -> Sequence[Suggestion]: ...
    async def get(self, *, owner_user_id: str, suggestion_id: str) -> Suggestion | None: ...
    async def add(self, suggestion: Suggestion) -> bool: ...  # unique (owner, dedupe_key)
    async def compare_and_set(self, suggestion: Suggestion, *, expected_version: int) -> bool: ...


class IAREPort(Protocol):
    async def receive_suggestion(self, intent: AcceptedIntent) -> object: ...


class SuggestionEngine:
    def __init__(
        self,
        *,
        store: SuggestionStore,
        iare: IAREPort,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        self._store = store
        self._iare = iare
        self._clock = clock

    async def propose(
        self,
        *,
        owner_user_id: str,
        conversation_ref: str,
        opportunities: Sequence[Opportunity],
        language: str = "en",
        muted_actions: frozenset[str] = frozenset(),
    ) -> tuple[Suggestion, ...]:
        await self.refresh(owner_user_id=owner_user_id)
        existing = await self._store.list_for(owner_user_id=owner_user_id)
        seen = {s.dedupe_key for s in existing}  # includes dismissed: never nag again
        room = MAX_OPEN - sum(s.state is State.PROPOSED for s in existing)
        order = list(Basis)
        created: list[Suggestion] = []
        for item in sorted(opportunities, key=lambda o: order.index(o.basis)):
            if len(created) >= room:
                break
            allowed = FLOW_APPROVAL_ACTIONS.get(item.flow, frozenset()) | (
                FLOW_AUTOMATIC_ACTIONS.get(item.flow, frozenset())
            )
            values = (item.record_id, *item.parameters.values())
            if (
                item.action not in allowed
                or item.action in muted_actions
                or not all(_SAFE_VALUE.fullmatch(v) for v in values)
                or (item.from_untrusted and item.aisl_outcome not in _CLEARED)
            ):
                continue
            key = hashlib.sha256(f"{item.flow}|{item.action}|{item.record_id}".encode()).hexdigest()
            if key in seen:
                continue
            now = self._clock()
            basis = Basis.INFERENCE if item.from_untrusted else item.basis
            text = render(
                "suggestion",
                language,
                summary=f"{item.action.replace('_', ' ')} ({item.record_id})",
            )
            suggestion = Suggestion(
                str(uuid7()),
                owner_user_id,
                conversation_ref,
                key,
                basis,
                item.flow,
                item.action,
                item.record_id,
                language,
                Statement(RecordKind.PROACTIVE_SUGGESTION, text, "sre", item.evidence_ids),
                State.PROPOSED,
                now,
                now + DEFAULT_TTL,
                dict(item.parameters),
                item.evidence_ids,
                history=((State.PROPOSED.value, now.isoformat()),),
            )
            if await self._store.add(suggestion):
                seen.add(key)
                created.append(suggestion)
        return tuple(created)

    async def refresh(self, *, owner_user_id: str) -> None:
        """Expire old suggestions and resurface due deferrals."""
        now = self._clock()
        for item in await self._store.list_for(owner_user_id=owner_user_id):
            if State.EXPIRED in TRANSITIONS[item.state] and now >= item.expires_at:
                await self._move(item, State.EXPIRED)
            elif item.state is State.DEFERRED and now >= (item.deferred_until or now):
                await self._move(item, State.PROPOSED)

    async def dismiss(self, *, owner_user_id: str, suggestion_id: str) -> Suggestion:
        return await self._move(await self._open(owner_user_id, suggestion_id), State.DISMISSED)

    async def defer(self, *, owner_user_id: str, suggestion_id: str, until: datetime) -> Suggestion:
        item = await self._open(owner_user_id, suggestion_id)
        if not self._clock() < until < item.expires_at:
            raise ValueError("deferral must be in the future and before expiry")
        return await self._move(item, State.DEFERRED, deferred_until=until)

    async def accept(self, *, owner_user_id: str, suggestion_id: str) -> Suggestion:
        """Call only for an authenticated user action. Also retries a failed handoff."""
        item = await self._move(await self._open(owner_user_id, suggestion_id), State.ACCEPTED)
        intent = AcceptedIntent(
            item.suggestion_id,
            owner_user_id,
            item.conversation_ref,
            item.action,
            item.flow,
            item.language,
            dict(item.parameters),
            item.evidence_ids,
        )
        try:
            await self._iare.receive_suggestion(intent)  # IARE is idempotent per suggestion
        except Exception:
            return await self._move(item, State.HANDOFF_FAILED)
        return await self._move(item, State.HANDED_OFF)

    async def _open(self, owner: str, suggestion_id: str) -> Suggestion:
        await self.refresh(owner_user_id=owner)
        item = await self._store.get(owner_user_id=owner, suggestion_id=suggestion_id)
        if item is None or item.owner_user_id != owner:
            raise PermissionError("suggestion not found")
        return item

    async def _move(
        self, item: Suggestion, state: State, *, deferred_until: datetime | None = None
    ) -> Suggestion:
        if state not in TRANSITIONS[item.state]:
            raise ValueError(f"invalid transition {item.state} -> {state}")
        moved = replace(
            item,
            state=state,
            deferred_until=deferred_until,
            version=item.version + 1,
            history=(*item.history, (state.value, self._clock().isoformat())),
        )
        if not await self._store.compare_and_set(moved, expected_version=item.version):
            raise ValueError("suggestion changed concurrently")
        return moved
