"""WORE execution state machine (pure logic, no I/O, no runtime).

States are the ``external_actions.outcome`` values of the execution contract.
Only WORE may move them, and every move is a compare-and-set on ``version``.
A durable store must apply the same compare-and-set atomically; none exists yet.
``unknown`` never returns to ``dispatched``: reconcile it, do not resend.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, replace
from types import MappingProxyType

from app.reliability.outcomes import ActionOutcome as S

OWNER = "WORE"

TRANSITIONS: Mapping[S, frozenset[S]] = MappingProxyType(
    {
        S.REQUESTED: frozenset({S.AUTHORIZED, S.FAILED}),
        S.AUTHORIZED: frozenset({S.DISPATCHED, S.FAILED}),
        S.DISPATCHED: frozenset(
            {S.ACKNOWLEDGED, S.EXTERNALLY_VERIFIED, S.PARTIALLY_COMPLETED, S.FAILED, S.UNKNOWN}
        ),
        S.ACKNOWLEDGED: frozenset(
            {S.EXTERNALLY_VERIFIED, S.PARTIALLY_COMPLETED, S.FAILED, S.UNKNOWN}
        ),
        S.PARTIALLY_COMPLETED: frozenset({S.EXTERNALLY_VERIFIED, S.UNKNOWN}),
        S.UNKNOWN: frozenset({S.EXTERNALLY_VERIFIED, S.PARTIALLY_COMPLETED, S.FAILED}),
        S.EXTERNALLY_VERIFIED: frozenset(),
        S.FAILED: frozenset(),
    }
)


class TransitionRejected(ValueError):
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


@dataclass(frozen=True, slots=True)
class StepState:
    task_id: str
    run_id: str
    step_id: str
    state: S = S.REQUESTED
    version: int = 0
    authorization_reference: str | None = None
    external_reference: str | None = None


def transition(
    current: StepState,
    target: S,
    *,
    actor: str,
    expected_version: int,
    authorization_reference: str | None = None,
    external_reference: str | None = None,
) -> StepState:
    """Return the next snapshot, or raise. ``current`` is never changed."""
    if actor != OWNER:
        raise TransitionRejected("not_state_owner")
    if expected_version != current.version:
        raise TransitionRejected("stale_version")
    if target not in TRANSITIONS[current.state]:
        raise TransitionRejected("transition_not_allowed")
    auth = current.authorization_reference
    if target is S.AUTHORIZED:
        # Records AASF's decision reference; it does not grant anything.
        if not (authorization_reference or "").strip():
            raise TransitionRejected("authorization_reference_required")
        auth = authorization_reference
    reference = external_reference or current.external_reference
    if target is S.EXTERNALLY_VERIFIED and not (reference or "").strip():
        raise TransitionRejected("external_reference_required")
    return replace(
        current,
        state=target,
        version=current.version + 1,
        authorization_reference=auth,
        external_reference=reference,
    )
