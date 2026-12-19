"""Pure, read-only recovery planner over app.ledger states. Transitions nothing."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass

from app.ledger.core import TRANSITIONS


@dataclass(frozen=True, slots=True)
class StepSnapshot:
    step_id: str
    completed: bool = False
    failed: bool = False
    ledger_state: str | None = None


@dataclass(frozen=True, slots=True)
class RecoveryPlan:
    completed: tuple[str, ...]
    reconcile: tuple[str, ...]
    blocked: tuple[str, ...]
    eligible: tuple[str, ...]  # still subject to AASF re-authorization


def plan_recovery(steps: Iterable[StepSnapshot]) -> RecoveryPlan:
    buckets: dict[str, list[str]] = {
        "completed": [],
        "reconcile": [],
        "blocked": [],
        "eligible": [],
    }
    for step in steps:
        state = step.ledger_state
        if state is not None and state not in TRANSITIONS:
            bucket = "blocked"
        elif state in {"SENT", "UNKNOWN"}:
            bucket = "reconcile"
        elif state == "CONFIRMED":
            bucket = "completed"
        elif state == "FAILED" or step.failed:
            bucket = "blocked"  # retry only through assess_retry()
        elif step.completed:
            bucket = "completed"
        else:
            bucket = "eligible"
        buckets[bucket].append(step.step_id)
    return RecoveryPlan(**{k: tuple(v) for k, v in buckets.items()})
