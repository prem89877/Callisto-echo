"""Pure ledger state machine and safe execution. No flow keeps its own ledger."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Protocol
from urllib.parse import urlsplit

from app.security.forbidden_fields import find_forbidden_keys

TRANSITIONS = {
    "INTENDED": {"SENT", "FAILED"},
    "SENT": {"CONFIRMED", "FAILED", "UNKNOWN"},
    "UNKNOWN": {"CONFIRMED", "FAILED"},
    "CONFIRMED": set(),
    "FAILED": set(),
}
# MVP boundary: the user pays on the merchant page; CALLISTO never executes these.
PAYMENT_ACTIONS = frozenset(
    {"payment_execution", "bill_payment", "change_fee_payment", "high_impact_financial_operation"}
)


class DuplicateAction(PermissionError):
    """The same external action exists already; verify it instead of sending again."""


@dataclass(frozen=True)
class Outcome:
    state: str  # CONFIRMED | FAILED | UNKNOWN, from an authorized provider source only
    external_reference: str | None = None
    evidence: dict = field(default_factory=dict)


class Verifier(Protocol):
    async def verify(self, record: dict) -> Outcome: ...


class Store(Protocol):
    async def create(self, record: dict) -> str: ...  # raises DuplicateAction
    async def get(self, user_id: str, action_id: str) -> dict | None: ...
    async def move(
        self, user_id: str, action_id: str, old: str, new: str, **values: Any
    ) -> bool: ...


def build_record(
    *,
    user_id: str,
    run_id: str,
    step_id: str,
    action: str,
    target: str,
    parameters: dict,
    parameter_hash: str,
    approval_ref: str | None,
    intent: str,
) -> dict:
    if find_forbidden_keys(parameters):
        raise PermissionError("Prohibited secret field in action parameters")
    host = urlsplit(target if "://" in target else f"https://{target}").hostname or target
    return dict(
        user_id=user_id,
        run_id=run_id,
        step_id=step_id,
        provider=host,
        route=target,
        action_type=action,
        intent=intent[:4000],
        parameter_hash=parameter_hash,
        approval_ref=approval_ref,
        state="INTENDED",
        external_reference=None,
        evidence={},
    )


class ActionLedger:
    def __init__(self, store: Store, verifier: Verifier | None):
        self.store, self.verifier = store, verifier

    async def record(self, record: dict) -> str:
        if self.verifier is None:
            raise PermissionError("No outcome verifier: external action refused")
        return await self.store.create(record)

    async def move(self, user_id: str, action_id: str, old: str, new: str, **values: Any) -> None:
        if new not in TRANSITIONS[old] or not await self.store.move(
            user_id, action_id, old, new, **values
        ):
            raise PermissionError(f"Illegal or stale ledger transition {old}->{new}")

    async def reconcile(self, user_id: str, action_id: str) -> str:
        """Ask the provider what really happened. Never sends anything.

        Safe after a restart: a SENT row is verified, not resent. Do not call while
        the original send is still running.
        """
        record = await self.store.get(user_id, action_id)
        if record is None:
            raise PermissionError("Unknown action")
        state: str = record["state"]
        if state not in {"SENT", "UNKNOWN"}:
            return state
        verifier = self.verifier
        try:
            if verifier is None:
                raise PermissionError("No outcome verifier")
            outcome = await verifier.verify(record)
        except Exception:
            outcome = Outcome("UNKNOWN")
        new = outcome.state if outcome.state in {"CONFIRMED", "FAILED"} else "UNKNOWN"
        if new != state:
            evidence = {} if find_forbidden_keys(outcome.evidence) else outcome.evidence
            await self.move(
                user_id,
                action_id,
                state,
                new,
                evidence=evidence,
                external_reference=outcome.external_reference,
            )
        return new  # UNKNOWN means: user intervention, no automatic retry
