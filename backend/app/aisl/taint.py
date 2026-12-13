"""Deterministic taint propagation helpers; LLM output cannot clear taint."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass

from app.aisl.types import TaintLevel, TaintMetadata


@dataclass(frozen=True, slots=True)
class TaintedValue:
    value: object
    taint: TaintMetadata
    content_hash: str | None = None

    def derive(self, value: object, transformation: str) -> TaintedValue:
        return TaintedValue(value, self.taint.derive(transformation), self.content_hash)


def combine_taint(items: Iterable[TaintMetadata], *, transformation: str) -> TaintMetadata:
    labels: list[TaintLevel] = []
    source_ids: list[str] = []
    steps: list[str] = []
    for item in items:
        labels.extend(item.labels)
        source_ids.extend(item.source_ids)
        steps.extend(item.transformations)
    labels = list(dict.fromkeys(labels))
    if any(
        label
        in {
            TaintLevel.UNTRUSTED,
            TaintLevel.EXTERNAL,
            TaintLevel.USER_SUPPLIED,
            TaintLevel.DERIVED_FROM_UNTRUSTED,
        }
        for label in labels
    ):
        labels.append(TaintLevel.DERIVED_FROM_UNTRUSTED)
    return TaintMetadata(
        tuple(dict.fromkeys(labels)),
        tuple(dict.fromkeys(source_ids)),
        (*tuple(dict.fromkeys(steps)), transformation),
    )


def apply_audited_taint_reduction(
    taint: TaintMetadata,
    *,
    policy_id: str,
    audit_event_id: str,
    approved_labels: tuple[TaintLevel, ...],
    deterministic_check_passed: bool,
) -> TaintMetadata:
    """Reduce only non-authority restrictions under an explicit audited policy.

    This function intentionally never grants SYSTEM/DEVELOPER instruction authority and
    never removes origin labels. It can only append SANITIZED as an additional signal.
    """
    if not policy_id or not audit_event_id or not deterministic_check_passed:
        raise ValueError("audited deterministic policy evidence is required")
    if not approved_labels or any(label not in taint.labels for label in approved_labels):
        raise ValueError("policy may only address labels present on the input")
    return TaintMetadata(
        tuple(dict.fromkeys((*taint.labels, TaintLevel.SANITIZED))),
        taint.source_ids,
        (*taint.transformations, f"audited_policy:{policy_id}:{audit_event_id}"),
    )
