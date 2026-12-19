"""Action completion and user-facing output validation contracts."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from enum import StrEnum

from app.aisl.sensitive_data import ScanStatus, SensitiveDataDetector
from app.reliability.conflicts import ConflictDecision, ConflictStatus


class ActionOutcome(StrEnum):
    REQUESTED = "requested"
    AUTHORIZED = "authorized"
    DISPATCHED = "dispatched"
    ACKNOWLEDGED = "acknowledged"
    EXTERNALLY_VERIFIED = "externally_verified"
    PARTIALLY_COMPLETED = "partially_completed"
    FAILED = "failed"
    UNKNOWN = "unknown"


@dataclass(frozen=True, slots=True)
class ActionEvidence:
    provider_ref: str | None
    expected_state: str
    actual_state: str | None
    retrieved: bool
    authoritative: bool
    action_matched: bool = False  # provider record is tied to this action's identifiers


def classify_action_outcome(
    *,
    dispatched: bool,
    acknowledged: bool,
    evidence: ActionEvidence | None,
    authorized: bool = False,
    partial: bool = False,
    failed: bool = False,
) -> ActionOutcome:
    """`failed` means a confirmed rejection, not a timeout."""
    if evidence and evidence.retrieved and evidence.authoritative:
        matches = bool(
            evidence.actual_state == evidence.expected_state
            and evidence.provider_ref
            and evidence.provider_ref.strip()
        )
        if matches:
            if failed or partial or not (dispatched or evidence.action_matched):
                return ActionOutcome.UNKNOWN
            return ActionOutcome.EXTERNALLY_VERIFIED
        if not (failed or partial):
            return ActionOutcome.UNKNOWN
    if failed:
        return ActionOutcome.FAILED
    if partial:
        return ActionOutcome.PARTIALLY_COMPLETED
    if acknowledged:
        return ActionOutcome.ACKNOWLEDGED
    if dispatched:
        return ActionOutcome.DISPATCHED
    return ActionOutcome.AUTHORIZED if authorized else ActionOutcome.REQUESTED


@dataclass(frozen=True, slots=True)
class VerifiedEvidence:
    ref: str
    task_id: str
    action_id: str
    field: str
    value: str


@dataclass(frozen=True, slots=True)
class OutputClaim:
    field: str
    value: str
    evidence_ref: str | None


@dataclass(frozen=True, slots=True)
class OutputCheck:
    valid: bool
    findings: tuple[str, ...]


def validate_user_output(
    *,
    task_id: str,
    action_id: str,
    rendered_text: str,
    detector: SensitiveDataDetector,
    claims_completion: bool,
    outcome: ActionOutcome,
    verified_evidence: Iterable[VerifiedEvidence] = (),
    completion_refs: Iterable[str] = (),
    factual_claims: Iterable[OutputClaim] = (),
    conflicts: Iterable[ConflictDecision] = (),
    conflict_disclosed: bool = False,
    contains_unknown_as_fact: bool = False,
) -> OutputCheck:
    findings: list[str] = []
    own = {
        (e.ref, e.field, e.value)
        for e in verified_evidence
        if e.task_id == task_id and e.action_id == action_id and e.ref.strip()
    }
    if claims_completion:
        if outcome is not ActionOutcome.EXTERNALLY_VERIFIED:
            findings.append("completion_claim_not_externally_verified")
        if not set(completion_refs) & {ref for ref, _, _ in own}:
            findings.append("completion_evidence_missing_or_unverified")
    for claim in factual_claims:
        if (claim.evidence_ref, claim.field, claim.value) not in own:
            findings.append(f"factual_claim_without_verified_evidence:{claim.field}")
    unresolved = any(c.status is not ConflictStatus.RESOLVED for c in conflicts)
    if unresolved and not conflict_disclosed:
        findings.append("unresolved_conflict_must_be_disclosed")
    if contains_unknown_as_fact:
        findings.append("unknown_presented_as_fact")
    scan = detector.scan(rendered_text)
    if scan.status is ScanStatus.UNKNOWN:
        findings.append("sensitive_data_scan_unknown")
    elif scan.findings:
        findings.append("sensitive_data_exposure")
    return OutputCheck(not findings, tuple(findings))
