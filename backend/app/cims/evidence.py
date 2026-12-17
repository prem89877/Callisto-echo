"""Evidence classification rules for Callisto Echo MVP.

Four categorical outcomes only; no numeric probability or LLM self-confidence.

This module classifies free-form claim values. Domain records (booking, refund, ...)
are decided by ``app.verification``; ``from_verification_outcome`` maps those results,
and ``domain`` reuses that module's freshness limits instead of redefining them.

Agreement rule (consistent with ``app.verification.engine.decide``):
* any fresh AUTHORITATIVE or TRUSTED item, even unverified or incomplete, that
  contradicts another one is a CONFLICT;
* a legal older state (per the domain's transitions) reported by a non-authoritative
  source is history, not a contradiction;
* UNTRUSTED disagreement is noted, and is a CONFLICT for consequential checks.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum

from app.verification.authority import RULES, Domain
from app.verification.contracts import Outcome

DEFAULT_MAX_AGE_SECONDS = 86_400
CONSEQUENTIAL_MAX_AGE_SECONDS = 60
DEFAULT_CLOCK_SKEW_SECONDS = 5
_AUTHORITIES = frozenset({"AUTHORITATIVE", "TRUSTED", "UNTRUSTED"})


class EvidenceClass(StrEnum):
    VERIFIED = "VERIFIED"
    PARTIALLY_VERIFIED = "PARTIALLY_VERIFIED"
    UNVERIFIED = "UNVERIFIED"
    CONFLICT = "CONFLICT"


_OUTCOME_MAP = {
    Outcome.VERIFIED: EvidenceClass.VERIFIED,
    Outcome.UNVERIFIED: EvidenceClass.PARTIALLY_VERIFIED,  # only messages report it
    Outcome.UNKNOWN: EvidenceClass.UNVERIFIED,
    Outcome.CONFLICT: EvidenceClass.CONFLICT,
}


def from_verification_outcome(outcome: Outcome) -> EvidenceClass:
    return _OUTCOME_MAP[outcome]


@dataclass(frozen=True, slots=True)
class EvidenceItem:
    evidence_id: str
    value: str
    source_type: str
    authority: str  # AUTHORITATIVE, TRUSTED, or UNTRUSTED
    verified: bool
    observed_at: datetime
    complete: bool = True


@dataclass(frozen=True, slots=True)
class EvidenceAssessment:
    classification: EvidenceClass
    evidence_ids: tuple[str, ...]
    reasons: tuple[str, ...]


def _norm(value: str) -> str:
    # Whitespace only: case and punctuation can matter in identifiers and legal names.
    return " ".join(value.split())


def _invalid_reason(item: EvidenceItem) -> str | None:
    if not (
        isinstance(item.value, str)
        and item.value.strip()
        and isinstance(item.source_type, str)
        and item.source_type.strip()
        and isinstance(item.verified, bool)
        and isinstance(item.complete, bool)
    ):
        return "invalid_evidence_item"
    if not isinstance(item.observed_at, datetime) or item.observed_at.tzinfo is None:
        return "evidence_timestamp_timezone_missing"
    if item.authority not in _AUTHORITIES:
        return "unknown_source_authority"
    return None


def classify_evidence(
    items: Sequence[EvidenceItem],
    *,
    now: datetime | None = None,
    max_age_seconds: int | None = None,
    require_authoritative: bool = True,
    domain: Domain | None = None,
    consequential: bool = False,
    clock_skew_seconds: int = DEFAULT_CLOCK_SKEW_SECONDS,
) -> EvidenceAssessment:
    """Classify only the supplied evidence using explicit, auditable rules."""
    if (max_age_seconds is not None and max_age_seconds < 0) or clock_skew_seconds < 0:
        raise ValueError("max_age_seconds and clock_skew_seconds cannot be negative")
    current = now or datetime.now(UTC)
    if current.tzinfo is None:
        raise ValueError("now must be timezone-aware")
    if max_age_seconds is None:
        if domain is not None:
            rule = RULES[domain]
            limit = rule.consequential_max_age if consequential else rule.max_age
            max_age_seconds = int(limit.total_seconds())
        else:
            max_age_seconds = (
                CONSEQUENTIAL_MAX_AGE_SECONDS if consequential else DEFAULT_MAX_AGE_SECONDS
            )
    if not items:
        return EvidenceAssessment(EvidenceClass.UNVERIFIED, (), ("no_evidence",))

    ids = [item.evidence_id for item in items]
    if any(not evidence_id for evidence_id in ids):
        return EvidenceAssessment(EvidenceClass.UNVERIFIED, (), ("invalid_evidence_id",))
    if len(ids) != len(set(ids)):
        return EvidenceAssessment(
            EvidenceClass.UNVERIFIED, tuple(dict.fromkeys(ids)), ("duplicate_evidence_id",)
        )

    reasons: list[str] = []
    usable: list[EvidenceItem] = []
    for item in items:
        problem = _invalid_reason(item)
        if problem is None:
            age = (current - item.observed_at).total_seconds()
            if age < -clock_skew_seconds:
                problem = "future_dated_evidence"
            elif age > max_age_seconds:
                problem = "stale_evidence"
        if problem:
            reasons.append(problem)
        else:
            usable.append(item)

    official = [i for i in usable if i.authority != "UNTRUSTED"]
    proof = [i for i in official if i.authority == "AUTHORITATIVE" and i.verified and i.complete]
    if domain is not None and proof:
        newest = max(proof, key=lambda i: i.observed_at)
        current_value = _norm(newest.value)
        transitions = RULES[domain].transitions
        history = [
            i
            for i in official
            if i.authority != "AUTHORITATIVE"
            and (_norm(i.value), current_value) in transitions
            and i.observed_at <= newest.observed_at
        ]
        if history:
            reasons.append("older_state_treated_as_history")
            official = [i for i in official if i not in history]

    def result(
        classification: EvidenceClass, used: Sequence[EvidenceItem], reason: str
    ) -> EvidenceAssessment:
        return EvidenceAssessment(
            classification, tuple(i.evidence_id for i in used), (*reasons, reason)
        )

    official_values = {_norm(i.value) for i in official}
    if len(official_values) > 1:
        return result(EvidenceClass.CONFLICT, official, "sources_disagree")

    untrusted_against = [
        i
        for i in usable
        if i.authority == "UNTRUSTED" and official_values and _norm(i.value) not in official_values
    ]
    if untrusted_against:
        if consequential:
            return result(
                EvidenceClass.CONFLICT, [*official, *untrusted_against], "sources_disagree"
            )
        reasons.append("untrusted_disagreement_noted")

    verified = [i for i in official if i.verified and i.complete]
    support = proof if require_authoritative else verified
    if support:
        return result(EvidenceClass.VERIFIED, support, "fresh_complete_verified_evidence")
    if usable:
        return result(
            EvidenceClass.PARTIALLY_VERIFIED, usable, "evidence_incomplete_or_not_authoritative"
        )
    return EvidenceAssessment(
        EvidenceClass.UNVERIFIED,
        tuple(i.evidence_id for i in items),
        tuple(reasons or ["no_usable_evidence"]),
    )
