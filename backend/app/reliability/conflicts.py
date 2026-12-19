"""Domain-aware conflict evaluation on top of verification.engine.decide()."""

from __future__ import annotations

import hashlib
import hmac
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum

from app.verification.authority import RULES, Domain, SourceKind
from app.verification.contracts import Observation, Outcome
from app.verification.engine import decide


class ConflictStatus(StrEnum):
    RESOLVED = "resolved"
    CONFLICTING = "conflicting"
    INSUFFICIENT = "insufficient"


@dataclass(frozen=True, slots=True)
class Claim:
    """Authority is never caller-supplied; it comes from the domain rule."""

    fact_key: str
    value: str
    source_id: str
    source_kind: str
    fact_owner: str
    observed_at: datetime
    as_of: datetime
    evidence_ref: str
    entity_key: str
    corroboration_group: str | None = None
    evidence_quality: str = "strong"

    def __post_init__(self) -> None:
        for name in (
            "fact_key",
            "value",
            "source_id",
            "source_kind",
            "fact_owner",
            "evidence_ref",
            "entity_key",
        ):
            value = getattr(self, name)
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"{name}_required")
        if self.evidence_quality not in {"strong", "medium", "weak"}:
            raise ValueError("invalid_evidence_quality")
        if self.observed_at.tzinfo is None or self.as_of.tzinfo is None:
            raise ValueError("claim_timestamps_must_be_timezone_aware")


@dataclass(frozen=True, slots=True)
class ConflictDecision:
    status: ConflictStatus
    value: str | None
    reason: str
    claims: tuple[Claim, ...]
    requires_manual_verification: bool
    domain: Domain
    selected_source_ids: tuple[str, ...] = ()
    independent_corroboration_count: int = 0


def resolve_domain_claims(
    domain: Domain,
    claims: Iterable[Claim],
    *,
    now: datetime,
    expected_entity: str,
    expected_fact_key: str,
    expected_fact_owner: str | None = None,
    consequential: bool = False,
) -> ConflictDecision:
    if now.tzinfo is None:
        raise ValueError("now_must_be_timezone_aware")
    rule = RULES[domain]
    max_age = rule.consequential_max_age if consequential else rule.max_age
    rows = tuple(claims)

    def done(status: ConflictStatus, reason: str, used: tuple[Claim, ...]) -> ConflictDecision:
        return ConflictDecision(status, None, reason, used, True, domain)

    kinds = {kind.value: kind for kind in rule.sources}
    fresh = tuple(
        c
        for c in rows
        if c.source_kind in kinds
        and c.entity_key == expected_entity
        and c.fact_key == expected_fact_key
        and (expected_fact_owner is None or c.fact_owner == expected_fact_owner)
        and 0 <= (now - c.observed_at).total_seconds() <= max_age.total_seconds()
        and c.as_of <= now
    )
    if not fresh:
        return done(ConflictStatus.INSUFFICIENT, "no_fresh_entity_matched_evidence", rows)
    if rule.statuses and any(c.value not in rule.statuses for c in fresh):
        return done(ConflictStatus.INSUFFICIENT, "unrecognized_status_value", fresh)
    if len({c.fact_owner for c in fresh}) != 1:
        return done(ConflictStatus.CONFLICTING, "fact_ownership_disagrees", fresh)
    if consequential and any(c.evidence_quality == "weak" for c in fresh):
        return done(ConflictStatus.INSUFFICIENT, "weak_evidence_for_consequential_fact", fresh)

    result = decide(
        rule,
        [
            Observation(
                SourceKind(c.source_kind),
                c.source_id,
                c.fact_owner,
                c.entity_key,
                c.value,
                c.observed_at,
                c.as_of,
                c.evidence_ref,
            )
            for c in fresh
        ],
        consequential=consequential,
    )
    if result.outcome is Outcome.CONFLICT:
        return done(ConflictStatus.CONFLICTING, result.reason, fresh)
    if result.outcome is not Outcome.VERIFIED:
        return done(ConflictStatus.INSUFFICIENT, result.reason, fresh)
    proof = tuple(
        c
        for c in fresh
        if rule.sources[kinds[c.source_kind]].authoritative and c.value == result.status
    )
    return ConflictDecision(
        ConflictStatus.RESOLVED,
        result.status,
        result.reason,
        fresh,
        False,
        domain,
        tuple(sorted({c.source_id for c in proof})),
        len({c.corroboration_group or c.source_id for c in proof}),
    )


def build_conflict_record(
    decision: ConflictDecision,
    *,
    conflict_id: str,
    task_id: str,
    run_id: str,
    fact_key: str,
    entity_key: str,
    digest_key: bytes,
    now: datetime,
    action_id: str | None = None,
) -> dict:
    """Record for the shared audit store. Raw values are replaced by keyed digests."""
    if len(digest_key) < 32:
        raise ValueError("digest_key_too_short")
    ranks = {k.value: r.priority for k, r in RULES[decision.domain].sources.items()}
    resolved = decision.status is ConflictStatus.RESOLVED
    return {
        "conflict_id": conflict_id,
        "task_id": task_id,
        "run_id": run_id,
        "action_id": action_id,
        "fact_key": fact_key,
        "entity_key": entity_key,
        "claims": [
            {
                "source_id": c.source_id,
                "source_kind": c.source_kind,
                "value_digest": hmac.new(digest_key, c.value.encode(), hashlib.sha256).hexdigest(),
                "authority_rank": ranks.get(c.source_kind, len(ranks) + 1),
                "fact_owner": c.fact_owner,
                "observed_at": c.observed_at.isoformat(),
                "as_of": c.as_of.isoformat(),
                "evidence_ref": c.evidence_ref,
            }
            for c in decision.claims
        ],
        "status": decision.status.value,
        "decision_reason": decision.reason,
        "policy_version": None,
        "resolution_decision": None,
        "reviewer_id": None,
        "verification_status": "verified" if resolved else "pending_manual_review",
        "created_at": now.isoformat(),
    }
