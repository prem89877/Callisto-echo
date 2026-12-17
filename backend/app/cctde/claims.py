"""Claim-to-evidence checks and output validation.

The text scan is a heuristic safety net, not proof of zero hallucination.
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass
from enum import StrEnum

from app.cctde.contracts import AUTHORITATIVE_SOURCES, Evidence


class ClaimKind(StrEnum):
    RETRIEVED = "retrieved"
    VERIFIED = "verified"
    INFERENCE = "inference"
    RECOMMENDATION = "recommendation"
    UNKNOWN = "unknown"


@dataclass(frozen=True, slots=True)
class Claim:
    kind: ClaimKind
    field: str
    value: str
    evidence_ids: tuple[str, ...] = ()


# Amounts, ISO dates, and upper-case/digit identifiers such as PNRs.
_TOKEN = re.compile(
    r"(?:₹|Rs\.?|INR)\s?\d[\d,]*(?:\.\d+)?"
    r"|\b\d{4}-\d{2}-\d{2}\b"
    r"|\b(?=[A-Z0-9-]*\d)(?=[A-Z0-9-]*[A-Z])[A-Z0-9-]{5,}\b"
    r"|\b\d{6,}\b"
)
_COMPLETION = re.compile(
    r"\b(?:cancelled|canceled|refunded|booked|paid|submitted|placed|confirmed)\b"
    r"|(?:cancel|refund|book|payment|submit|order)\s+(?:ho\s+(?:gay[ai]|chuk[ai])|kar\s+diya)",
    re.IGNORECASE,
)
COMPLETION_STATUSES = frozenset(
    {"cancelled", "refunded", "booked", "paid", "submitted", "placed", "confirmed"}
)


def claim_violation(
    claim: Claim, evidence: Sequence[Evidence], *, owner_user_id: str
) -> str | None:
    """Return a violation code, or None when the claim is supported for its kind."""
    if claim.kind in (ClaimKind.INFERENCE, ClaimKind.RECOMMENDATION, ClaimKind.UNKNOWN):
        return None
    cited = [
        e
        for e in evidence
        if e.evidence_id in claim.evidence_ids and e.owner_user_id == owner_user_id
    ]
    if not claim.evidence_ids or len(cited) != len(set(claim.evidence_ids)):
        return "missing_evidence"
    if not any(e.fields.get(claim.field) == claim.value for e in cited):
        return "value_mismatch"
    if claim.kind is ClaimKind.VERIFIED and not any(
        e.source in AUTHORITATIVE_SOURCES and e.fields.get(claim.field) == claim.value
        for e in cited
    ):
        return "not_authoritative"
    return None


def check_response(
    text: str,
    claims: Sequence[Claim],
    evidence: Sequence[Evidence],
    *,
    owner_user_id: str,
    user_texts: Sequence[str] = (),
    monitor: Counter[str] | None = None,
) -> tuple[str, ...]:
    """Violation codes for a drafted reply. A non-empty result means: do not send it."""
    found: list[str] = []
    supported: list[str] = list(user_texts)
    completed = False
    for claim in claims:
        violation = claim_violation(claim, evidence, owner_user_id=owner_user_id)
        if violation:
            found.append(violation)
            continue
        if claim.kind in (ClaimKind.RETRIEVED, ClaimKind.VERIFIED):
            supported.append(claim.value)
        if claim.kind is ClaimKind.VERIFIED and claim.value.casefold() in COMPLETION_STATUSES:
            completed = True
    haystack = " ".join(supported).replace(",", "").casefold()
    for token in _TOKEN.findall(text):
        bare = re.sub(r"^(?:₹|Rs\.?|INR)\s?", "", token).replace(",", "").casefold()
        if not re.search(rf"(?<![\w.]){re.escape(bare)}(?![\w]|\.\d)", haystack):
            found.append("unsupported_value")
    if _COMPLETION.search(text) and not completed:
        found.append("false_completion")
    if monitor is not None:
        monitor.update(found)
    return tuple(found)
