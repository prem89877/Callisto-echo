"""Evidence-to-claim mapping into the CCTDE contracts."""

from __future__ import annotations

import hashlib

from app.cctde.contracts import Evidence, SourceType
from app.swire.contracts import ClaimStatus, SwireResult


def to_evidence(result: SwireResult, *, owner_user_id: str) -> tuple[Evidence, ...]:
    """Only official, non-conflicting claims. They support ``retrieved``, never ``verified``."""
    return tuple(
        Evidence(
            "web:" + hashlib.sha256(f"{c.url}|{c.fact}|{c.value}".encode()).hexdigest()[:16],
            SourceType.OFFICIAL_WEB,
            owner_user_id,
            c.retrieved_at,
            {c.fact: c.value},
        )
        for c in result.claims
        if c.status is ClaimStatus.RETRIEVED_OFFICIAL
    )
