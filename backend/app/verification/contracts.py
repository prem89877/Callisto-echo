"""Verification contracts."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum
from typing import Protocol

from app.verification.authority import Domain, SourceKind


class LookupState(StrEnum):
    FOUND = "found"
    NOT_FOUND = "not_found"  # this source has no such record; not proof that none exists
    UNAVAILABLE = "unavailable"


class Outcome(StrEnum):
    VERIFIED = "verified"  # fresh authoritative evidence, no unresolved contradiction
    UNVERIFIED = "unverified"  # only messages or user evidence report a status
    UNKNOWN = "unknown"
    CONFLICT = "conflict"


@dataclass(frozen=True, slots=True)
class Observation:
    source_kind: SourceKind
    source_id: str
    owner_user_id: str
    record_id: str
    status: str
    retrieved_at: datetime
    as_of: datetime  # when the source says this was true (message issue time)
    evidence_ref: str  # pointer to the stored response, message or document
    related: Mapping[str, str] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class SourceResponse:
    state: LookupState
    observation: Observation | None = None


class SourcePort(Protocol):
    """One adapter per real integration. ``supports`` lists only operations it truly has."""

    source_id: str
    kind: SourceKind
    supports: frozenset[Domain]

    async def lookup(
        self, *, domain: Domain, owner_user_id: str, record_id: str
    ) -> SourceResponse: ...


class EvidenceStore(Protocol):
    """Append-only. Earlier evidence is never overwritten."""

    async def append(self, owner_user_id: str, observations: tuple[Observation, ...]) -> None: ...


@dataclass(frozen=True, slots=True)
class VerificationRequest:
    domain: Domain
    owner_user_id: str  # from the authenticated session only
    record_id: str
    expected_status: str | None = None
    expected_related: Mapping[str, str] = field(default_factory=dict)
    consequential: bool = False  # re-verify immediately before an action


@dataclass(frozen=True, slots=True)
class VerificationResult:
    domain: Domain
    record_id: str
    outcome: Outcome
    status: str | None
    reason: str
    verified_at: datetime
    matches_expected: bool | None = None
    supporting: tuple[Observation, ...] = ()
    contradicting: tuple[Observation, ...] = ()
    stale: tuple[Observation, ...] = ()
    findings: tuple[str, ...] = ()
    needs_human: bool = False
    manual_retry_allowed: bool = False

    @property
    def safe_to_act(self) -> bool:
        """A precondition for AASF, not an authorization."""
        return self.outcome is Outcome.VERIFIED and not self.needs_human
