"""Shared, immutable AISL contracts. Outcomes are security signals, not authorization decisions."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field, replace
from enum import StrEnum
from typing import Any


class AISLOutcome(StrEnum):
    ALLOW = "ALLOW"
    ALLOW_WITH_RESTRICTIONS = "ALLOW_WITH_RESTRICTIONS"
    REQUIRE_CLARIFICATION = "REQUIRE_CLARIFICATION"
    REQUIRE_APPROVAL = "REQUIRE_APPROVAL"
    QUARANTINE = "QUARANTINE"
    BLOCK = "BLOCK"
    UNKNOWN = "UNKNOWN"


class TaintLevel(StrEnum):
    UNTRUSTED = "UNTRUSTED"
    EXTERNAL = "EXTERNAL"
    USER_SUPPLIED = "USER_SUPPLIED"
    DERIVED_FROM_UNTRUSTED = "DERIVED_FROM_UNTRUSTED"
    SANITIZED = "SANITIZED"


RESTRICTED_TAINT: frozenset[TaintLevel] = frozenset(
    {
        TaintLevel.UNTRUSTED,
        TaintLevel.EXTERNAL,
        TaintLevel.USER_SUPPLIED,
        TaintLevel.DERIVED_FROM_UNTRUSTED,
    }
)


@dataclass(frozen=True, slots=True)
class ProvenanceMetadata:
    """Reference to provenance asserted by NEIA; AISL cannot mint trusted provenance."""

    source_id: str | None = None
    source_kind: str = "unknown"
    source_uri: str | None = None
    captured_at: str | None = None
    integrity_reference: str | None = None
    asserted_by: str = "NEIA"
    trust_status: str = "UNVERIFIED"
    owner: str | None = None
    instruction_authority: str = "DATA_ONLY"
    sensitivity: str = "UNKNOWN"
    content_sha256: str | None = None
    # HMAC over the other fields (see app.aisl.provenance_signing); None = unsigned.
    signature: str | None = None

    def __post_init__(self) -> None:
        for name in (
            "signature",
            "source_id",
            "source_uri",
            "captured_at",
            "integrity_reference",
            "owner",
            "content_sha256",
        ):
            value = getattr(self, name)
            if value is not None and (not isinstance(value, str) or len(value) > 2048):
                raise ValueError(f"provenance {name} must be a string of at most 2048 characters")
        for name, limit in (
            ("source_kind", 64),
            ("asserted_by", 64),
            ("trust_status", 32),
            ("instruction_authority", 32),
            ("sensitivity", 32),
        ):
            value = getattr(self, name)
            if not isinstance(value, str) or not value or len(value) > limit:
                raise ValueError(f"provenance {name} must contain 1-{limit} characters")


@dataclass(frozen=True, slots=True)
class TaintMetadata:
    labels: tuple[TaintLevel, ...] = (TaintLevel.UNTRUSTED,)
    source_ids: tuple[str, ...] = ()
    transformations: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        labels = tuple(TaintLevel(item) for item in self.labels)
        source_ids = tuple(self.source_ids)
        transformations = tuple(self.transformations)
        if any(not isinstance(item, str) or not item or len(item) > 256 for item in source_ids):
            raise ValueError("taint source_ids must be non-empty strings up to 256 characters")
        if any(
            not isinstance(item, str) or not item or len(item) > 128 for item in transformations
        ):
            raise ValueError("taint transformations must be non-empty strings up to 128 characters")
        object.__setattr__(self, "labels", tuple(dict.fromkeys(labels)))
        object.__setattr__(self, "source_ids", source_ids)
        object.__setattr__(self, "transformations", transformations)

    def derive(self, transformation: str) -> TaintMetadata:
        """Derived content retains taint; a transformation is not proof of sanitization."""
        if not isinstance(transformation, str) or not transformation or len(transformation) > 128:
            raise ValueError("transformation must contain 1-128 characters")
        labels = self.labels
        if any(label in RESTRICTED_TAINT for label in labels):
            labels = tuple(dict.fromkeys((*labels, TaintLevel.DERIVED_FROM_UNTRUSTED)))
        return TaintMetadata(labels, self.source_ids, (*self.transformations, transformation))


@dataclass(frozen=True, slots=True)
class AISLInspectionRequest:
    content: str
    content_ref: str
    source_kind: str
    provenance: ProvenanceMetadata = field(default_factory=ProvenanceMetadata)
    taint: TaintMetadata = field(default_factory=TaintMetadata)
    run_id: str | None = None
    step_id: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not isinstance(self.content, str):
            raise ValueError("inspection content must be a string")
        for name, limit in (("content_ref", 256), ("source_kind", 64)):
            value = getattr(self, name)
            if not isinstance(value, str) or not value or len(value) > limit:
                raise ValueError(f"{name} must contain 1-{limit} characters")
        for name in ("run_id", "step_id"):
            value = getattr(self, name)
            if value is not None and (not isinstance(value, str) or len(value) > 256):
                raise ValueError(f"{name} must be a string of at most 256 characters")
        if not isinstance(self.provenance, ProvenanceMetadata):
            raise ValueError("provenance must be ProvenanceMetadata")
        if not isinstance(self.taint, TaintMetadata):
            raise ValueError("taint must be TaintMetadata")
        calculated_hash = hashlib.sha256(self.content.encode("utf-8", errors="replace")).hexdigest()
        if self.provenance.content_sha256 not in (None, calculated_hash):
            raise ValueError("provenance content hash does not match inspection content")
        if self.provenance.content_sha256 is None:
            object.__setattr__(
                self, "provenance", replace(self.provenance, content_sha256=calculated_hash)
            )
        if not self.taint.source_ids and self.provenance.source_id:
            object.__setattr__(
                self,
                "taint",
                TaintMetadata(
                    self.taint.labels, (self.provenance.source_id,), self.taint.transformations
                ),
            )
        if not isinstance(self.metadata, dict):
            raise ValueError("metadata must be a dictionary")


@dataclass(frozen=True, slots=True)
class AISLFinding:
    finding_id: str
    category: str
    severity: str = "high"
    description_code: str = "unspecified"
    source_kind: str = "unknown"

    def __post_init__(self) -> None:
        for name, limit in (
            ("finding_id", 128),
            ("category", 64),
            ("description_code", 128),
            ("source_kind", 64),
        ):
            value = getattr(self, name)
            if not isinstance(value, str) or not value or len(value) > limit:
                raise ValueError(f"finding {name} must contain 1-{limit} characters")
        if self.severity not in {"low", "medium", "high", "critical", "unknown"}:
            raise ValueError("finding severity must be low, medium, high, critical or unknown")


@dataclass(frozen=True, slots=True)
class AISLInspectionResult:
    outcome: AISLOutcome
    findings: tuple[AISLFinding, ...] = ()
    taint: TaintMetadata = field(default_factory=TaintMetadata)
    provenance: ProvenanceMetadata = field(default_factory=ProvenanceMetadata)
    policy_version: str = "aisl-foundation-v1"
    reason_code: str = "inspection_incomplete"


@dataclass(frozen=True, slots=True)
class AISLSecurityEvent:
    event_id: str
    event_type: str
    outcome: AISLOutcome
    occurred_at: str
    policy_version: str
    content_ref: str
    source_kind: str
    finding_ids: tuple[str, ...] = ()
    run_id: str | None = None
    step_id: str | None = None
    reason_code: str = "unspecified"
    metadata: dict[str, Any] = field(default_factory=dict)
    # Owner/tenant of the inspected content (from verified provenance/request), so a blocked
    # signal can be audited per user. None only when the caller supplied no owner.
    user_id: str | None = None
    tenant_id: str | None = None

    @property
    def owner_user_id(self) -> str | None:
        """Raw owner of the inspected turn (same value as ``user_id``; DB column ``user_id``)."""
        return self.user_id
