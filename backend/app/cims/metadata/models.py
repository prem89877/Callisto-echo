"""Typed CM12/CM13/CM14 provider metadata. Missing or invalid data always reads as unknown.

Stored in the existing ``cims_providers`` JSON columns; this is not a second registry.
Metadata records facts with their sources. It is not a legal conclusion.
"""

from __future__ import annotations

from datetime import date
from enum import StrEnum
from typing import Annotated, Any, Literal
from uuid import UUID

import httpx
from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

from app.cims.auth.types import Environment
from app.cims.foundation.domain import LegalStatus
from app.cims.security.egress import check_public_url

Ref = Annotated[str, Field(min_length=3, max_length=500)]
# ISO 3166-1 alpha-2 shape, or the explicit word "unknown".
Country = Annotated[str, Field(pattern=r"^([A-Z]{2}|unknown)$")]


class ReviewStatus(StrEnum):
    UNREVIEWED = "unreviewed"
    PENDING_REVIEW = "pending_review"
    REVIEWED = "reviewed"


class SandboxStatus(StrEnum):
    UNKNOWN = "unknown"
    UNCONFIGURED = "unconfigured"
    AVAILABLE = "available"
    UNAVAILABLE = "unavailable"


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


def _endpoint(url: str) -> tuple[str, int, str]:
    check_public_url(url)
    parsed = httpx.URL(url)
    if parsed.scheme != "https" or not parsed.host:
        raise ValueError("endpoint must be an https URL")
    if parsed.userinfo or parsed.query or parsed.fragment:
        raise ValueError("endpoint must not carry credentials, query or fragment")
    return parsed.host.lower().rstrip("."), parsed.port or 443, parsed.path.rstrip("/")


class SandboxMetadata(_Model):
    has_sandbox: bool | None = None  # None means unknown
    sandbox_base_url: str | None = None
    sandbox_auth_supported: bool | None = None
    sandbox_status: SandboxStatus = SandboxStatus.UNKNOWN
    source_ref: Ref | None = None
    test_notes: Annotated[str, Field(max_length=500)] | None = None

    @model_validator(mode="after")
    def _consistent(self) -> SandboxMetadata:
        if self.has_sandbox is not None and self.source_ref is None:
            raise ValueError("source_ref is required: never invent sandbox facts")
        if self.sandbox_base_url is not None:
            _endpoint(self.sandbox_base_url)
        if self.has_sandbox is not True and (
            self.sandbox_base_url is not None
            or self.sandbox_auth_supported is not None
            or self.sandbox_status == SandboxStatus.AVAILABLE
        ):
            raise ValueError("sandbox details require has_sandbox=true")
        return self


def resolve_endpoint(
    environment: Environment, production_url: str, sandbox: SandboxMetadata
) -> str:
    """Return the base URL for one environment. There is no fallback between them."""
    production = _endpoint(production_url)
    if sandbox.sandbox_base_url is not None and _endpoint(sandbox.sandbox_base_url) == production:
        raise ValueError("sandbox and production endpoints must differ")
    if Environment(environment) == Environment.PRODUCTION:
        return production_url
    if sandbox.sandbox_status != SandboxStatus.AVAILABLE or sandbox.sandbox_base_url is None:
        raise ValueError("no verified sandbox endpoint is configured")
    return sandbox.sandbox_base_url


class BrowserPermissionRecord(_Model):
    """Permission for one provider+operation. "Not allowed" is ``prohibited``."""

    status: LegalStatus = LegalStatus.UNKNOWN
    evidence_ref_ids: tuple[UUID, ...] = ()  # rows of cims_legal_evidence_refs (Drive)
    source_ref: Ref | None = None
    review_status: ReviewStatus = ReviewStatus.UNREVIEWED
    review_date: date | None = None

    @model_validator(mode="after")
    def _allowed_needs_proof(self) -> BrowserPermissionRecord:
        if self.status == LegalStatus.ALLOWED and not (
            self.evidence_ref_ids
            and self.review_status == ReviewStatus.REVIEWED
            and self.review_date is not None
        ):
            raise ValueError("allowed requires evidence, a completed review and its date")
        return self

    def permits(self, today: date) -> bool:
        return (
            self.status == LegalStatus.ALLOWED
            and self.review_date is not None
            and self.review_date <= today
        )


class ResidencyMetadata(_Model):
    """Processing and storage are separate facts. Nothing is derived from another field."""

    processing_country: Country = "unknown"
    storage_country: Country = "unknown"
    cross_border_transfer: Literal["yes", "no", "unknown"] = "unknown"
    source_ref: Ref | None = None
    evidence_ref: Ref | None = None
    review_status: ReviewStatus = ReviewStatus.UNREVIEWED
    review_date: date | None = None

    @model_validator(mode="after")
    def _sourced(self) -> ResidencyMetadata:
        known = (self.processing_country, self.storage_country, self.cross_border_transfer)
        if any(value != "unknown" for value in known) and self.source_ref is None:
            raise ValueError("source_ref is required for any known residency fact")
        if self.review_status == ReviewStatus.REVIEWED and self.review_date is None:
            raise ValueError("a completed review needs its date")
        return self


def read_sandbox(raw: Any) -> SandboxMetadata:
    try:
        return SandboxMetadata.model_validate(raw or {})
    except ValidationError:
        return SandboxMetadata()


def read_residency(raw: Any) -> ResidencyMetadata:
    try:
        return ResidencyMetadata.model_validate(raw or {})
    except ValidationError:
        return ResidencyMetadata()


def read_browser_permission(legal_metadata: Any, operation_id: str) -> BrowserPermissionRecord:
    try:
        raw = legal_metadata["browser_permission"][operation_id]
        return BrowserPermissionRecord.model_validate(raw)
    except (KeyError, TypeError, ValidationError):
        return BrowserPermissionRecord()
