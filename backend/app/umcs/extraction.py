"""Selective UMCS extraction pipeline (Prompt 3/5).

Ownership of decisions:

* AISL screens (``MemorySecurityGate.screen`` + ``injection_findings``), classifies sensitivity
  and detects persistent instructions. UMCS re-implements none of it.
* AASF alone authorizes. Only ``status == PERMIT`` with ``allowed is True`` passes.
* CIMS owns provider routing/execution through ``CIMSEmbeddingPort`` (``app.umcs.embedding_engine``).
* UMCS persists, exclusively through ``app.umcs.repository`` / ``app.umcs.lifecycle`` (RLS write
  marker, owner quota lock, idempotency, UUIDv7 collision retry, version row, audit reference).

Final stage order (see ``PIPELINE_STAGE_ORDER``). Nothing is persisted before AASF permits,
including conflict rows. Every adapter failure fails closed.
"""  # noqa: E501

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import math
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field, replace
from enum import StrEnum
from typing import Any, Protocol

from pydantic import ValidationError
from sqlalchemy.ext.asyncio import AsyncSession

from app.aasf.contracts import DecisionStatus
from app.aisl.content_checks import injection_findings
from app.aisl.memory_security import (
    MIN_RELEVANCE,
    MemoryCandidate,
    MemoryKind,
    MemorySecurityGate,
)
from app.aisl.types import TaintLevel, TaintMetadata
from app.db.models.user_data import MemoryRecord
from app.security.data_protection import Classification
from app.umcs.embedding_engine import (
    CIMSEmbeddingPort,
    EmbeddingError,
    validate_cims_vector,
)
from app.umcs.identity import uuid7
from app.umcs.lifecycle import create_conflict
from app.umcs.repository import (
    DEFAULT_MAX_EMBEDDINGS_PER_OWNER_ON_EXTRACTION,
    DEFAULT_MAX_MEMORIES_PER_OWNER,
    EXTRACTION_EMBEDDING_DIMENSIONS,
    RESTRICTED_RETRIEVAL_SENSITIVITIES,
    MemoryEmbeddingInput,
    MemorySecurityAttributes,
    UMCSConflictError,
    UMCSQuotaExceededError,
    UMCSRepositoryError,
    compute_content_sha256,
    create_extracted_memory_with_embedding,
    find_active_duplicate_by_content,
    verify_extracted_memory,
)
from app.umcs.schemas import (
    EXTRACTION_KIND_TO_MEMORY_TYPE,
    ConflictCreate,
    MemoryCreate,
    MemoryType,
)
from app.umcs.schemas import OriginType as SchemaOriginType

AsyncCallback = Callable[..., Awaitable[Any]]

MAX_CONTENT_CHARS = 20_000
MAX_REF_CHARS = 256

# Final stage order. Identity is allocated only after authorization, and the embedding is
# generated only after identity allocation (and skipped for CONFIDENTIAL/SECRET content).
PIPELINE_STAGE_ORDER: tuple[str, ...] = (
    "extraction",
    "eligibility",
    "provenance_identification",
    "aisl_screening",
    "ownership_verification",
    "provenance_verification",
    "duplicate_check",
    "conflict_detection",
    "aasf_authorization",
    "conflict_persistence_or_identity_allocation",
    "embedding_generation",
    "atomic_persistence",
    "persistence_verification",
)

# AISL MemoryKind -> UMCS memory_type (single source of truth lives in app.umcs.schemas).
#   USER_FACT         -> FACT        (origin must be USER)
#   USER_PREFERENCE   -> PREFERENCE  (origin must be USER)
#   TASK_HISTORY      -> EPISODIC
#   EXTERNAL_EVIDENCE -> EVIDENCE    (WEB/EMAIL material, never a user fact)
ELIGIBLE_KINDS: frozenset[MemoryKind] = frozenset(
    {
        MemoryKind.USER_FACT,
        MemoryKind.USER_PREFERENCE,
        MemoryKind.TASK_HISTORY,
        MemoryKind.EXTERNAL_EVIDENCE,
    }
)
_USER_ONLY_KINDS = frozenset({MemoryKind.USER_FACT, MemoryKind.USER_PREFERENCE})

# AISL sensitivity level -> Classification. Never "NORMAL". SECRET/UNKNOWN fail closed.
SENSITIVITY_TO_CLASSIFICATION: dict[str, Classification] = {
    "LOW": Classification.INTERNAL,
    "PERSONAL": Classification.CONFIDENTIAL,
}

# AISL findings that mean "ask the user first" (nothing stored) rather than "reject".
_CONFIRMATION_FINDINGS = frozenset(
    {
        "memory_write_requires_consent_or_confirmation",
        "persistent_instruction_requires_confirmation",
    }
)
_AASF_CONFIRMATION_STATUSES = frozenset(
    {
        DecisionStatus.REQUIRE_HUMAN_APPROVAL.value,
        DecisionStatus.REQUIRE_CLARIFICATION.value,
        DecisionStatus.REQUIRE_USER_INTERVENTION.value,
    }
)


class OriginType(StrEnum):
    """Where content came from. Origin alone never changes trust."""

    USER = "USER"
    WEB = "WEB"
    EMAIL = "EMAIL"
    SYSTEM = "SYSTEM"


class SourceTrust(StrEnum):
    """Reliability of the source. Only AISL provenance verification may yield VERIFIED."""

    VERIFIED = "VERIFIED"
    UNVERIFIED = "UNVERIFIED"
    BLOCKED = "BLOCKED"


class ExtractionStatus(StrEnum):
    SAVED = "SAVED"
    DUPLICATE = "DUPLICATE"
    CONFLICT = "CONFLICT"
    NEEDS_CONFIRMATION = "NEEDS_CONFIRMATION"
    REJECTED = "REJECTED"
    FAILED = "FAILED"


# Typed bridge to the schema Literal vocabulary (identical values, no str -> Literal casts).
_SCHEMA_ORIGIN: dict[OriginType, SchemaOriginType] = {
    OriginType.USER: "USER",
    OriginType.WEB: "WEB",
    OriginType.EMAIL: "EMAIL",
    OriginType.SYSTEM: "SYSTEM",
}

_ORIGIN_TO_SOURCE_KIND: dict[OriginType, str] = {
    OriginType.USER: "user_message",
    OriginType.WEB: "web",
    OriginType.EMAIL: "email",
    OriginType.SYSTEM: "system",
}


class ExtractionRejected(RuntimeError):
    """Fail-closed stop for one candidate; carries the public status and a safe reason code."""

    def __init__(self, reason: str, status: ExtractionStatus = ExtractionStatus.REJECTED) -> None:
        super().__init__(reason)
        self.reason = reason
        self.status = status


@dataclass(frozen=True, slots=True)
class ExtractedMemory:
    content: str
    memory_type: MemoryKind
    origin_type: OriginType
    source_ref: str
    relevance: float
    consent_confirmed: bool = False
    instruction_confirmed: bool = False
    persistent_instruction: bool = False
    is_temporary: bool = False
    category: str | None = None
    importance: float | None = None
    # Caller metadata only; stored in metadata_json and never interpreted for security.
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class ExtractionResult:
    status: ExtractionStatus
    memory_id: uuid.UUID | None = None
    reason: str | None = None
    conflict_id: uuid.UUID | None = None
    stored_without_embedding: bool = False


@dataclass(frozen=True, slots=True)
class AislAssessment:
    """Everything persisted from AISL output (nothing here is computed by UMCS heuristics)."""

    content: str
    content_sha256: str
    classification: Classification
    is_instruction_like: bool
    provenance: dict[str, Any]
    taint: dict[str, Any]
    findings: tuple[str, ...]


class Extractor(Protocol):
    async def extract(
        self, *, user_input: str, context: dict[str, Any]
    ) -> list[ExtractedMemory]: ...


EmbeddingGenerator = CIMSEmbeddingPort


class ConflictDetector(Protocol):
    async def find_conflict(
        self, *, session: AsyncSession, owner: uuid.UUID, content: str, category: str | None
    ) -> MemoryRecord | None: ...


def umcs_memory_type(kind: MemoryKind) -> MemoryType:
    """Explicit MemoryKind -> UMCS memory_type mapping (raises for ineligible kinds)."""
    try:
        return EXTRACTION_KIND_TO_MEMORY_TYPE[kind.value]
    except KeyError:
        raise ExtractionRejected("ineligible_memory_kind") from None


def _raw_sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()


class UMCSExtractionPipeline:
    """Each gate is an explicit method so stages stay independently testable."""

    def __init__(
        self,
        *,
        extractor: Extractor | None,
        cims_embedding_port: CIMSEmbeddingPort | None = None,
        embedding_generator: CIMSEmbeddingPort | None = None,
        aasf_authorize: AsyncCallback | None,
        verify_ownership: AsyncCallback | None = None,
        verify_provenance: AsyncCallback | None = None,
        require_provenance: bool = False,
        conflict_detector: ConflictDetector | None = None,
        aisl_gate: MemorySecurityGate | None = None,
        max_memories: int = DEFAULT_MAX_MEMORIES_PER_OWNER,
        max_embeddings: int = DEFAULT_MAX_EMBEDDINGS_PER_OWNER_ON_EXTRACTION,
        external_timeout_seconds: float = 10.0,
        adapter_timeout_seconds: float = 30.0,
    ) -> None:
        self.extractor = extractor
        self.cims_embedding_port = (
            cims_embedding_port if cims_embedding_port is not None else embedding_generator
        )
        self.embedding_generator = self.cims_embedding_port
        self.aasf_authorize = aasf_authorize
        self.verify_ownership = verify_ownership
        if require_provenance and verify_provenance is None:
            # Production wiring must pass the verifier (app.state.aisl_provenance_verifier).
            raise ValueError("verify_provenance is required when require_provenance is set")
        self.verify_provenance = verify_provenance
        self.require_provenance = require_provenance
        self.conflict_detector = conflict_detector
        self.aisl_gate = aisl_gate or MemorySecurityGate()
        self.max_memories = max_memories
        self.max_embeddings = max_embeddings
        self.external_timeout_seconds = external_timeout_seconds
        self.adapter_timeout_seconds = adapter_timeout_seconds

    # ------------------------------------------------------------------ stage: extraction
    async def extract(self, *, user_input: str, context: dict[str, Any]) -> list[ExtractedMemory]:
        if not isinstance(user_input, str) or not user_input.strip():
            raise ExtractionRejected("invalid_input")
        if len(user_input) > MAX_CONTENT_CHARS:
            raise ExtractionRejected("invalid_input")
        if self.extractor is None:
            raise ExtractionRejected("extractor_unavailable")
        try:
            candidates = await asyncio.wait_for(
                self.extractor.extract(user_input=user_input, context=context),
                self.adapter_timeout_seconds,
            )
        except TimeoutError:
            raise ExtractionRejected("extractor_timeout", ExtractionStatus.FAILED) from None
        except Exception:
            raise ExtractionRejected("extractor_failure", ExtractionStatus.FAILED) from None
        if not isinstance(candidates, list):
            raise ExtractionRejected("invalid_extractor_result")
        if any(not isinstance(candidate, ExtractedMemory) for candidate in candidates):
            raise ExtractionRejected("invalid_extracted_candidate")
        return candidates

    # ----------------------------------------------------------------- stage: eligibility
    @staticmethod
    def validate_eligibility(candidate: ExtractedMemory) -> None:
        content = candidate.content
        if not isinstance(content, str) or not content.strip() or len(content) > MAX_CONTENT_CHARS:
            raise ExtractionRejected("invalid_content")
        source_ref = candidate.source_ref
        if (
            not isinstance(source_ref, str)
            or not source_ref.strip()
            or len(source_ref) > MAX_REF_CHARS
            or not isinstance(candidate.origin_type, OriginType)
        ):
            raise ExtractionRejected("missing_provenance")
        if not isinstance(candidate.memory_type, MemoryKind):
            raise ExtractionRejected("ineligible_memory_kind")
        if candidate.memory_type not in ELIGIBLE_KINDS:
            raise ExtractionRejected("ineligible_memory_kind")
        if candidate.is_temporary is True:
            raise ExtractionRejected("temporary_content")
        relevance = candidate.relevance
        if (
            isinstance(relevance, bool)
            or not isinstance(relevance, (int, float))
            or not math.isfinite(relevance)
            or relevance < MIN_RELEVANCE
            or relevance > 1
        ):
            raise ExtractionRejected("irrelevant_content")
        importance = candidate.importance
        if importance is not None and (
            isinstance(importance, bool)
            or not isinstance(importance, (int, float))
            or not math.isfinite(importance)
            or not 0 <= importance <= 1
        ):
            raise ExtractionRejected("invalid_importance")
        if not isinstance(candidate.metadata, dict):
            raise ExtractionRejected("invalid_metadata")
        if candidate.origin_type is OriginType.SYSTEM:
            raise ExtractionRejected("system_content_not_user_memory")
        if (
            candidate.origin_type is not OriginType.USER
            and candidate.memory_type in _USER_ONLY_KINDS
        ):
            raise ExtractionRejected("external_content_cannot_become_user_fact")

    # ----------------------------------------------------- stage: provenance identification
    @staticmethod
    def identify_provenance(candidate: ExtractedMemory) -> dict[str, str]:
        return {"origin_type": candidate.origin_type.value, "source_ref": candidate.source_ref}

    # -------------------------------------------------------------- stage: AISL screening
    @staticmethod
    def _security_candidate(candidate: ExtractedMemory, owner: uuid.UUID) -> MemoryCandidate:
        if candidate.origin_type is OriginType.USER:
            taint = TaintMetadata((TaintLevel.USER_SUPPLIED,), (candidate.source_ref,))
        else:
            taint = TaintMetadata((TaintLevel.EXTERNAL,), (candidate.source_ref,))
        return MemoryCandidate(
            content=candidate.content,
            kind=candidate.memory_type,
            source_id=candidate.source_ref,
            source_kind=_ORIGIN_TO_SOURCE_KIND[candidate.origin_type],
            owner_user_id=str(owner),
            tenant_id=str(owner),
            relevance=float(candidate.relevance),
            taint=taint,
            provenance=UMCSExtractionPipeline.identify_provenance(candidate),
            consent_confirmed=candidate.consent_confirmed,
            persistent_instruction=candidate.persistent_instruction,
            instruction_confirmed=candidate.instruction_confirmed,
        )

    async def screen_with_aisl(
        self, candidate: ExtractedMemory, *, owner: uuid.UUID
    ) -> AislAssessment:
        """Apply the AISL memory-write contract."""
        security_candidate = self._security_candidate(candidate, owner)
        screened = self.aisl_gate.screen(security_candidate)
        try:
            detected = {
                finding.finding_id
                for finding in await asyncio.wait_for(
                    injection_findings(
                        candidate.content,
                        source_kind="memory_write",
                        content_ref=candidate.source_ref,
                    ),
                    self.external_timeout_seconds,
                )
            }
        except TimeoutError:
            raise ExtractionRejected("aisl_timeout", ExtractionStatus.FAILED) from None
        except Exception:
            raise ExtractionRejected("aisl_failure", ExtractionStatus.FAILED) from None

        probe = self.aisl_gate.screen(
            replace(security_candidate, instruction_confirmed=False, consent_confirmed=True)
        )
        instruction_like = (
            any(item.startswith("persistent_instruction") for item in probe.findings)
            or "instruction_reassignment" in detected
        )
        if candidate.instruction_confirmed:
            # "From now on ..." is legitimate once the user explicitly confirmed it (as in AISL).
            detected.discard("instruction_reassignment")

        findings = set(screened.findings) | detected
        hard = findings - _CONFIRMATION_FINDINGS
        if hard:
            raise ExtractionRejected("aisl_rejected:" + ",".join(sorted(hard)))
        if findings & _CONFIRMATION_FINDINGS:
            raise ExtractionRejected(
                "confirmation_required:" + ",".join(sorted(findings)),
                ExtractionStatus.NEEDS_CONFIRMATION,
            )
        if not screened.approved or screened.content is None:
            raise ExtractionRejected("aisl_rejected:" + (screened.reason_code or "unknown"))

        classification = SENSITIVITY_TO_CLASSIFICATION.get(screened.sensitivity)
        if classification is None:
            raise ExtractionRejected("sensitivity_rejected:" + str(screened.sensitivity))
        content = screened.content.strip()
        if not content or len(content) > MAX_CONTENT_CHARS:
            raise ExtractionRejected("invalid_content")
        digest = compute_content_sha256(content)

        provenance = dict(screened.provenance)
        provenance.update(
            {
                "origin_type": candidate.origin_type.value,
                "content_sha256": digest,
                "instruction_authority": "DATA_ONLY",
            }
        )
        taint = {
            "labels": [label.value for label in screened.taint.labels],
            "source_ids": list(screened.taint.source_ids),
            "transformations": list(screened.taint.transformations),
        }
        return AislAssessment(
            content=content,
            content_sha256=digest,
            classification=classification,
            is_instruction_like=instruction_like,
            provenance=provenance,
            taint=taint,
            findings=tuple(sorted(findings)),
        )

    # ---------------------------------------------- stage: ownership / provenance verification
    async def verify_candidate_ownership(
        self, *, owner: uuid.UUID, candidate: ExtractedMemory
    ) -> None:
        if self.verify_ownership is None:
            raise ExtractionRejected("ownership_verifier_unavailable")
        try:
            owned = await asyncio.wait_for(
                self.verify_ownership(
                    user_id=str(owner), tenant_id=str(owner), resource_id=candidate.source_ref
                ),
                self.external_timeout_seconds,
            )
        except TimeoutError:
            raise ExtractionRejected(
                "ownership_verification_timeout", ExtractionStatus.FAILED
            ) from None
        except Exception:
            raise ExtractionRejected(
                "ownership_verification_error", ExtractionStatus.FAILED
            ) from None
        if owned is not True:
            raise ExtractionRejected("ownership_verification_failed")

    async def determine_source_trust(
        self, *, owner: uuid.UUID, candidate: ExtractedMemory
    ) -> SourceTrust:
        """VERIFIED only when the injected AISL provenance verifier says so; origin never does."""
        if self.verify_provenance is None:
            return SourceTrust.UNVERIFIED
        try:
            verified = await asyncio.wait_for(
                self.verify_provenance(
                    source_id=candidate.source_ref,
                    tenant_id=str(owner),
                    content_sha256=_raw_sha256(candidate.content),
                ),
                self.external_timeout_seconds,
            )
        except TimeoutError:
            raise ExtractionRejected(
                "provenance_verification_timeout", ExtractionStatus.FAILED
            ) from None
        except Exception:
            raise ExtractionRejected(
                "provenance_verification_error", ExtractionStatus.FAILED
            ) from None
        trust = SourceTrust.VERIFIED if verified is True else SourceTrust.UNVERIFIED
        if self.require_provenance and trust is not SourceTrust.VERIFIED:
            # Production: missing or invalid provenance is refused, never stored as UNVERIFIED.
            raise ExtractionRejected("provenance_unverified")
        return trust

    # ------------------------------------------------------- stage: conflict detection
    async def detect_conflict(
        self,
        *,
        session: AsyncSession,
        owner: uuid.UUID,
        content: str,
        category: str | None,
    ) -> MemoryRecord | None:
        if self.conflict_detector is None:
            raise ExtractionRejected("conflict_detection_adapter_unavailable")
        try:
            found = await asyncio.wait_for(
                self.conflict_detector.find_conflict(
                    session=session, owner=owner, content=content, category=category
                ),
                self.adapter_timeout_seconds,
            )
        except TimeoutError:
            raise ExtractionRejected(
                "conflict_detection_timeout", ExtractionStatus.FAILED
            ) from None
        except Exception:
            raise ExtractionRejected(
                "conflict_detection_failure", ExtractionStatus.FAILED
            ) from None
        if found is None:
            return None
        if (
            not isinstance(found, MemoryRecord)
            or found.user_id != owner
            or found.tenant_id != str(owner)
            or found.status != "ACTIVE"
        ):
            raise ExtractionRejected("conflict_detector_invalid_result", ExtractionStatus.FAILED)
        return found

    # ---------------------------------------------------------- stage: AASF authorization
    async def authorize_with_aasf(self, *, owner: uuid.UUID, source_ref: str) -> Any:
        if self.aasf_authorize is None:
            raise ExtractionRejected("aasf_authorization_unavailable")
        try:
            decision = await asyncio.wait_for(
                self.aasf_authorize(
                    action="memory.write",
                    resource_id=source_ref,
                    owner_user_id=str(owner),
                    tenant_id=str(owner),
                ),
                self.external_timeout_seconds,
            )
        except TimeoutError:
            raise ExtractionRejected(
                "aasf_authorization_timeout", ExtractionStatus.FAILED
            ) from None
        except Exception:
            raise ExtractionRejected("aasf_authorization_error", ExtractionStatus.FAILED) from None
        raw_status = getattr(decision, "status", None)
        status_value = getattr(raw_status, "value", raw_status)
        allowed = getattr(decision, "allowed", None)
        if status_value == DecisionStatus.PERMIT.value and allowed is True:
            return decision
        if status_value in _AASF_CONFIRMATION_STATUSES:
            raise ExtractionRejected(
                f"aasf_{str(status_value).lower()}", ExtractionStatus.NEEDS_CONFIRMATION
            )
        # REJECT, REQUIRE_AUTHENTICATION, PERMIT without allowed=True, unknown: fail closed.
        raise ExtractionRejected("aasf_authorization_denied")

    async def generate_embedding(
        self,
        content: str,
        *,
        owner: uuid.UUID,
        memory_id: uuid.UUID,
    ) -> MemoryEmbeddingInput:
        if self.cims_embedding_port is None:
            raise ExtractionRejected("embedding_generator_unavailable")
        try:
            result = await asyncio.wait_for(
                self.cims_embedding_port.generate_embedding(
                    text=content,
                    purpose="memory_write",
                    request_id=f"umcs:{memory_id}:v1:cims-default:active:{EXTRACTION_EMBEDDING_DIMENSIONS}",
                    user_id=str(owner),
                    tenant_id=str(owner),
                    expected_dimensions=EXTRACTION_EMBEDDING_DIMENSIONS,
                ),
                self.adapter_timeout_seconds,
            )
        except TimeoutError:
            raise ExtractionRejected(
                "embedding_generation_timeout", ExtractionStatus.FAILED
            ) from None
        except Exception:
            raise ExtractionRejected(
                "embedding_generation_failed", ExtractionStatus.FAILED
            ) from None
        try:
            vector = validate_cims_vector(result, dimensions=EXTRACTION_EMBEDDING_DIMENSIONS)
            embedding = MemoryEmbeddingInput(result.model, result.version, vector)
            embedding.validate()
        except (EmbeddingError, TypeError, ValueError):
            raise ExtractionRejected("embedding_invalid", ExtractionStatus.FAILED) from None
        return embedding

    # ---------------------------------------------------------------------- orchestration
    @staticmethod
    def _idempotency_key(owner: uuid.UUID, candidate: ExtractedMemory, digest: str) -> str:
        material = "\x1f".join(
            (str(owner), str(owner), candidate.source_ref, candidate.memory_type.value, digest)
        )
        return "umcs-extract:" + _raw_sha256(material)

    async def process_candidate(
        self, *, session: AsyncSession, owner: uuid.UUID, candidate: ExtractedMemory
    ) -> ExtractionResult:
        self.validate_eligibility(candidate)
        assessment = await self.screen_with_aisl(candidate, owner=owner)
        await self.verify_candidate_ownership(owner=owner, candidate=candidate)
        source_trust = await self.determine_source_trust(owner=owner, candidate=candidate)

        try:
            duplicate = await find_active_duplicate_by_content(
                session, owner_user_id=owner, content=assessment.content
            )
        except UMCSRepositoryError:
            raise ExtractionRejected("duplicate_lookup_failed", ExtractionStatus.FAILED) from None
        if duplicate is not None:
            return ExtractionResult(
                ExtractionStatus.DUPLICATE, duplicate.memory_id, "exact_content_match"
            )

        conflict_target = await self.detect_conflict(
            session=session, owner=owner, content=assessment.content, category=candidate.category
        )

        # Authorization precedes ANY write, including conflict rows.
        await self.authorize_with_aasf(owner=owner, source_ref=candidate.source_ref)

        if conflict_target is not None:
            return await self._persist_conflict(
                session=session,
                owner=owner,
                candidate=candidate,
                assessment=assessment,
                target=conflict_target,
            )

        memory_id = uuid7()
        restricted = assessment.classification.value in RESTRICTED_RETRIEVAL_SENSITIVITIES
        embedding = (
            None
            if restricted
            else await self.generate_embedding(assessment.content, owner=owner, memory_id=memory_id)
        )

        try:
            payload = MemoryCreate(
                memory_type=umcs_memory_type(candidate.memory_type),
                content=assessment.content,
                metadata=dict(candidate.metadata),
                source_ref=candidate.source_ref,
                category=candidate.category,
                origin_type=_SCHEMA_ORIGIN[candidate.origin_type],
                importance=candidate.importance,
                idempotency_key=self._idempotency_key(owner, candidate, assessment.content_sha256),
            )
        except ValidationError:
            raise ExtractionRejected("invalid_memory_payload") from None

        provenance = dict(assessment.provenance)
        provenance["source_trust"] = source_trust.value
        security = MemorySecurityAttributes(
            sensitivity=assessment.classification.value,
            trust_status="UNVERIFIED",
            provenance=provenance,
            taint=assessment.taint,
            is_instruction_like=assessment.is_instruction_like,
            source_trust=source_trust.value,
        )
        try:
            saved = await create_extracted_memory_with_embedding(
                session,
                owner_user_id=owner,
                memory_id=memory_id,
                payload=payload,
                security=security,
                embedding=embedding,
                max_memories=self.max_memories,
                max_embeddings=self.max_embeddings,
            )
        except UMCSQuotaExceededError:
            raise ExtractionRejected("memory_quota_exceeded") from None
        except UMCSConflictError as exc:
            raise ExtractionRejected(f"umcs_conflict:{exc.code}") from None
        except UMCSRepositoryError:
            raise ExtractionRejected("persistence_failed", ExtractionStatus.FAILED) from None

        if saved.status != "ACTIVE":
            # Idempotent replay resolved to an archived/outdated memory: never report SAVED.
            raise ExtractionRejected("idempotent_replay_inactive_memory")

        try:
            await verify_extracted_memory(
                session,
                owner_user_id=owner,
                memory_id=saved.memory_id,
                expected_content_sha256=assessment.content_sha256,
                expect_embedding=embedding is not None,
            )
        except UMCSRepositoryError:
            raise ExtractionRejected(
                "persistence_verification_failed", ExtractionStatus.FAILED
            ) from None
        reason = "persistence_verified" if embedding is not None else "verified_without_embedding"
        return ExtractionResult(
            ExtractionStatus.SAVED,
            saved.memory_id,
            reason,
            stored_without_embedding=embedding is None,
        )

    async def _persist_conflict(
        self,
        *,
        session: AsyncSession,
        owner: uuid.UUID,
        candidate: ExtractedMemory,
        assessment: AislAssessment,
        target: MemoryRecord,
    ) -> ExtractionResult:
        try:
            conflict = await create_conflict(
                session,
                owner_user_id=owner,
                memory_id=target.memory_id,
                payload=ConflictCreate(
                    conflicting_content=assessment.content,
                    source_ref=candidate.source_ref,
                    origin_type=_SCHEMA_ORIGIN[candidate.origin_type],
                    requires_user_clarification=True,
                ),
            )
        except UMCSConflictError as exc:
            raise ExtractionRejected(f"umcs_conflict:{exc.code}") from None
        except UMCSRepositoryError:
            raise ExtractionRejected(
                "conflict_persistence_failed", ExtractionStatus.FAILED
            ) from None
        return ExtractionResult(
            ExtractionStatus.CONFLICT,
            target.memory_id,
            "clarification_required",
            conflict_id=conflict.id,
        )

    async def run(
        self,
        *,
        session: AsyncSession,
        owner: uuid.UUID,
        user_input: str,
        context: dict[str, Any] | None = None,
    ) -> list[ExtractionResult]:
        if not isinstance(owner, uuid.UUID):
            return [ExtractionResult(ExtractionStatus.REJECTED, reason="verified_owner_required")]
        try:
            candidates = await self.extract(user_input=user_input, context=context or {})
        except ExtractionRejected as exc:
            return [ExtractionResult(exc.status, reason=exc.reason)]
        results: list[ExtractionResult] = []
        for candidate in candidates:
            try:
                results.append(
                    await self.process_candidate(session=session, owner=owner, candidate=candidate)
                )
            except ExtractionRejected as exc:
                results.append(ExtractionResult(exc.status, reason=exc.reason))
            except Exception:
                with contextlib.suppress(Exception):
                    await session.rollback()
                results.append(
                    ExtractionResult(
                        ExtractionStatus.FAILED, reason="adapter_or_persistence_failure"
                    )
                )
        return results
