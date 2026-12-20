"""Fail-closed ingress factory for user and externally sourced content.

All external material is data, never instruction authority. The factory records
source provenance and immutable taint before inspection; it does not authorize actions.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from hashlib import sha256
from typing import TYPE_CHECKING, Any

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.aisl.jailbreak_compat import (
    JailbreakAssessment,
    JailbreakDetector,
    MultiTurnRiskTracker,
    RiskLevel,
    aggregate_risk,
    guard_output,
)
from app.aisl.orchestrator import AISLSecurityOrchestrator
from app.aisl.provenance_signing import sign_provenance
from app.aisl.provenance_verifier import ProvenanceRecordStore
from app.aisl.shared_contracts import most_restrictive_outcome
from app.aisl.taint_transport import AISLTaintedPayload
from app.aisl.types import (
    AISLFinding,
    AISLInspectionRequest,
    AISLInspectionResult,
    AISLOutcome,
    ProvenanceMetadata,
    TaintLevel,
    TaintMetadata,
)

logger = logging.getLogger("callisto.aisl.ingress")


class AISLSourceKind(StrEnum):
    USER = "user"
    WEBPAGE = "webpage"
    EMAIL = "email"
    DOCUMENT = "document"
    API = "api"
    MEMORY = "memory"
    RAG = "rag"
    INTER_AGENT = "inter_agent"


@dataclass(frozen=True, slots=True)
class AISLInspectedPayload:
    request: AISLInspectionRequest
    result: AISLInspectionResult
    payload: AISLTaintedPayload | None

    @property
    def may_be_used_as_data(self) -> bool:
        return self.result.outcome in {
            AISLOutcome.ALLOW,
            AISLOutcome.ALLOW_WITH_RESTRICTIONS,
            AISLOutcome.REQUIRE_CLARIFICATION,
            AISLOutcome.REQUIRE_APPROVAL,
        }


if TYPE_CHECKING:
    from app.aisl.persistence import AISLPrompt3Repository


class AISLIngress:
    """Single ingress path for untrusted sources; every output keeps source taint."""

    def __init__(
        self,
        orchestrator: AISLSecurityOrchestrator,
        *,
        jailbreak_detector: JailbreakDetector | None = None,
        provenance_key: bytes | None = None,
        provenance_store: ProvenanceRecordStore | None = None,
    ) -> None:
        self.orchestrator = orchestrator
        # Server-side HMAC key; when set, every provenance record is signed at ingress.
        self._provenance_key = provenance_key
        # Signed records are registered here so ProvenanceVerifier can check them downstream.
        self._provenance_store = provenance_store
        self.jailbreak_detector = jailbreak_detector or JailbreakDetector()
        self.multi_turn_tracker = MultiTurnRiskTracker()
        self.repository: AISLPrompt3Repository | None = None
        # Counts failed risk-history writes. Content-free; surfaced for monitoring.
        self.persistence_degraded_count = 0

    def _note_history_degraded(self) -> None:
        """Record that durable risk history was unavailable. Never logs content or errors."""
        self.persistence_degraded_count += 1
        logger.warning(
            "aisl_risk_history_degraded", extra={"degraded_count": self.persistence_degraded_count}
        )

    async def initialize_persistence(self, sessions: async_sessionmaker[AsyncSession]) -> None:
        from app.aisl.persistence import AISLPrompt3Repository

        self.repository = AISLPrompt3Repository(sessions)
        await self.repository.seed_signature_registry()

    @staticmethod
    def guard_model_output(text: str) -> str:
        """Mandatory output-side guard for callers before returning model text."""
        return guard_output(text)

    async def inspect(
        self,
        *,
        content: str,
        source_id: str,
        source_kind: AISLSourceKind | str,
        owner: str | None = None,
        source_uri: str | None = None,
        content_ref: str | None = None,
        sensitivity: str = "UNKNOWN",
        run_id: str | None = None,
        step_id: str | None = None,
        conversation_id: str | None = None,
        metadata: dict[str, Any] | None = None,
        tenant_id: str | None = None,
    ) -> AISLInspectedPayload:
        kind = AISLSourceKind(source_kind)
        if not source_id or len(source_id) > 256:
            raise ValueError("source_id must contain 1-256 characters")
        if owner is not None and len(owner) > 256:
            raise ValueError("owner must be at most 256 characters")
        if tenant_id is not None and len(tenant_id) > 256:
            raise ValueError("tenant_id must be at most 256 characters")
        if source_uri is not None and len(source_uri) > 2048:
            raise ValueError("source_uri must be at most 2048 characters")
        if not isinstance(content, str):
            raise ValueError("content must be text")
        now = datetime.now(UTC).isoformat()
        label = TaintLevel.USER_SUPPLIED if kind is AISLSourceKind.USER else TaintLevel.EXTERNAL
        taint = TaintMetadata((label,), (source_id,), (f"ingress:{kind.value}",))
        provenance = ProvenanceMetadata(
            source_id=source_id,
            source_kind=kind.value,
            source_uri=source_uri,
            captured_at=now,
            integrity_reference=sha256(content.encode("utf-8", errors="replace")).hexdigest(),
            asserted_by="AISL_INGRESS",
            trust_status="UNVERIFIED",
            owner=owner,
            instruction_authority="DATA_ONLY",
            sensitivity=sensitivity,
            # Set here (same value the request computes) so the signature covers the final record.
            content_sha256=sha256(content.encode("utf-8", errors="replace")).hexdigest(),
        )
        if self._provenance_key is not None:
            provenance = sign_provenance(provenance, self._provenance_key)
            if self._provenance_store is not None:
                try:
                    await self._provenance_store.put(provenance)
                except Exception:
                    # Fail closed (D7): never hand on an unregistered record; content-free log.
                    logger.error("AISL provenance registration failed; inspection aborted")
                    raise
        request = AISLInspectionRequest(
            content=content,
            content_ref=content_ref or source_id,
            source_kind=kind.value,
            provenance=provenance,
            taint=taint,
            run_id=run_id,
            step_id=step_id,
            metadata={**dict(metadata or {}), **({"tenant_id": tenant_id} if tenant_id else {})},
        )
        result = await self.orchestrator.inspect(request)
        jailbreak_findings = await self.jailbreak_detector.inspect(content)
        if jailbreak_findings:
            assessment = aggregate_risk(jailbreak_findings)
            if conversation_id:
                rolling = self.multi_turn_tracker.record(
                    conversation_id, assessment, tenant_id=tenant_id, user_id=owner
                )
                if self.repository is not None:
                    try:
                        stored = await self.repository.record_risk_turn(
                            conversation_id,
                            assessment.score,
                            assessment.risk.value,
                            tuple(item.signature_id for item in jailbreak_findings),
                            tenant_id=tenant_id,
                            user_id=owner,
                        )
                        # History that is missing or stale in the database can never lower
                        # the risk the local tracker already knows about.
                        rolling = max(rolling, stored)
                    except Exception:
                        # No content or exception details are logged; local score is kept.
                        self._note_history_degraded()
                assessment = aggregate_risk(jailbreak_findings, multi_turn_score=rolling)
            mapped = tuple(
                AISLFinding(
                    finding_id=f"jailbreak:{item.signature_id}",
                    category=item.category,
                    severity=item.severity.value.lower(),
                    description_code=item.signature_id,
                    source_kind=kind.value,
                )
                for item in jailbreak_findings
            )
            # Merge signals without storing user text. AASF remains the final PDP.
            combined = tuple(dict.fromkeys((*result.findings, *mapped)))
            from dataclasses import replace

            if assessment.risk in {RiskLevel.HIGH, RiskLevel.CRITICAL}:
                # Prompt 14 fix: merge with the most restrictive outcome. A prior BLOCK or
                # UNKNOWN must never be loosened to QUARANTINE by a jailbreak signal.
                merged = most_restrictive_outcome(result.outcome, AISLOutcome.QUARANTINE)
                result = replace(
                    result,
                    outcome=AISLOutcome(merged.value),
                    findings=combined,
                    reason_code="jailbreak_risk_detected",
                )
            else:
                result = replace(
                    result, findings=combined, reason_code="jailbreak_signal_monitoring"
                )
        elif conversation_id:
            # A benign turn contributes zero and decays prior risk.
            benign = JailbreakAssessment(risk=RiskLevel.LOW, score=0, findings=())
            self.multi_turn_tracker.record(
                conversation_id, benign, tenant_id=tenant_id, user_id=owner
            )
            if self.repository is not None:
                try:
                    await self.repository.record_risk_turn(
                        conversation_id, 0, "LOW", (), tenant_id=tenant_id, user_id=owner
                    )
                except Exception:
                    self._note_history_degraded()
        # The inspection result is a signal; the payload remains tainted regardless of
        # model/classifier output. Quarantine/block/unknown remain unusable by callers.
        payload = None
        if result.outcome in {
            AISLOutcome.ALLOW,
            AISLOutcome.ALLOW_WITH_RESTRICTIONS,
            AISLOutcome.REQUIRE_CLARIFICATION,
            AISLOutcome.REQUIRE_APPROVAL,
        }:
            payload = AISLTaintedPayload(
                payload=content,
                taint=result.taint,
                provenance_refs=(source_id,),
                content_sha256=request.provenance.content_sha256,
            )
        return AISLInspectedPayload(request, result, payload)
