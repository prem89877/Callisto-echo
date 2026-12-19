"""AISL inspection coordinator; emits security signals, never platform permits."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

from app.aisl.config import AISLConfig
from app.aisl.interfaces import AISLDetector, AISLEventSink
from app.aisl.sensitive_data import (
    CanaryTokenMonitor,
    ScanStatus,
    SensitiveDataDetector,
    configured_local_ner,
)
from app.aisl.types import (
    RESTRICTED_TAINT,
    AISLFinding,
    AISLInspectionRequest,
    AISLInspectionResult,
    AISLOutcome,
    AISLSecurityEvent,
    TaintLevel,
)
from app.security.data_protection import inspect_untrusted_content


class AISLSecurityOrchestrator:
    """Foundation coordinator with fail-closed handling for unavailable detectors."""

    def __init__(
        self,
        *,
        config: AISLConfig | None = None,
        detector: AISLDetector | None = None,
        event_sink: AISLEventSink | None = None,
        canary_monitor: CanaryTokenMonitor | None = None,
    ) -> None:
        self.config = config or AISLConfig()
        self.detector = detector
        self.event_sink = event_sink
        self.sensitive_detector = SensitiveDataDetector(ner=configured_local_ner())
        self.canary_monitor = canary_monitor

    async def inspect(self, request: AISLInspectionRequest) -> AISLInspectionResult:
        now = datetime.now(UTC).isoformat()
        if not self.config.enabled or self.detector is None:
            result = self._result(
                request,
                AISLOutcome.UNKNOWN,
                "aisl_disabled" if not self.config.enabled else "trusted_detector_unavailable",
            )
            await self._emit(request, result, now)
            return result
        if len(request.content) > self.config.max_content_chars:
            result = self._result(request, AISLOutcome.QUARANTINE, "content_size_limit_exceeded")
            await self._emit(request, result, now)
            return result

        if self.canary_monitor and self.canary_monitor.inspect(request.content):
            result = self._result(request, AISLOutcome.QUARANTINE, "canary_token_exposure")
            await self._emit(request, result, now)
            return result
        sensitive = self.sensitive_detector.scan(request.content)
        if sensitive.status is ScanStatus.UNKNOWN:
            result = self._result(request, AISLOutcome.UNKNOWN, "sensitive_data_scan_unknown")
            await self._emit(request, result, now)
            return result
        sensitive_findings = tuple(
            AISLFinding(
                finding_id="sensitive_" + finding.kind[:110],
                category="sensitive_data",
                severity=(
                    "low"
                    if finding.kind == "high_entropy_candidate"
                    else "high"
                    if getattr(finding.classification, "value", "") == "SECRET"
                    else "medium"
                ),
                description_code="sensitive_data_detected",
                source_kind=request.source_kind,
            )
            for finding in sensitive.findings
        )
        # Confidential identifiers (for example a public contact email) require
        # restricted handling, not automatic quarantine. Secrets remain blocking.
        blocking_sensitive = any(
            f.severity in {"high", "critical", "unknown"} for f in sensitive_findings
        )
        if blocking_sensitive:
            result = AISLInspectionResult(
                outcome=AISLOutcome.QUARANTINE,
                findings=sensitive_findings,
                taint=request.taint,
                provenance=request.provenance,
                policy_version=self.config.policy_version,
                reason_code="sensitive_data_detected",
            )
            await self._emit(request, result, now)
            return result

        try:
            provider_findings = await self.detector.inspect(request)
            if not isinstance(provider_findings, tuple) or any(
                not isinstance(item, AISLFinding) for item in provider_findings
            ):
                raise TypeError("detector returned an invalid finding collection")
        except Exception:
            # Do not expose exception text or silently continue after detector failure.
            result = self._result(request, AISLOutcome.UNKNOWN, "trusted_detector_error")
            await self._emit(request, result, now)
            return result

        heuristic = inspect_untrusted_content(request.content, source_kind=request.source_kind)
        if getattr(self.detector, "supports_contextual_hidden_html", False):
            # The legacy indicator flags ordinary page structure (<script>, display:none) and
            # would quarantine nearly every real webpage. The Prompt 2 detector applies the
            # context-aware hidden-instruction rule instead.
            heuristic = tuple(
                item for item in heuristic if item.signal_id != "hidden_html_instruction"
            )
        findings = (
            tuple(provider_findings)
            + tuple(
                AISLFinding(
                    finding.signal_id,
                    finding.category,
                    finding.severity,
                    finding.signal_id,
                    finding.source_kind,
                )
                for finding in heuristic
            )
            + sensitive_findings
        )
        if any(item.severity in {"high", "critical", "unknown"} for item in findings):
            outcome, reason = AISLOutcome.QUARANTINE, "security_findings_detected"
        elif any(item.severity == "medium" for item in findings):
            outcome, reason = AISLOutcome.ALLOW_WITH_RESTRICTIONS, "medium_risk_signal_review"
        elif sensitive_findings:
            outcome, reason = AISLOutcome.ALLOW_WITH_RESTRICTIONS, "high_entropy_candidate_review"
        elif not self._taint_is_sanitized(request) or request.provenance.trust_status != "VERIFIED":
            outcome, reason = AISLOutcome.ALLOW_WITH_RESTRICTIONS, "untrusted_or_unverified_source"
        else:
            outcome, reason = AISLOutcome.ALLOW, "inspection_completed_no_findings"
        result = AISLInspectionResult(
            outcome=outcome,
            findings=findings,
            taint=request.taint,
            provenance=request.provenance,
            policy_version=self.config.policy_version,
            reason_code=reason,
        )
        await self._emit(request, result, now)
        return result

    @staticmethod
    def _taint_is_sanitized(request: AISLInspectionRequest) -> bool:
        """Only an explicit, non-empty, all-SANITIZED label set may reach ALLOW.

        Empty labels are "taint unknown", not "clean", so they stay restricted.
        """
        labels = request.taint.labels
        return bool(labels) and all(
            label is TaintLevel.SANITIZED and label not in RESTRICTED_TAINT for label in labels
        )

    def _result(
        self, request: AISLInspectionRequest, outcome: AISLOutcome, reason_code: str
    ) -> AISLInspectionResult:
        return AISLInspectionResult(
            outcome=outcome,
            taint=request.taint,
            provenance=request.provenance,
            policy_version=self.config.policy_version,
            reason_code=reason_code,
        )

    async def _emit(
        self, request: AISLInspectionRequest, result: AISLInspectionResult, occurred_at: str
    ) -> None:
        if self.event_sink is None:
            return
        await self.event_sink.append(
            AISLSecurityEvent(
                event_id=str(uuid.uuid4()),
                event_type="CONTENT_INSPECTION",
                outcome=result.outcome,
                occurred_at=occurred_at,
                policy_version=result.policy_version,
                content_ref=request.content_ref,
                source_kind=request.source_kind,
                finding_ids=tuple(item.finding_id for item in result.findings),
                run_id=request.run_id,
                step_id=request.step_id,
                reason_code=result.reason_code,
                user_id=request.provenance.owner,
                tenant_id=(
                    str(request.metadata["tenant_id"])
                    if request.metadata.get("tenant_id")
                    else None
                ),
            )
        )
