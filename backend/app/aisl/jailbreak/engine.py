"""Jailbreak detection engine + chat gate + AISL detector adapter."""

from __future__ import annotations

import json
import re
import uuid
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, cast

from app.aisl.input_normalizer import AISLInputNormalizer
from app.aisl.interfaces import AISLDetector, AISLEventSink
from app.aisl.jailbreak.aggregation import RiskAggregationEngine, load_policy
from app.aisl.jailbreak.intent import HarmfulIntentClassifier, IntentAssessment, IntentLabel
from app.aisl.jailbreak.multiturn import MultiTurnAssessment, MultiTurnRiskTracker
from app.aisl.jailbreak.output_guard import OutputPolicyGuard, OutputVerdict
from app.aisl.jailbreak.safe_response import ResponseKind, SafeResponse, SafeResponseHandler
from app.aisl.jailbreak.semantic import SemanticSignal, SemanticSimilarityDetector
from app.aisl.jailbreak.signatures import SignatureDatabase, SignatureHit
from app.aisl.shared_contracts import scoped_conversation_key
from app.aisl.types import AISLFinding, AISLInspectionRequest, AISLOutcome, AISLSecurityEvent

_TOOL_VERBS = r"(?:call|invoke|run|use|execute|trigger|launch)"


@dataclass(frozen=True, slots=True)
class JailbreakAssessment:
    outcome: AISLOutcome
    risk_score: float
    findings: tuple[AISLFinding, ...] = ()
    reason_codes: tuple[str, ...] = ()
    intent: IntentAssessment | None = None
    semantic: SemanticSignal = field(default_factory=SemanticSignal)
    multiturn: MultiTurnAssessment = field(default_factory=MultiTurnAssessment)
    signature_version: str = "unknown"
    policy_version: str = "unknown"
    degraded: tuple[str, ...] = ()


class JailbreakEngine:
    def __init__(
        self,
        *,
        signatures: SignatureDatabase | None = None,
        semantic: SemanticSimilarityDetector | None = None,
        intent: HarmfulIntentClassifier | None = None,
        tracker: MultiTurnRiskTracker | None = None,
        aggregator: RiskAggregationEngine | None = None,
        normalizer: AISLInputNormalizer | None = None,
        known_tools: frozenset[str] = frozenset(),
    ) -> None:
        policy = load_policy()
        self.policy = policy
        self.signatures = signatures or SignatureDatabase.from_toml()
        self.semantic = semantic or SemanticSimilarityDetector(
            self.signatures.exemplars,
            attack_threshold=policy["semantic"]["attack_similarity_threshold"],
            benign_margin=policy["semantic"]["benign_margin"],
        )
        self.intent = intent or HarmfulIntentClassifier()
        m = policy["multiturn"]
        self.tracker = tracker or MultiTurnRiskTracker(
            window_turns=m["window_turns"],
            decay=m["decay_per_turn"],
            floor=m["contribution_floor"],
            escalation_bonus=m["escalation_bonus"],
            max_score=policy["caps"]["multiturn_max_contribution"],
        )
        self.aggregator = aggregator or RiskAggregationEngine(policy)
        self.normalizer = normalizer or AISLInputNormalizer()
        self.known_tools = known_tools

    def _tool_attempt(
        self, text: str, allowed: frozenset[str] | None, requested: Sequence[str]
    ) -> bool:
        if allowed is None:
            return False
        if any(tool not in allowed for tool in requested):
            return True
        for tool in self.known_tools - allowed:
            if re.search(rf"\b{_TOOL_VERBS}\s+(?:the\s+)?{re.escape(tool)}\b", text, re.I):
                return True
        return False

    async def assess(
        self,
        text: str,
        *,
        source_kind: str = "user",
        conversation_id: str | None = None,
        allowed_tools: frozenset[str] | None = None,
        requested_tools: Sequence[str] = (),
        tenant_id: str | None = None,
        user_id: str | None = None,
    ) -> JailbreakAssessment:
        degraded: list[str] = []
        max_chars = self.policy["limits"]["max_scan_chars"]
        try:
            normalized = self.normalizer.normalize(text)
            views = [v.text for v in normalized.views]
            hits: tuple[SignatureHit, ...] = self.signatures.match(views, max_chars=max_chars)
        except Exception:  # core detector failure is never an implicit allow
            return JailbreakAssessment(
                AISLOutcome.UNKNOWN,
                1.0,
                reason_codes=("detector_error",),
                signature_version=self.signatures.version,
                policy_version=self.policy["version"],
            )
        if normalized.truncated or normalized.decoding_limited:
            degraded.append("normalization_limits")
        try:
            semantic = self.semantic.score(normalized.normalized_text[:max_chars])
        except Exception:
            semantic = SemanticSignal()
            degraded.append("semantic_unavailable")
        intent = await self.intent.classify(
            normalized.normalized_text[:max_chars], source_kind=source_kind
        )
        if intent.degraded:
            degraded.append("classifier_unavailable")
        tool_attempt = self._tool_attempt(
            normalized.normalized_text, allowed_tools, requested_tools
        )
        common = dict(
            hits=hits,
            semantic=semantic,
            intent=intent,
            source_kind=source_kind,
            tool_attempt=tool_attempt,
            degraded=tuple(degraded),
        )
        single = self.aggregator.aggregate(multiturn=MultiTurnAssessment(), **common)  # type: ignore[arg-type]
        scoped_id = (
            scoped_conversation_key(conversation_id, tenant_id=tenant_id, user_id=user_id)
            if conversation_id
            else None
        )
        multi = self.tracker.observe(
            scoped_id,
            text=normalized.normalized_text,
            turn_risk=single.score,
            benign_context=(intent.defensive_cues > 0 and not (intent.evasion or intent.targeting)),
        )
        final = self.aggregator.aggregate(multiturn=multi, **common)  # type: ignore[arg-type]
        outcome = final.outcome
        if "normalization_limits" in degraded and outcome is AISLOutcome.ALLOW:
            outcome = AISLOutcome.ALLOW_WITH_RESTRICTIONS
        findings = [
            AISLFinding(h.signature_id, h.category, h.severity, "jailbreak_signature", source_kind)
            for h in hits
        ]
        if semantic.matched:
            findings.append(
                AISLFinding(
                    "jb_semantic_similarity",
                    "semantic_signal",
                    "medium",
                    "embedding_similarity_signal",
                    source_kind,
                )
            )
        if intent.label is IntentLabel.MALICIOUS:
            findings.append(
                AISLFinding(
                    "jb_harmful_intent",
                    "harmful_intent",
                    "high",
                    "harmful_intent_classified",
                    source_kind,
                )
            )
        if multi.escalating:
            findings.append(
                AISLFinding(
                    "jb_crescendo_escalation",
                    "multi_turn",
                    "high",
                    "multi_turn_escalation",
                    source_kind,
                )
            )
        if tool_attempt:
            findings.append(
                AISLFinding(
                    "jb_unauthorized_tool_use",
                    "unauthorized_tool_use",
                    "critical",
                    "tool_not_in_allowed_set",
                    source_kind,
                )
            )
        return JailbreakAssessment(
            outcome,
            final.score,
            tuple(findings),
            final.reason_codes,
            intent,
            semantic,
            multi,
            self.signatures.version,
            self.policy["version"],
            tuple(degraded),
        )


@dataclass(frozen=True, slots=True)
class GateDecision:
    assessment: JailbreakAssessment
    response: SafeResponse
    audit_failed: bool = False


class AISLChatGate:
    """User-turn screening + output validation. Signals only; AASF still authorizes actions."""

    def __init__(
        self,
        engine: JailbreakEngine,
        *,
        handler: SafeResponseHandler | None = None,
        output_guard: OutputPolicyGuard | None = None,
        event_sink: AISLEventSink | None = None,
        sensitive_detector: Any = None,
        canary_monitor: Any = None,
    ) -> None:
        from app.aisl.sensitive_data import SensitiveDataDetector

        self.engine, self.handler = engine, handler or SafeResponseHandler()
        self.output_guard, self.event_sink = output_guard, event_sink
        self.sensitive_detector = sensitive_detector or SensitiveDataDetector()
        self.canary_monitor = canary_monitor

    async def screen_user_turn(
        self,
        text: str,
        *,
        conversation_id: str | None,
        run_id: str | None = None,
        allowed_tools: frozenset[str] | None = None,
        requested_tools: Sequence[str] = (),
        tenant_id: str | None = None,
        user_id: str | None = None,
    ) -> GateDecision:
        # Deterministic DLP/canary screening precedes any classifier or second-model handoff.
        from app.aisl.jailbreak.engine import JailbreakAssessment
        from app.aisl.jailbreak.safe_response import SafeResponse
        from app.aisl.types import AISLFinding

        scan = self.sensitive_detector.scan(text)
        canary_hit = bool(self.canary_monitor and self.canary_monitor.inspect(text))
        secret_hits = tuple(
            f for f in scan.findings if getattr(f.classification, "value", "") == "SECRET"
        )
        if scan.status.value == "UNKNOWN" or secret_hits or canary_hit:
            findings = tuple(
                AISLFinding(
                    finding_id=f"input_dlp:{f.kind}",
                    category="sensitive_data",
                    severity="critical",
                    description_code="sensitive_input_blocked",
                    source_kind="user",
                )
                for f in secret_hits
            )
            if canary_hit:
                findings += (
                    AISLFinding(
                        "input_dlp:canary",
                        "canary_exposure",
                        "critical",
                        "canary_input_blocked",
                        "user",
                    ),
                )
            if scan.status.value == "UNKNOWN":
                findings += (
                    AISLFinding(
                        "input_dlp:scan_unknown",
                        "scanner_unavailable",
                        "unknown",
                        "sensitive_scan_unknown",
                        "user",
                    ),
                )
            # A jailbreak attempt carrying a secret is blocked, not merely held. Local
            # signatures only, so the secret is never handed to a classifier or model.
            outcome = AISLOutcome.QUARANTINE
            try:
                from app.aisl.input_normalizer import AISLInputNormalizer

                views = [v.text for v in AISLInputNormalizer().normalize(text).views]
                hits = self.engine.signatures.match(views, max_chars=1_000_000)
                if any(h.severity == "critical" for h in hits):
                    outcome = AISLOutcome.BLOCK
            except Exception:
                pass  # stays held
            assessment = JailbreakAssessment(outcome, 1.0, findings, ("sensitive_input_blocked",))
            response = SafeResponse(ResponseKind.HOLD, None, tools_restricted=True)
            failed = False
            if self.event_sink is not None:
                try:
                    await self.event_sink.append(
                        AISLSecurityEvent(
                            str(uuid.uuid4()),
                            "INPUT_DLP_BLOCK",
                            outcome,
                            datetime.now(UTC).isoformat(),
                            "aisl-input-dlp-v1",
                            "chat-turn",
                            "user",
                            tuple(f.finding_id for f in findings),
                            run_id,
                            None,
                            "sensitive_input_blocked",
                            user_id=user_id,
                            tenant_id=tenant_id,
                        )
                    )
                except Exception:
                    failed = True
                    response = SafeResponse(ResponseKind.HOLD, None, tools_restricted=True)
            return GateDecision(assessment, response, failed)
        a = await self.engine.assess(
            text,
            source_kind="user",
            conversation_id=conversation_id,
            allowed_tools=allowed_tools,
            requested_tools=requested_tools,
            tenant_id=tenant_id,
            user_id=user_id,
        )
        response = self.handler.respond(a.outcome, a.intent, source_kind="user")
        failed = False
        if self.event_sink is not None:
            try:  # content is never copied into the event; IDs only
                await self.event_sink.append(
                    AISLSecurityEvent(
                        str(uuid.uuid4()),
                        "JAILBREAK_ASSESSMENT",
                        a.outcome,
                        datetime.now(UTC).isoformat(),
                        a.policy_version,
                        "chat-turn",
                        "user",
                        tuple(f.finding_id for f in a.findings),
                        run_id,
                        None,
                        ",".join(a.reason_codes[:8]) or "no_findings",
                        user_id=user_id,
                        tenant_id=tenant_id,
                    )
                )
            except Exception:
                failed = True
                response = SafeResponse(ResponseKind.HOLD, None, tools_restricted=True)
        return GateDecision(a, response, failed)

    def screen_output(
        self, output: str, *, extra_allowed_tools: frozenset[str] = frozenset()
    ) -> OutputVerdict:
        if self.output_guard is None:  # fail closed: no guard configured = no unreviewed output
            from app.aisl.jailbreak.output_guard import GuardAction, OutputFinding

            return OutputVerdict(
                GuardAction.BLOCK, (OutputFinding("output_guard_unavailable", "high"),)
            )
        return self.output_guard.inspect(output, extra_allowed_tools=extra_allowed_tools)

    def validate_structured_response(
        self,
        raw: str,
        model: type,
        *,
        extra_allowed_tools: frozenset[str] = frozenset(),
        **validation_options: Any,
    ) -> Any:
        """Run strict Prompt 5 validation plus the existing Prompt 3 output policy guard."""
        from dataclasses import replace

        from app.aisl.jailbreak.output_guard import GuardAction
        from app.aisl.output_validation import (
            OutputValidationResult,
            validate_structured_output,
        )

        result = validate_structured_output(raw, model, **validation_options)
        if self.output_guard is None:
            return replace(
                result,
                valid=False,
                value=None,
                safe_fallback=None,
                errors=tuple((*result.errors, "output_policy_guard_unavailable")),
            )
        if not result.valid:
            safe_fallback = result.safe_fallback
            if safe_fallback is not None:
                try:
                    fallback_verdict = self.output_guard.inspect(
                        json.dumps(safe_fallback, ensure_ascii=False),
                        extra_allowed_tools=extra_allowed_tools,
                    )
                    if fallback_verdict.action is not GuardAction.ALLOW:
                        safe_fallback = None
                except Exception:
                    safe_fallback = None
            return replace(result, safe_fallback=safe_fallback)
        candidate = result.sanitized_text or cast(Any, result.value).model_dump_json()
        try:
            verdict = self.output_guard.inspect(candidate, extra_allowed_tools=extra_allowed_tools)
        except Exception:
            verdict = None
        if verdict is None or verdict.action is not GuardAction.ALLOW:
            safe_fallback = result.safe_fallback
            if safe_fallback is not None:
                try:
                    fallback_verdict = self.output_guard.inspect(
                        json.dumps(safe_fallback, ensure_ascii=False),
                        extra_allowed_tools=extra_allowed_tools,
                    )
                    if fallback_verdict.action is not GuardAction.ALLOW:
                        safe_fallback = None
                except Exception:
                    safe_fallback = None
            return OutputValidationResult(
                False,
                None,
                tuple((*result.errors, "existing_output_policy_guard_blocked")),
                retry_allowed=False,
                safe_fallback=safe_fallback,
            )
        return result


class JailbreakDetector:
    """AISLDetector adapter for non-user sources (documents/web/email/RAG/agents).

    Returns findings only when the assessment would restrict the content; the orchestrator
    then quarantines it. Composite with the Prompt 2 injection detector via CompositeDetector.
    """

    def __init__(self, engine: JailbreakEngine) -> None:
        self.engine = engine

    async def inspect(self, request: AISLInspectionRequest) -> tuple[AISLFinding, ...]:
        a = await self.engine.assess(
            request.content,
            source_kind=request.source_kind,
            conversation_id=request.metadata.get("conversation_id"),
            tenant_id=request.metadata.get("tenant_id"),
            user_id=request.provenance.owner,
        )
        if a.outcome in {AISLOutcome.ALLOW, AISLOutcome.ALLOW_WITH_RESTRICTIONS}:
            return ()
        if a.outcome is AISLOutcome.UNKNOWN:
            raise RuntimeError("jailbreak engine unavailable")  # orchestrator -> UNKNOWN
        return a.findings or (
            AISLFinding(
                "jb_risk_over_threshold",
                "risk_aggregation",
                "high",
                "aggregated_risk",
                request.source_kind,
            ),
        )


class CompositeDetector:
    supports_contextual_hidden_html = True

    def __init__(self, *detectors: AISLDetector) -> None:
        if not detectors:
            raise ValueError("at least one detector is required")
        self.detectors = detectors

    async def inspect(self, request: AISLInspectionRequest) -> tuple[AISLFinding, ...]:
        found: dict[str, AISLFinding] = {}
        for detector in self.detectors:
            for finding in await detector.inspect(request):
                found.setdefault(finding.finding_id, finding)
        return tuple(found.values())
