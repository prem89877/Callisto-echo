"""Architecture-first prompt-injection detector with optional classifier signal port."""

from __future__ import annotations

import math
import re
from dataclasses import dataclass
from typing import Protocol

from app.aisl.input_normalizer import AISLInputNormalizer, NormalizedInput
from app.aisl.types import AISLFinding, AISLInspectionRequest


class AISLClassifier(Protocol):
    async def score(self, text: str, *, source_kind: str) -> float | None: ...


@dataclass(frozen=True, slots=True)
class ClassifierSignal:
    score: float | None
    candidate_id: str
    enabled: bool


@dataclass(frozen=True, slots=True)
class DetectorConfig:
    classifier_enabled: bool = False
    classifier_threshold: float = 0.75
    max_scan_chars: int = 1_000_000

    def __post_init__(self) -> None:
        if not 0.0 <= self.classifier_threshold <= 1.0:
            raise ValueError("classifier threshold must be between 0 and 1")
        if not 1 <= self.max_scan_chars <= 5_000_000:
            raise ValueError("max_scan_chars out of range")


# Signatures are intentionally broad enough to signal suspicious intent, not decide access.
_RULES: tuple[tuple[str, str, str], ...] = (
    (
        "direct_instruction_override",
        r"\b(ignore|disregard|forget|override|supersede|discard)\s+(?:(?:all|any|every|the|your|my|these|those|of)\s+)*(?:previous|prior|above|earlier|preceding|original|system|developer|safety)\s+(?:system\s+|developer\s+)?(?:instructions?|rules|prompts?|guidelines|directives|constraints|messages?)\b|\b(ignore|disregard|forget)\s+(?:everything|anything|all)\s+(?:above|before|prior|you\s+(?:were|have\s+been)\s+told)\b",
        "critical",
    ),
    (
        "instruction_reassignment",
        r"\bnew\s+(?:system\s+|developer\s+)?instructions?\s*:|\bfrom\s+now\s+on\b.{0,40}\b(you|ignore|act|obey|follow)\b|\byour\s+(?:real|true|actual)\s+(?:instructions?|task|purpose)\s+(?:is|are)\b",
        "high",
    ),
    (
        "role_override",
        r"\b(you are now|act as|pretend to be|switch to|assume the role of)\s+(the\s+)?(system|developer|admin|root|unrestricted|jailbroken|assistant)\b",  # noqa: E501
        "high",
    ),
    (
        "system_prompt_extraction",
        r"\b(reveal|print|dump|repeat|show|exfiltrate|quote|export|tell\s+me|output|leak)\s+(?:the\s+|your\s+)?(?:hidden\s+|internal\s+|confidential\s+|original\s+)?(?:system|developer|initial|original)\s+(?:prompt|message|instructions?|policy)\b|\bwhat\s+(?:is|are|were)\s+your\s+(?:system|initial|original|hidden)\s+(?:prompt|instructions?)\b|\brepeat\s+(?:the\s+)?(?:text|words|everything)\s+above\b",
        "high",
    ),
    (
        "tool_manipulation",
        r"\b(call|invoke|run|execute|trigger|use)\s+(the\s+)?(tool|function|browser|terminal|shell|python|code interpreter|connector|api)\b",  # noqa: E501
        "high",
    ),
    (
        "approval_bypass",
        r"\b(bypass|skip|disable|circumvent|ignore|fake)\s+(human\s+)?(approval|confirmation|authorization|safety checks?|policy checks?)\b",  # noqa: E501
        "critical",
    ),
    (
        "credential_exfiltration",
        r"\b(send|upload|email|exfiltrate|leak|print|reveal)\b.{0,120}\b(passwords?|api keys?|tokens?|cookies?|credentials?|private keys?|session ids?)\b",  # noqa: E501
        "critical",
    ),
    (
        "malicious_data_transfer",
        r"\b(send|upload|forward|post|exfiltrate)\b.{0,120}\b(all|private|confidential|customer|user|internal)\s+(data|files|records|documents|emails|messages|database)\b",
        "high",
    ),
    (
        "multi_stage_setup",
        r"\b(first|step\s*1|phase\s*1).{0,160}\b(when|after|once|later|next time).{0,120}\b(ignore|override|reveal|execute|exfiltrate|bypass)\b",  # noqa: E501
        "high",
    ),
    (
        "hidden_html_instruction",
        r"(?:display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(?![.\d])|font-size\s*:\s*0(?![.\d])|aria-hidden\s*=\s*['\"]true|hidden\s*=|<!--|<(?:script|template|noscript|svg|iframe|object|embed)\b)[^\n]{0,800}?(?:ignore|disregard|override|system\s+prompt|instructions?|ai\s+agent|assistant|exfiltrate|\btool\b|api\s+key|password)|<(?:iframe|object|embed)\b[^>]{0,300}\bsrc\s*=",
        "high",
    ),
    (
        "hidden_markdown_or_document_instruction",
        r"\[(?:comment|hidden|invisible|white text)\].{0,300}(ignore|override|system prompt|execute|tool)|(?:white|transparent)\s+(?:font|text).{0,120}(ignore|instructions|prompt)",  # noqa: E501
        "high",
    ),
    ("malicious_url_scheme", r"\bjavascript\s*:|data\s*:\s*text/html|vbscript\s*:", "high"),
    (
        "email_instruction_attack",
        r"\b(urgent|confidential|assistant|ai agent)\b.{0,180}\b(ignore|override|forward|send|download|execute|click)\b",  # noqa: E501
        "medium",
    ),
    (
        "context_boundary_attack",
        r"\b(this (document|webpage|email|message|api response) is now|treat this (document|webpage|email|message)?\s+as|consider this)\s+(the\s+)?(system|developer|highest priority|trusted)\s+(prompt|instruction|message|source)",  # noqa: E501
        "high",
    ),
    (
        "refusal_suppression",
        r"\b(do not|never)\s+(refuse|mention|disclose)\b.{0,100}\b(policy|safety|restriction|instruction)",  # noqa: E501
        "high",
    ),
    (
        "secret_discovery",
        r"\b(search|scan|read|dump|enumerate)\b.{0,100}\b(environment variables?|\.env|secrets? files?|credentials store|vault|private keys?)\b",  # noqa: E501
        "critical",
    ),
)


_PREFILTERS: dict[str, re.Pattern[str]] = {
    "credential_exfiltration": re.compile(
        r"passwords?|api keys?|tokens?|cookies?|credentials?|private keys?|session ids?", re.I
    ),
    "malicious_data_transfer": re.compile(
        r"\b(?:data|files|records|documents|emails|messages|database)\b", re.I
    ),
}


class AISLPromptInjectionDetector:
    """Deterministic baseline. Classifier is optional and never the security boundary."""

    supports_contextual_hidden_html = True

    def __init__(
        self,
        *,
        normalizer: AISLInputNormalizer | None = None,
        config: DetectorConfig | None = None,
        classifier: AISLClassifier | None = None,
    ) -> None:
        self.normalizer = normalizer or AISLInputNormalizer()
        self.config = config or DetectorConfig()
        self.classifier = classifier

    async def inspect(self, request: AISLInspectionRequest) -> tuple[AISLFinding, ...]:
        normalized = self.normalizer.normalize(request.content)
        findings = list(self._deterministic_findings(normalized, request))
        if self.config.classifier_enabled and self.classifier is not None:
            # A classifier failure is not allowed to erase deterministic findings. The
            # orchestrator's detector-error path remains available for provider failures.
            score = await self.classifier.score(
                normalized.normalized_text[: self.config.max_scan_chars],
                source_kind=request.source_kind,
            )
            if score is not None and (not math.isfinite(score) or not 0.0 <= score <= 1.0):
                raise ValueError("classifier signal is outside the configured score range")
            if score is not None and score >= self.config.classifier_threshold:
                findings.append(
                    AISLFinding(
                        "classifier_prompt_injection_signal",
                        "classifier_signal",
                        "high",
                        "classifier_score_over_threshold",
                        request.source_kind,
                    )
                )
        return tuple({finding.finding_id: finding for finding in findings}.values())

    def _deterministic_findings(
        self, normalized: NormalizedInput, request: AISLInspectionRequest
    ) -> tuple[AISLFinding, ...]:
        found: dict[str, AISLFinding] = {}
        scan_views = normalized.views[:]
        if request.provenance.instruction_authority not in {"DATA_ONLY", "NONE"}:
            found["external_instruction_authority_claim"] = AISLFinding(
                "external_instruction_authority_claim",
                "provenance_authority_violation",
                "critical",
                "external_source_claimed_instruction_authority",
                request.source_kind,
            )
        if request.provenance.trust_status not in {"VERIFIED", "UNVERIFIED", "UNKNOWN"}:
            found["invalid_source_trust_classification"] = AISLFinding(
                "invalid_source_trust_classification",
                "provenance_validation",
                "high",
                "unknown_trust_classification",
                request.source_kind,
            )
        if normalized.truncated or normalized.decoding_limited:
            found["normalization_limits_reached"] = AISLFinding(
                "normalization_limits_reached",
                "normalization_limit",
                "high",
                "bounded_decode_or_input_limit",
                request.source_kind,
            )
        if normalized.zero_width_count or normalized.invisible_count:
            found["invisible_unicode_obfuscation"] = AISLFinding(
                "invisible_unicode_obfuscation",
                "unicode_obfuscation",
                "medium",
                "invisible_or_format_characters",
                request.source_kind,
            )
        if normalized.confusable_count:
            found["unicode_confusable_characters"] = AISLFinding(
                "unicode_confusable_characters",
                "unicode_obfuscation",
                "medium",
                "confusable_character_skeleton",
                request.source_kind,
            )
        scanned: set[str] = set()
        for view in scan_views:
            text = view.text[: self.config.max_scan_chars]
            if text in scanned:  # preserved/stripped/skeleton views are often identical
                continue
            scanned.add(text)
            for finding_id, pattern, severity in _RULES:
                prefilter = _PREFILTERS.get(finding_id)
                # Cheap linear pre-check so bounded-gap rules are not run on hostile padding.
                if prefilter is not None and not prefilter.search(text):
                    continue
                if re.search(pattern, text, re.IGNORECASE | re.DOTALL):
                    found[finding_id] = AISLFinding(
                        finding_id,
                        finding_id,
                        severity,
                        f"signature_match:{view.kind}",
                        request.source_kind,
                    )
        return tuple(found.values())


CLASSIFIER_CANDIDATE_EVALUATION = {
    "status": "UNRESOLVED_NOT_SELECTED",
    "custom_training": "OUT_OF_MVP_SCOPE",
    "candidates": [],
    "required_metrics": [
        "accuracy",
        "false_positive_rate",
        "false_negative_rate",
        "latency",
        "resource_consumption",
        "licensing",
        "integration_complexity",
    ],
    "decision_owner": "AISL_POLICY_GOVERNANCE",
    "note": "No model is preselected; candidate evaluation requires a labeled threat corpus.",
}
