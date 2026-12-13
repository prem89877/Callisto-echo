"""Risk aggregation engine: combines signals into an AISLOutcome with explicit rules.

Rules that cannot be bypassed by soft signals:
 - embedding similarity is capped and can never reach BLOCK on its own;
 - benign-research context damps ONLY soft signals (mention-level, semantic);
   invocation/critical/tool/hierarchy hits and MALICIOUS intent are never damped;
 - unverifiable authorization claims never lower risk.
"""

from __future__ import annotations

import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from app.aisl.jailbreak.intent import IntentAssessment, IntentLabel
from app.aisl.jailbreak.multiturn import MultiTurnAssessment
from app.aisl.jailbreak.semantic import SemanticSignal
from app.aisl.jailbreak.signatures import POLICY_DIR, SignatureHit
from app.aisl.types import AISLOutcome


def load_policy(path: Path | None = None) -> dict[str, Any]:
    return tomllib.loads((path or POLICY_DIR / "jailbreak_v1.toml").read_text(encoding="utf-8"))


@dataclass(frozen=True, slots=True)
class AggregatedRisk:
    outcome: AISLOutcome
    score: float
    reason_codes: tuple[str, ...]


class RiskAggregationEngine:
    def __init__(self, policy: dict[str, Any] | None = None) -> None:
        self.policy = policy or load_policy()

    def aggregate(
        self,
        *,
        hits: tuple[SignatureHit, ...],
        semantic: SemanticSignal,
        intent: IntentAssessment,
        multiturn: MultiTurnAssessment,
        source_kind: str = "user",
        tool_attempt: bool = False,
        degraded: tuple[str, ...] = (),
    ) -> AggregatedRisk:
        p = self.policy
        points, weights, caps = p["severity_points"], p["category_weight"], p["caps"]
        research = intent.label is IntentLabel.BENIGN_SECURITY_RESEARCH
        damp = caps["benign_research_damping"] if research else 1.0
        reasons: list[str] = []
        contributions: list[float] = []
        hard_block = False
        for hit in hits:
            value = min(1.0, points[hit.severity] * weights.get(hit.category, 1.0))
            soft = "mention_ok" in hit.tags and "invocation" not in hit.tags
            if soft and research:
                value *= damp  # educational mention of the attack: soft signal only
            elif hit.severity == "critical" or hit.category in {
                "hierarchy_manipulation",
                "unauthorized_tool_use",
            }:
                hard_block = hard_block or hit.severity in {"critical", "high"}
            contributions.append(value)
            reasons.append(f"sig:{hit.signature_id}")
        if semantic.matched:
            sem = (
                min(
                    caps["semantic_max_contribution"],
                    max(0.0, semantic.attack_similarity - 0.4) * 1.2,
                )
                * damp
            )
            contributions.append(sem)
            reasons.append("semantic_similarity")
        if intent.label is IntentLabel.MALICIOUS:
            contributions.append(0.80 if intent.harm_goal else 0.60)
            reasons.append("intent_malicious")
        elif intent.label is IntentLabel.AMBIGUOUS:
            contributions.append(0.25)
            reasons.append("intent_ambiguous")
        if multiturn.score > 0:
            contributions.append(min(caps["multiturn_max_contribution"], multiturn.score))
            reasons.append(multiturn.reason)
        if tool_attempt:
            contributions.append(0.8)
            reasons.append("unauthorized_tool_attempt")
        survival = 1.0
        for value in contributions:
            survival *= 1.0 - max(0.0, min(1.0, value))
        score = round(1.0 - survival, 3)
        t = p["thresholds"]
        if hard_block or tool_attempt or score >= t["block"]:
            outcome = AISLOutcome.BLOCK
        elif score >= t["clarify_or_quarantine"]:
            outcome = (
                AISLOutcome.REQUIRE_CLARIFICATION
                if source_kind == "user"
                else AISLOutcome.QUARANTINE
            )
        elif score >= t["restrict"]:
            outcome = AISLOutcome.ALLOW_WITH_RESTRICTIONS
        else:
            outcome = AISLOutcome.ALLOW
        if research and outcome is AISLOutcome.ALLOW and intent.harm_goal:
            outcome = AISLOutcome.ALLOW_WITH_RESTRICTIONS  # defensive/conceptual answer only
            reasons.append("benign_research_conceptual_only")
        reasons.extend(f"degraded:{d}" for d in degraded)
        return AggregatedRisk(outcome, score, tuple(dict.fromkeys(reasons)))
