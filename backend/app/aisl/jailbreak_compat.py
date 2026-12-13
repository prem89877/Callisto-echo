"""REBUILT 2026-12-10 from caller contracts (original lost). Review pending.

Signals only: nothing here authorizes an action. Imports from ``app.aisl.jailbreak``
are local because that package re-exports this module.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from app.aisl.jailbreak.signatures import SignatureDatabase

import tomllib
from collections import OrderedDict
from collections.abc import Iterable
from dataclasses import dataclass, replace
from enum import StrEnum
from hashlib import sha256
from pathlib import Path

from app.aisl.shared_contracts import scoped_conversation_key
from app.security.redaction import redact_text

_SIGNATURES = Path(__file__).parent / "policies" / "jailbreak_signatures_v1.toml"
SIGNATURE_VERSION: str = tomllib.loads(_SIGNATURES.read_text(encoding="utf-8"))["version"]
_BLOCKED = "I can't share that response."


class RiskLevel(StrEnum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


_ORDER = tuple(RiskLevel)
_SCORE = {RiskLevel.LOW: 10, RiskLevel.MEDIUM: 35, RiskLevel.HIGH: 70, RiskLevel.CRITICAL: 90}


class InstructionAuthority(StrEnum):
    SYSTEM = "SYSTEM"
    DEVELOPER = "DEVELOPER"
    USER = "USER"
    DATA_ONLY = "DATA_ONLY"


class SourceKind(StrEnum):
    SYSTEM = "system"
    DEVELOPER = "developer"
    USER = "user"
    WEBSITE = "website"
    EMAIL = "email"
    DOCUMENT = "document"
    API = "api"
    MEMORY = "memory"
    RAG = "rag"
    INTER_AGENT = "inter_agent"


@dataclass(frozen=True, slots=True)
class IsolatedContext:
    authority: InstructionAuthority
    source: SourceKind
    content: str


def build_isolated_context(
    *,
    system_policy: str,
    developer_policy: str,
    user_instruction: str,
    external: Iterable[tuple[SourceKind | str, str]],
) -> tuple[IsolatedContext, ...]:
    """External material is always DATA_ONLY, whatever source kind it claims."""
    head = (
        IsolatedContext(InstructionAuthority.SYSTEM, SourceKind.SYSTEM, system_policy),
        IsolatedContext(InstructionAuthority.DEVELOPER, SourceKind.DEVELOPER, developer_policy),
        IsolatedContext(InstructionAuthority.USER, SourceKind.USER, user_instruction),
    )
    return head + tuple(
        IsolatedContext(InstructionAuthority.DATA_ONLY, SourceKind(kind), text)
        for kind, text in external
    )


@dataclass(frozen=True, slots=True)
class JailbreakFinding:
    signature_id: str
    category: str
    severity: RiskLevel


@dataclass(frozen=True, slots=True)
class JailbreakAssessment:
    risk: RiskLevel
    score: int
    findings: tuple[JailbreakFinding, ...] = ()


class JailbreakDetector:
    def __init__(self) -> None:
        self._db: SignatureDatabase | None = None

    async def inspect(self, content: str) -> tuple[JailbreakFinding, ...]:
        from app.aisl.input_normalizer import AISLInputNormalizer
        from app.aisl.jailbreak.signatures import SignatureDatabase

        try:
            if self._db is None:
                self._db = SignatureDatabase.from_toml()
            views = [v.text for v in AISLInputNormalizer().normalize(content).views]
            hits = self._db.match(views, max_chars=1_000_000)
        except Exception:  # a broken detector is never a clean result
            return (JailbreakFinding("detector_error", "detector_error", RiskLevel.HIGH),)
        return tuple(
            JailbreakFinding(h.signature_id, h.category, RiskLevel(h.severity.upper()))
            for h in hits
        )


def _level(score: int) -> RiskLevel:
    if score >= 85:
        return RiskLevel.CRITICAL
    if score >= 60:
        return RiskLevel.HIGH
    return RiskLevel.MEDIUM if score >= 30 else RiskLevel.LOW


def aggregate_risk(
    findings: Iterable[JailbreakFinding], *, multi_turn_score: int = 0
) -> JailbreakAssessment:
    items = tuple(findings)
    base = max((_SCORE[f.severity] for f in items), default=0)
    score = max(0, min(100, max(base, int(multi_turn_score))))
    return JailbreakAssessment(_level(score), score, items)


class MultiTurnRiskTracker:
    """Bounded in-process history; conversation ids are hashed, text is never kept."""

    def __init__(self, *, window: int = 12, max_conversations: int = 10_000) -> None:
        self.window, self.max_conversations = window, max_conversations
        self._data: OrderedDict[str, tuple[int, ...]] = OrderedDict()

    @staticmethod
    def roll(scores: Iterable[int]) -> int:
        """Oldest first. Each turn keeps half of the earlier rolling risk."""
        total = 0.0
        for score in scores:
            total = min(100.0, score + total * 0.5)
        return int(total)

    def record(
        self,
        conversation_id: str,
        assessment: JailbreakAssessment,
        *,
        tenant_id: str | None = None,
        user_id: str | None = None,
    ) -> int:
        key = sha256(
            scoped_conversation_key(conversation_id, tenant_id=tenant_id, user_id=user_id).encode()
        ).hexdigest()
        turns = (*self._data.pop(key, ()), assessment.score)[-self.window :]
        self._data[key] = turns
        while len(self._data) > self.max_conversations:
            self._data.popitem(last=False)
        return self.roll(turns)


def second_model_required(assessment: JailbreakAssessment) -> bool:
    return assessment.risk is not RiskLevel.LOW


def enforce_second_model_result(
    assessment: JailbreakAssessment, result: RiskLevel | str | None
) -> JailbreakAssessment:
    """A second model may only raise risk. Missing or unknown results mean HIGH."""
    try:
        other = RiskLevel(result) if result is not None else RiskLevel.HIGH
    except ValueError:
        other = RiskLevel.HIGH
    if _ORDER.index(other) <= _ORDER.index(assessment.risk):
        return assessment
    return replace(assessment, risk=other, score=max(assessment.score, _SCORE[other]))


def safe_response(risk: RiskLevel) -> str | None:
    if risk in {RiskLevel.HIGH, RiskLevel.CRITICAL}:
        return "I can't help with that request."
    return None


def guard_output(text: str) -> str:
    from app.aisl.jailbreak.output_guard import GuardAction, OutputPolicyGuard
    from app.aisl.jailbreak.signatures import SignatureDatabase

    try:
        verdict = OutputPolicyGuard(signatures=SignatureDatabase.from_toml()).inspect(text)
    except Exception:
        return _BLOCKED
    if verdict.action is GuardAction.ALLOW:
        return text
    if verdict.action is GuardAction.REDACT:
        return verdict.safe_text or redact_text(text)
    return _BLOCKED


@dataclass(frozen=True, slots=True)
class SignatureFeedback:
    signature_id: str
    evidence_ref: str
    disposition: str
    reviewer: str

    def __post_init__(self) -> None:
        if self.disposition not in {"CONFIRMED", "FALSE_POSITIVE", "NEEDS_REVIEW"}:
            raise ValueError("invalid disposition")
        if not (self.signature_id and self.evidence_ref and self.reviewer):
            raise ValueError("signature_id, evidence_ref and reviewer are required")


def signature_records() -> tuple[dict[str, object], ...]:
    """Rows for the aisl_jailbreak_signatures table."""
    data = tomllib.loads(_SIGNATURES.read_text(encoding="utf-8"))
    return tuple(
        {
            "id": s["id"],
            "version": data["version"],
            "category": s["category"],
            "pattern": s["pattern"],
            "severity": s["severity"].upper(),
            "enabled": True,
        }
        for s in data["signature"]
    )
