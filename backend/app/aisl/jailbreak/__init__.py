"""AISL jailbreak detection & prevention public API.

Compatibility helpers are exported under their historical stable names. The newer
engine-backed detector is available as ``JailbreakEngineDetector`` to avoid ambiguity.
"""

from app.aisl.jailbreak.aggregation import RiskAggregationEngine
from app.aisl.jailbreak.engine import (
    AISLChatGate,
    CompositeDetector,
    GateDecision,
    JailbreakEngine,
)
from app.aisl.jailbreak.engine import (
    JailbreakAssessment as EngineJailbreakAssessment,
)
from app.aisl.jailbreak.engine import (
    JailbreakDetector as JailbreakEngineDetector,
)
from app.aisl.jailbreak.feedback import FeedbackPipeline, InMemorySignatureRepository
from app.aisl.jailbreak.intent import HarmfulIntentClassifier, IntentLabel
from app.aisl.jailbreak.multiturn import MultiTurnAssessment
from app.aisl.jailbreak.output_guard import GuardAction, OutputPolicyGuard, new_canary
from app.aisl.jailbreak.safe_response import ResponseKind, SafeResponseHandler
from app.aisl.jailbreak.semantic import SemanticSimilarityDetector
from app.aisl.jailbreak.signatures import SignatureDatabase
from app.aisl.jailbreak_compat import (
    SIGNATURE_VERSION,
    InstructionAuthority,
    IsolatedContext,
    JailbreakAssessment,
    JailbreakDetector,
    MultiTurnRiskTracker,
    RiskLevel,
    SignatureFeedback,
    SourceKind,
    aggregate_risk,
    build_isolated_context,
    enforce_second_model_result,
    guard_output,
    safe_response,
    second_model_required,
    signature_records,
)

__all__ = [
    "AISLChatGate",
    "CompositeDetector",
    "EngineJailbreakAssessment",
    "FeedbackPipeline",
    "GateDecision",
    "GuardAction",
    "HarmfulIntentClassifier",
    "InMemorySignatureRepository",
    "InstructionAuthority",
    "IntentLabel",
    "IsolatedContext",
    "JailbreakAssessment",
    "JailbreakDetector",
    "JailbreakEngine",
    "JailbreakEngineDetector",
    "MultiTurnAssessment",
    "MultiTurnRiskTracker",
    "OutputPolicyGuard",
    "ResponseKind",
    "RiskAggregationEngine",
    "RiskLevel",
    "SafeResponseHandler",
    "SemanticSimilarityDetector",
    "SIGNATURE_VERSION",
    "SignatureDatabase",
    "SignatureFeedback",
    "SourceKind",
    "aggregate_risk",
    "build_isolated_context",
    "enforce_second_model_result",
    "guard_output",
    "new_canary",
    "safe_response",
    "second_model_required",
    "signature_records",
]
