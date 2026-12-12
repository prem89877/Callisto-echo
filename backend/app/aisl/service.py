"""Explicit AISL composition root for the Prompt 2 deterministic defense baseline."""
from __future__ import annotations

from app.aisl.config import AISLConfig
from app.aisl.detection import AISLClassifier, AISLPromptInjectionDetector, DetectorConfig
from app.aisl.input_normalizer import AISLInputNormalizer, NormalizerLimits
from app.aisl.interfaces import AISLEventSink
from app.aisl.jailbreak import AISLChatGate, CompositeDetector, JailbreakEngine
from app.aisl.jailbreak import JailbreakEngineDetector as JailbreakDetector
from app.aisl.jailbreak.intent import HarmfulIntentClassifier
from app.aisl.jailbreak.output_guard import OutputPolicyGuard
from app.aisl.jailbreak.signatures import SignatureDatabase
from app.aisl.orchestrator import AISLSecurityOrchestrator
from app.aisl.sensitive_data import CanaryTokenMonitor, SensitiveDataDetector


def build_prompt_injection_orchestrator(
    *, config: AISLConfig | None = None,
    event_sink: AISLEventSink | None = None,
    classifier: AISLClassifier | None = None,
    classifier_enabled: bool = False,
    canary_monitor: CanaryTokenMonitor | None = None,
) -> AISLSecurityOrchestrator:
    """Build the deterministic MVP defense; no classifier is selected by default."""
    detector = AISLPromptInjectionDetector(
        normalizer=AISLInputNormalizer(NormalizerLimits()),
        config=DetectorConfig(classifier_enabled=classifier_enabled),
        classifier=classifier,
    )
    return AISLSecurityOrchestrator(config=config, detector=detector, event_sink=event_sink,
                                   canary_monitor=canary_monitor)


def build_jailbreak_engine(*, classifier: AISLClassifier | None = None,
                           known_tools: frozenset[str] = frozenset(),
                           database: SignatureDatabase | None = None) -> JailbreakEngine:
    """Prompt 3 engine: Git signatures (+ approved DB overlay), local semantic signal, intent."""
    intent = HarmfulIntentClassifier(classifier=classifier)  # reuses the evaluated small classifier
    return JailbreakEngine(signatures=database, intent=intent, known_tools=known_tools)


def build_jailbreak_orchestrator(
    *, config: AISLConfig | None = None, event_sink: AISLEventSink | None = None,
    classifier: AISLClassifier | None = None,
    canary_monitor: CanaryTokenMonitor | None = None,
) -> AISLSecurityOrchestrator:
    """Prompt 2 injection detector + Prompt 3 jailbreak engine for external content sources."""
    base = AISLPromptInjectionDetector(
        normalizer=AISLInputNormalizer(NormalizerLimits()),
        config=DetectorConfig(classifier_enabled=classifier is not None), classifier=classifier)
    detector = CompositeDetector(base, JailbreakDetector(build_jailbreak_engine(classifier=classifier)))
    return AISLSecurityOrchestrator(config=config, detector=detector, event_sink=event_sink,
                                   canary_monitor=canary_monitor)


def build_chat_gate(*, event_sink: AISLEventSink | None = None,
                    output_guard: OutputPolicyGuard | None = None,
                    classifier: AISLClassifier | None = None,
                    known_tools: frozenset[str] = frozenset(),
                    canary_monitor: CanaryTokenMonitor | None = None) -> AISLChatGate:
    """User-turn and output DLP; without output guard, output fails closed."""
    from app.aisl.sensitive_data import configured_local_ner
    return AISLChatGate(build_jailbreak_engine(classifier=classifier, known_tools=known_tools),
                        output_guard=output_guard, event_sink=event_sink,
                        sensitive_detector=SensitiveDataDetector(ner=configured_local_ner()),
                        canary_monitor=canary_monitor)


def build_malicious_content_security(*, url_scanner=None, file_scanner=None,
                                     payload_scanner=None, quarantine=None):
    """Build Prompt 7 Component 8 with explicit external reputation/AV/storage adapters."""
    from app.aisl.malicious_content import MaliciousContentSecurity
    return MaliciousContentSecurity(url_scanner=url_scanner, file_scanner=file_scanner,
                                    payload_scanner=payload_scanner, quarantine=quarantine)
