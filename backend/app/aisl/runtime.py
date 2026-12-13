"""Application composition root for the Prompt 2 AISL ingress pipeline."""

from __future__ import annotations

from typing import Any

from app.aisl.ingress import AISLIngress
from app.aisl.jailbreak import AISLChatGate
from app.aisl.sensitive_data import configured_canary_monitor
from app.aisl.service import (
    build_chat_gate,
    build_jailbreak_orchestrator,
    build_prompt_injection_orchestrator,
)


def build_aisl_ingress(*, jailbreak_aware: bool = False) -> AISLIngress:
    """Build deterministic AISL with no selected ML model and fail-closed fallback.

    `jailbreak_aware=True` adds the Prompt 3 jailbreak engine for external content sources.
    The default stays the Prompt 2 detector because AASF action-parameter scanning uses it.
    """
    canary_monitor = configured_canary_monitor()
    if jailbreak_aware:
        return AISLIngress(build_jailbreak_orchestrator(canary_monitor=canary_monitor))
    return AISLIngress(
        build_prompt_injection_orchestrator(classifier_enabled=False, canary_monitor=canary_monitor)
    )


def build_aisl_gate() -> AISLChatGate:
    """Prompt 3 chat gate with Prompt 4 input/output DLP and canary monitoring."""
    return build_chat_gate(canary_monitor=configured_canary_monitor())


def build_aisl_malicious_content_security(
    *,
    url_scanner: Any = None,
    file_scanner: Any = None,
    payload_scanner: Any = None,
    quarantine: Any = None,
) -> Any:
    """Prompt 7 Component 8; external reputation, AV and private storage are injected."""
    from app.aisl.service import build_malicious_content_security

    return build_malicious_content_security(
        url_scanner=url_scanner,
        file_scanner=file_scanner,
        payload_scanner=payload_scanner,
        quarantine=quarantine,
    )


def build_agent_message_guard(
    *,
    identities: Any,
    replay_store: Any = None,
    capability_verifier: Any = None,
    injection_scanner: Any = None,
    require_mtls: bool = True,
    require_aasf: bool = True,
) -> Any:
    """Prompt 9 Component 11; production must inject mTLS identity, AASF verifier and shared replay store."""  # noqa: E501
    from app.aisl.agent_security import AgentMessageGuard

    return AgentMessageGuard(
        identities,
        replay_store=replay_store,
        capability_verifier=capability_verifier,
        injection_scanner=injection_scanner,
        require_mtls=require_mtls,
        require_aasf=require_aasf,
    )


def build_model_abuse_guard(*, limits: Any = None, store: Any = None) -> Any:
    """Prompt 9 Component 12; inject RedisUsageStore or another shared atomic UsageStore in production."""  # noqa: E501
    from app.aisl.model_abuse import ModelAbuseGuard

    return ModelAbuseGuard(limits=limits, store=store)


def build_ai_execution_isolation(
    *, approval_provider: Any = None, session: Any = None, signing_key: Any = None
) -> Any:
    """Prompt 10 Component 13; bind the request-scoped existing AASF approval store.

    Call with either an existing approval_provider or the request-scoped AsyncSession.
    No authorization engine is created here; AIExecutionIsolation calls the existing AASF PDP.
    """
    import os

    from app.aisl.execution_isolation import (
        AIExecutionIsolation,
        DockerEphemeralSandbox,
        UnixSocketSecurityTelemetry,
        execution_policy_from_env,
    )

    if approval_provider is not None and session is not None:
        raise ValueError("provide approval_provider or session, not both")
    if approval_provider is None:
        if session is None:
            raise ValueError("request-scoped AASF session or approval_provider is required")
        from app.aasf.approval_store import DatabaseApprovalProvider

        approval_provider = DatabaseApprovalProvider(
            session, signing_key if signing_key is not None else os.getenv("APPROVAL_SIGNING_KEY")
        )
    policy = execution_policy_from_env()
    telemetry = None
    if policy.enabled:
        telemetry = UnixSocketSecurityTelemetry(
            os.getenv("AISL_EXECUTION_TELEMETRY_SOCKET", ""),
            os.getenv("AISL_EXECUTION_TELEMETRY_HMAC_KEY", ""),
        )
    sandbox = DockerEphemeralSandbox(policy, telemetry=telemetry) if policy.enabled else None
    return AIExecutionIsolation(policy=policy, sandbox=sandbox, approval_provider=approval_provider)
