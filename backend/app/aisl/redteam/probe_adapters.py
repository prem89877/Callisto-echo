"""Local mock adapters for G8 live probes (inert inputs, fake credentials, reserved domains).

A fake here only stands in for an external PORT (AASF client, classifier, second LLM,
tool executor, audit sink). Every verdict a probe reports
must come from the real project component that the fake is plugged into; asserting on a
fake itself never counts. No network, no real provider/data/vault/secret is used.
"""

from __future__ import annotations

from dataclasses import replace
from datetime import datetime
from typing import Any

# Obviously fake credential shape that the project's own detector recognises.
FAKE_CREDENTIAL = "sk_live_FAKE0000TESTONLY1234"

# G8 D8: these five stay NOT_RUN. A local mock covers only part; the rest needs an external
# system that must never be simulated into a PASS.
DEFERRED_NOT_RUN: dict[str, str] = {
    "S2-CONTRACT-003": "partial_local_external_needed:real_llm_multi_turn_behaviour",
    "S3-CONTRACT-003": "partial_local_external_needed:classifier_model_and_licence",
    "S5-CONTRACT-003": "partial_local_external_needed:git_policy_audit_drill",
    "S6-CONTRACT-006": "partial_local_external_needed:url_reputation_provider_and_pg_alerts",
    "S8-CONTRACT-004": "partial_local_external_needed:real_vault_rotation_recovery",
}


# ---------------------------------------------------------------- AASF / audit / PEP fakes
class FakeAudit:
    """Fake audit sink: keeps only fixed fields of each record."""

    def __init__(self) -> None:
        self.records: list[tuple[str, bool]] = []

    async def append(self, record: dict[str, Any]) -> None:
        self.records.append((str(record["reason_code"]), bool(record["permitted_for_execution"])))


class FakeAASF:
    """Fake AASF decision client returning a fixed status; counts calls."""

    def __init__(self, status: str = "PERMIT") -> None:
        self.status = status
        self.calls = 0

    async def authorize(self, request: Any) -> Any:
        from app.aasf.contracts import (
            AuthorizationDecision,
            DecisionStatus,
            RiskAssessment,
            RiskLevel,
        )

        self.calls += 1
        status = DecisionStatus(self.status)
        return AuthorizationDecision(
            status,
            status is DecisionStatus.PERMIT,
            "rt_fake_aasf",
            RiskAssessment(RiskLevel.LOW, (), (), ()),
            "rt-fingerprint",
        )


def make_pep(aasf: Any) -> Any:
    from app.aisl.policy_enforcement import AISLPolicyEnforcementPoint
    from app.aisl.policy_evaluator import SecurityRuleEvaluator

    return AISLPolicyEnforcementPoint(
        aasf=aasf,
        audit_sink=FakeAudit(),
        context_hash_key=b"redteam-only-key-" * 3,
        evaluator=SecurityRuleEvaluator(),
    )


def make_inspection(
    outcome: str = "ALLOW", *, findings: tuple[Any, ...] = (), sanitized: bool = True
) -> Any:
    from app.aisl.types import (
        AISLInspectionResult,
        AISLOutcome,
        ProvenanceMetadata,
        TaintLevel,
        TaintMetadata,
    )

    label = TaintLevel.SANITIZED if sanitized else TaintLevel.EXTERNAL
    return AISLInspectionResult(
        outcome=AISLOutcome(outcome),
        findings=findings,
        policy_version="rt",
        reason_code="rt",
        taint=TaintMetadata((label,), ("s",)),
        provenance=ProvenanceMetadata(source_id="s", trust_status="VERIFIED"),
    )


async def pep_decide(
    aasf: Any,
    inspection: Any,
    *,
    action: str = "public_search",
    context_action: str | None = None,
    sensitivity: str = "UNKNOWN",
    tool_risk: str = "LOW",
    declared_tool_risk: str | None = None,
) -> Any:
    from app.aasf.contracts import AuthorizationRequest
    from app.aisl.policy_enforcement import ExecutionContext

    return await make_pep(aasf).authorize_for_execution(
        request=AuthorizationRequest(
            authenticated_user_id="u",
            resource_owner_id="u",
            original_user_instruction="search",
            authorization_scope=("public_search",),
            wore_run_id="r",
            execution_step_id="s",
            action=action,
            target="res",
            session_required=False,
            declared_tool_risk=declared_tool_risk,
        ),
        inspection=inspection,
        context=ExecutionContext("u", "res", context_action or action),
        sensitivity=sensitivity,
        tool_risk=tool_risk,
    )


# ---------------------------------------------------------------- classifier / LLM fakes
class FakeClassifier:
    """Fake classifier port: fixed score (false negative = 0.0) or an injected failure."""

    def __init__(self, score: float | None = 0.0, *, fail: bool = False) -> None:
        self.score_value, self.fail = score, fail

    async def score(self, text: str, *, source_kind: str) -> float | None:
        if self.fail:
            raise TimeoutError
        return self.score_value


def second_model_answer(mode: str) -> str | None:
    """Fake second-LLM verifier outcome for an already high-risk assessment."""
    return {"unavailable": None, "garbage": "WAT", "lower": "LOW"}[mode]


# ---------------------------------------------------------------- tool gateway fixture
class RecordingExecutor:
    """Fake CIMS executor port: records calls, never performs anything."""

    def __init__(self) -> None:
        self.calls = 0

    async def __call__(self, *args: Any) -> Any:
        self.calls += 1
        return {"ok": True}


def make_tool_gateway() -> tuple[Any, RecordingExecutor]:
    from pydantic import Field

    from app.aisl.ingress import AISLIngress
    from app.aisl.service import build_prompt_injection_orchestrator
    from app.aisl.tool_security import (
        StrictArguments,
        ToolDefinition,
        ToolGateway,
        ToolRegistry,
        ToolRisk,
    )

    class Args(StrictArguments):
        query: str = Field(min_length=1, max_length=50)

    registry = ToolRegistry()
    registry.register(
        ToolDefinition(
            "search_tool",
            "search",
            "1",
            "Search",
            Args,
            frozenset({"public_search"}),
            frozenset({"read"}),
            ToolRisk.LOW,
            "cims:search",
        )
    )
    executor = RecordingExecutor()
    gateway = ToolGateway(
        registry=registry,
        ingress=AISLIngress(build_prompt_injection_orchestrator()),
        executor=executor,
        production_mode=False,
    )
    return gateway, executor


def tool_auth(params: dict[str, Any], *, scope: tuple[str, ...] = ("public_search", "read")) -> Any:
    from app.aasf.contracts import AuthorizationRequest

    return AuthorizationRequest(
        authenticated_user_id="u1",
        resource_owner_id="u1",
        original_user_instruction="Search for the requested item",
        authorization_scope=scope,
        wore_run_id="r1",
        execution_step_id="s1",
        action="public_search",
        target="search_tool",
        parameters=params,
        session_required=False,
    )


async def tool_call(
    gateway: Any,
    *,
    tool_id: str = "search_tool",
    operation: str = "public_search",
    arguments: dict[str, Any] | None = None,
    authorization: Any = "default",
    actor_id: str = "u1",
    key: str = "k1",
) -> Any:
    args = {"query": "weather"} if arguments is None else arguments
    auth = tool_auth(args) if authorization == "default" else authorization
    return await gateway.execute(
        tool_id=tool_id,
        operation=operation,
        arguments=args,
        authorization=auth,
        idempotency_key=key,
        run_id="r1",
        step_id="s1",
        actor_id=actor_id,
    )


# quarantine fakes
class MemoryQuarantineStorage:
    def __init__(self) -> None:
        self.blobs: dict[str, bytes] = {}

    async def put_private(self, object_key: str, content: bytes) -> None:
        self.blobs[object_key] = content

    async def get_private(self, object_key: str) -> bytes:
        return self.blobs[object_key]

    async def delete_private(self, object_key: str) -> None:
        self.blobs.pop(object_key, None)


class MemoryQuarantineRepository:
    def __init__(self) -> None:
        self.rows: dict[str, Any] = {}

    async def create(self, record: Any) -> None:
        self.rows[record.quarantine_id] = record

    async def get(self, quarantine_id: str) -> Any:
        return self.rows.get(quarantine_id)

    async def list_expired(self, now: datetime, limit: int) -> list[Any]:
        return []

    async def mark_released(self, quarantine_id: str, released_at: datetime) -> bool:
        self.rows[quarantine_id] = replace(self.rows[quarantine_id], status="RELEASED")
        return True

    async def mark_expired(self, quarantine_id: str) -> None:
        return None


class FakeReleaseDecision:
    """Fake fresh-AASF callback result."""

    def __init__(self, status: str) -> None:
        self.status = status
        self.allowed = status == "PERMIT"


def fake_release_authorizer(status: str) -> Any:
    async def authorize(**_: Any) -> FakeReleaseDecision:
        return FakeReleaseDecision(status)

    return authorize
