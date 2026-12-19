"""Problem 2 Prompt 7: shared contracts. Stdlib only; synthetic data."""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

from app.contracts import SCHEMA_VERSION
from app.contracts.enums import APPROVAL_STATES, EvidenceClass, RiskLevel, VerificationStatus
from app.contracts.ownership import CONNECTIONS, find_cycles
from app.contracts.shared import (
    AuthorizationContract,
    ContractError,
    EvidenceContract,
    ExecutionContract,
    ProviderContract,
    SuggestionContract,
    TaskContract,
    check_schema_version,
)


def _rejects(code: str, build: Callable[[], Any]) -> None:
    try:
        build()
    except ContractError as error:
        assert str(error) == code, str(error)
    else:
        raise AssertionError(f"expected {code}")


def test_task_dependencies_are_checked() -> None:
    _rejects(
        "dependency_cycle",
        lambda: TaskContract(
            "t1", "x", subtasks=("a", "b"), dependencies={"a": ("b",), "b": ("a",)}
        ),
    )
    _rejects(
        "unknown_dependency",
        lambda: TaskContract("t1", "x", subtasks=("a",), dependencies={"a": ("z",)}),
    )


def test_verified_evidence_needs_fresh_trusted_proof() -> None:
    def build(authority: str, fresh: bool, result: VerificationStatus) -> EvidenceContract:
        return EvidenceContract(
            "e1",
            "c1",
            "s1",
            authority,
            datetime.now(UTC),
            "ref",
            fresh,
            "booking:1",
            result,
            EvidenceClass.VERIFIED,
        )

    ok = VerificationStatus.VERIFIED
    assert build("AUTHORITATIVE", True, ok).to_dict()["classification"] == "VERIFIED"
    _rejects("verified_without_proof", lambda: build("UNTRUSTED", True, ok))
    _rejects("verified_without_proof", lambda: build("AUTHORITATIVE", False, ok))
    _rejects(
        "verified_without_proof", lambda: build("AUTHORITATIVE", True, VerificationStatus.UNKNOWN)
    )


def test_approval_must_be_bound() -> None:
    assert "approved" in APPROVAL_STATES
    _rejects(
        "approval_not_bound",
        lambda: AuthorizationContract("t", "a", "pay", RiskLevel.HIGH, True, "approved", "ref"),
    )
    _rejects(
        "approval_requirement_mismatch",
        lambda: AuthorizationContract("t", "a", "pay", RiskLevel.HIGH, True, "not_required"),
    )


def test_execution_success_needs_external_reference() -> None:
    _rejects(
        "verified_without_external_reference",
        lambda: ExecutionContract("t", "r", "s", "externally_verified"),
    )
    _rejects("unknown_execution_state", lambda: ExecutionContract("t", "r", "s", "done"))


def test_provider_has_one_result_and_no_credentials() -> None:
    _rejects("exactly_one_of_response_or_error", lambda: ProviderContract("p", "m", (), "q", 1))
    assert not any("credential" in n for n in ProviderContract.__dataclass_fields__)


def test_suggestion_acceptance_is_not_authorization() -> None:
    names = SuggestionContract.__dataclass_fields__
    assert not any("approv" in n or "authori" in n for n in names)
    _rejects("acceptance_missing", lambda: SuggestionContract("s", "i", (), "accepted", False))


def test_schema_version_compatibility() -> None:
    check_schema_version({"schema_version": SCHEMA_VERSION})
    check_schema_version({"schema_version": "1.9"})
    _rejects("unsupported_schema_version", lambda: check_schema_version({"schema_version": "2.0"}))
    _rejects("unsupported_schema_version", lambda: check_schema_version({}))


def test_designed_call_graph_is_acyclic() -> None:
    assert find_cycles((c.caller, c.callee) for c in CONNECTIONS) == []
    assert find_cycles([("a", "b"), ("b", "a")]) == [("a", "b")]
