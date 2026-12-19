"""Prompt 5 acceptance tests (one or more per fixed defect)."""

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import jsonschema
import pytest

from app.aasf.approvals import parameter_fingerprint
from app.aasf.contracts import ApprovalEvidence, AuthorizationRequest, DecisionStatus, RiskLevel
from app.aasf.pdp import authorize
from app.aasf.risk import classify_action
from app.aisl.sensitive_data import SensitiveDataDetector
from app.cims.retry import Reconciliation, RetryState
from app.reliability.conflicts import (
    Claim,
    ConflictStatus,
    build_conflict_record,
    resolve_domain_claims,
)
from app.reliability.failures import FailureKind, classify_failure
from app.reliability.outcomes import (
    ActionEvidence,
    OutputClaim,
    VerifiedEvidence,
    validate_user_output,
)
from app.reliability.outcomes import ActionOutcome as O
from app.reliability.outcomes import classify_action_outcome as classify
from app.reliability.recovery import StepSnapshot, plan_recovery
from app.reliability.retry import FailureClass as F
from app.reliability.retry import assess_retry
from app.verification.authority import Domain

NOW = datetime(2026, 12, 16, tzinfo=UTC)
SCHEMAS = Path(__file__).resolve().parents[1] / "app" / "reliability"


def claim(value, kind="payment_gateway_api", source=None, age=0, quality="strong"):
    at = NOW - timedelta(seconds=age)
    source = source or kind
    return Claim(
        "refund.status",
        value,
        source,
        kind,
        "owner",
        at,
        at,
        f"ev:{source}",
        "refund:1",
        None,
        quality,
    )


def resolve(*claims, consequential=False):
    return resolve_domain_claims(
        Domain.REFUND,
        claims,
        now=NOW,
        expected_entity="refund:1",
        expected_fact_key="refund.status",
        consequential=consequential,
    )


def test_gateway_beats_user_evidence_in_any_order():
    a, b = claim("processed"), claim("failed", "user_evidence")
    assert resolve(a, b).value == resolve(b, a).value == "processed"


@pytest.mark.parametrize(
    "claims,status",
    [
        ((claim("banana"),), ConflictStatus.INSUFFICIENT),
        ((claim("processed", "user_evidence"),), ConflictStatus.INSUFFICIENT),
        ((claim("processed", age=99999),), ConflictStatus.INSUFFICIENT),
        ((claim("processed"), claim("initiated", "provider_api")), ConflictStatus.CONFLICTING),
    ],
)
def test_unsafe_claims_do_not_resolve(claims, status):
    result = resolve(*claims)
    assert result.status is status and result.value is None


def test_weak_consequential_evidence_blocked():
    result = resolve(claim("processed", quality="weak"), consequential=True)
    assert result.status is ConflictStatus.INSUFFICIENT


@pytest.mark.parametrize(
    "claims", [(), (claim("processed"),), (claim("processed"), claim("failed", "provider_api"))]
)
def test_conflict_record_matches_schema_and_hides_values(claims):
    record = build_conflict_record(
        resolve(*claims),
        conflict_id="c",
        task_id="t",
        run_id="r",
        fact_key="refund.status",
        entity_key="refund:1",
        digest_key=b"k" * 32,
        now=NOW,
    )
    schema = json.loads((SCHEMAS / "conflict_record.schema.json").read_text())
    jsonschema.validate(record, schema)
    assert all("value" not in c for c in record["claims"])


def uncertain():
    return RetryState("t", "pay").begin().mark_uncertain("timeout")


def test_not_applied_returns_persistable_state_after_backoff():
    first = assess_retry(
        uncertain(),
        F.OUTCOME_UNCERTAIN,
        manual=True,
        reconciliation=Reconciliation.NOT_APPLIED,
        now=NOW,
    )
    assert first.reason == "retry_backoff_active"
    later = NOW + timedelta(seconds=31)
    second = assess_retry(first.state, F.OUTCOME_UNCERTAIN, manual=True, now=later)
    assert second.eligible
    assert second.state.begin(now=later).retry_count == 1


@pytest.mark.parametrize("cause", [F.AUTHORIZATION, F.POLICY, F.INVALID_REQUEST])
def test_not_applied_keeps_non_retryable_cause(cause):
    result = assess_retry(
        uncertain(), cause, manual=True, reconciliation=Reconciliation.NOT_APPLIED, now=NOW
    )
    assert not result.eligible and result.reason == "non_retryable_failure"


def test_reconcile_gates():
    for state in (uncertain(), RetryState("t", "pay").begin()):
        assert assess_retry(state, F.TRANSIENT, manual=True).must_reconcile_first
    applied = assess_retry(
        uncertain(), F.OUTCOME_UNCERTAIN, manual=True, reconciliation=Reconciliation.APPLIED
    )
    assert not applied.eligible and applied.reason == "previous_attempt_already_applied"


def test_retry_limit_and_provider_retry_after():
    state = RetryState("t", "pay", max_retries=0).begin().mark_uncertain("x")
    result = assess_retry(
        state, F.TRANSIENT, manual=True, reconciliation=Reconciliation.NOT_APPLIED, now=NOW
    )
    assert not result.eligible
    waited = assess_retry(
        uncertain(),
        F.RATE_LIMIT,
        manual=False,
        now=NOW,
        reconciliation=Reconciliation.NOT_APPLIED,
        retry_after_seconds=120,
    )
    assert waited.state.retry_not_before == NOW + timedelta(seconds=120)


def test_failure_mapping():
    for kind in FailureKind:
        assert classify_failure(kind, dispatched=False, side_effect=True).recovery
    for kind in (FailureKind.UNKNOWN, FailureKind.TIMEOUT, FailureKind.NETWORK):
        plan = classify_failure(kind, dispatched=True, side_effect=True)
        assert plan.failure_class is F.OUTCOME_UNCERTAIN


def test_recovery_plan():
    plan = plan_recovery(
        [
            StepSnapshot("a", ledger_state="CONFIRMED"),
            StepSnapshot("b", completed=True, ledger_state="SENT"),
            StepSnapshot("c", ledger_state="FAILED"),
            StepSnapshot("d", ledger_state="INTENDED"),
            StepSnapshot("e", ledger_state="???"),
        ]
    )
    assert (plan.completed, plan.reconcile, plan.blocked, plan.eligible) == (
        ("a",),
        ("b",),
        ("c", "e"),
        ("d",),
    )


def evidence(actual="paid", matched=False):
    return ActionEvidence("p1", "paid", actual, True, True, matched)


def test_outcome_classification():
    sent = {"dispatched": True, "acknowledged": True}
    idle = {"dispatched": False, "acknowledged": False}
    assert classify(**sent, evidence=None) is O.ACKNOWLEDGED
    assert classify(**sent, evidence=evidence()) is O.EXTERNALLY_VERIFIED
    assert classify(**sent, evidence=evidence(), failed=True) is O.UNKNOWN
    assert classify(**sent, evidence=evidence(), partial=True) is O.UNKNOWN
    assert classify(**sent, evidence=evidence("pending")) is O.UNKNOWN
    assert classify(**idle, evidence=evidence()) is O.UNKNOWN
    assert classify(**idle, evidence=evidence(matched=True)) is O.EXTERNALLY_VERIFIED
    assert classify(**idle, evidence=None, authorized=True) is O.AUTHORIZED


def check(value="500", action="a1", text="Payment done", **extra):
    args = dict(
        task_id="t",
        action_id="a1",
        rendered_text=text,
        detector=SensitiveDataDetector(),
        claims_completion=True,
        outcome=O.EXTERNALLY_VERIFIED,
        verified_evidence=[VerifiedEvidence("e", "t", action, "amount", "500")],
        completion_refs=["e"],
        factual_claims=[OutputClaim("amount", value, "e")],
    )
    return validate_user_output(**{**args, **extra})


def test_output_validation_binds_evidence():
    assert check().valid
    assert not check(value="999999").valid
    assert not check(action="other").valid
    assert not check(outcome=O.ACKNOWLEDGED).valid
    assert not check(conflicts=[resolve(claim("banana"))]).valid
    assert "sensitive_data_exposure" in check(text="card 4111 1111 1111 1111").findings


def booking(**changes):
    params = {"amount": 100}
    fingerprint = parameter_fingerprint("final_booking", "airline.example", params)
    values = dict(
        authenticated_user_id="u1",
        resource_owner_id="u1",
        original_user_instruction="Book",
        authorization_scope=("final_booking",),
        wore_run_id="r",
        execution_step_id="s",
        action="final_booking",
        target="airline.example",
        parameters=params,
        session_state="ACTIVE",
        now_epoch=1000.0,
        approval=ApprovalEvidence(
            approved_by_user_id="u1",
            approved_at_epoch=900.0,
            expires_at_epoch=1100.0,
            parameter_fingerprint=fingerprint,
        ),
    )
    return authorize(AuthorizationRequest(**{**values, **changes})).status


@pytest.mark.parametrize(
    "change", [{"parameters": {"amount": 200}}, {"target": "other.example"}, {"now_epoch": 2000.0}]
)
def test_approval_must_match_action_and_be_fresh(change):
    assert booking() is DecisionStatus.PERMIT
    assert booking(**change) is DecisionStatus.REQUIRE_HUMAN_APPROVAL


def test_unknown_action_is_critical():
    assert classify_action("unregistered_external_action").level is RiskLevel.CRITICAL


def test_schema_contracts():
    for path in SCHEMAS.glob("*.schema.json"):
        jsonschema.Draft202012Validator.check_schema(json.loads(path.read_text()))
    schema = json.loads((SCHEMAS / "action_outcome.schema.json").read_text())
    base = {"task_id": "t", "action_id": "a", "updated_at": NOW.isoformat()}
    jsonschema.validate({**base, "outcome": "unknown"}, schema)
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate({**base, "outcome": "externally_verified"}, schema)
    jsonschema.validate(
        {
            **base,
            "outcome": "externally_verified",
            "provider_reference": "p",
            "evidence_refs": ["e"],
        },
        schema,
    )
    execution = json.loads((SCHEMAS / "execution_contract.schema.json").read_text())
    sample = dict(
        task_id="t",
        run_id="r",
        owner_user_id="u",
        state_owner="WORE",
        storage_owner="UMCS",
        current_state="x",
        completed_steps=[],
        pending_steps=[],
        failed_steps=[],
        retry_count=0,
        checkpoints=[],
        external_actions=[],
        approval_status="pending",
        recovery_status="pending",
        updated_at=NOW.isoformat(),
        state_version=1,
        verification_evidence=[],
        error_details=None,
    )
    jsonschema.validate(sample, execution)


def test_retry_assessment_sample_matches_schema():
    state = uncertain()
    sample = dict(
        task_id=state.task_id,
        action_id="a",
        failure_class=F.OUTCOME_UNCERTAIN.value,
        retry_count=state.retry_count,
        max_retries=state.max_retries,
        status=state.status.value,
        idempotency_key=state.idempotency_key,
        manual_retry_requested=True,
    )
    schema = json.loads((SCHEMAS / "retry_assessment.schema.json").read_text())
    jsonschema.validate(sample, schema)
