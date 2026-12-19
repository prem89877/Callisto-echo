"""Synthetic contract tests for Prompt 6; no external provider is contacted."""

import json
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator, FormatChecker

from app.bbps.contracts import (
    BBPSCapability,
    PartnerAuthorization,
    PaymentRequest,
    TransactionStatus,
    payment_result_is_verified,
    require_partner_capability,
    validate_payment_request,
)
from app.reliability.token_policy import (
    PRIORITY_ORDER,
    ProcessingDepth,
    TaskComplexity,
    build_context_manifest,
    select_processing_profile,
)


def test_priority_order_keeps_cost_last():
    assert PRIORITY_ORDER == (
        "reliability",
        "correct_task_understanding",
        "successful_task_completion",
        "user_safety",
        "customer_satisfaction",
        "cost_optimization",
    )


@pytest.mark.parametrize(
    ("complexity", "depth", "verify"),
    [
        (TaskComplexity.SIMPLE, ProcessingDepth.DETERMINISTIC, False),
        (TaskComplexity.CONTEXTUAL, ProcessingDepth.STANDARD, False),
        (TaskComplexity.MULTI_STEP, ProcessingDepth.REASONED, True),
        (TaskComplexity.HIGH_IMPACT, ProcessingDepth.REASONED_AND_VERIFIED, True),
        (TaskComplexity.AMBIGUOUS, ProcessingDepth.REASONED_AND_VERIFIED, True),
        (TaskComplexity.CONFLICTING_EVIDENCE, ProcessingDepth.REASONED_AND_VERIFIED, True),
    ],
)
def test_processing_profiles(complexity, depth, verify):
    profile = select_processing_profile(complexity)
    assert profile.depth == depth
    assert profile.require_evidence_verification is verify


def test_simple_task_avoids_context_retrieval():
    profile = select_processing_profile(TaskComplexity.SIMPLE)
    assert profile.retrieve_context is False
    assert profile.max_context_items == 0


def test_context_manifest_filters_before_applying_limit_and_deduplicates():
    refs = [
        {"reference": "", "kind": "booking"},
        {"reference": "umcs:1", "kind": "booking", "body": "must not leak"},
        {"reference": "umcs:1", "kind": "booking"},
        {"reference": "umcs:2", "kind": "email"},
    ]
    assert build_context_manifest(refs, max_items=2) == [
        {"reference": "umcs:1", "kind": "booking"},
        {"reference": "umcs:2", "kind": "email"},
    ]


def test_context_manifest_zero_limit_returns_empty():
    assert build_context_manifest([{"reference": "x", "kind": "y"}], max_items=0) == []


@pytest.mark.parametrize("limit", [-1, 1.5, True])
def test_context_manifest_rejects_invalid_limit(limit):
    with pytest.raises(ValueError):
        build_context_manifest([], max_items=limit)


def test_context_manifest_skips_non_object_and_non_string_entries():
    assert build_context_manifest([None, "x", {"reference": 3, "kind": "x"}], max_items=5) == []


def test_bbps_denies_inactive_or_undeclared_partner_capability():
    auth = PartnerAuthorization("partner", "auth-ref", frozenset(), False)
    with pytest.raises(PermissionError):
        require_partner_capability(auth, BBPSCapability.BILL_FETCH)
    active_but_unscoped = PartnerAuthorization("partner", "auth-ref", frozenset(), True)
    with pytest.raises(PermissionError):
        require_partner_capability(active_but_unscoped, BBPSCapability.BILL_FETCH)


def test_bbps_allows_only_explicit_active_capability():
    auth = PartnerAuthorization("partner", "auth-ref", frozenset({BBPSCapability.BILL_FETCH}), True)
    require_partner_capability(auth, BBPSCapability.BILL_FETCH)
    with pytest.raises(PermissionError):
        require_partner_capability(auth, BBPSCapability.PAYMENT_INITIATION)


def test_bbps_payment_requires_aasf_reference():
    with pytest.raises(PermissionError):
        PaymentRequest("bill-ref", 1000, "INR", "idem-1", " ")


@pytest.mark.parametrize(
    "fields",
    [
        ("bill", 0, "INR", "idem", "approval"),
        ("bill", -1, "INR", "idem", "approval"),
        ("bill", True, "INR", "idem", "approval"),
        ("bill", 10, "inr", "idem", "approval"),
        ("bill", 10, "USD", "idem", "approval"),
        (" ", 10, "INR", "idem", "approval"),
        ("bill", 10, "INR", " ", "approval"),
    ],
)
def test_bbps_rejects_malformed_payment_request(fields):
    # Construction-time validation (Prompt 6 fix pass); built inside the test, not at import.
    with pytest.raises(ValueError):
        PaymentRequest(*fields)


def test_bbps_payment_shape_validation_does_not_claim_to_verify_aasf():
    request = PaymentRequest("bill-ref", 1000, "INR", "idem-1", "approval-ref")
    validate_payment_request(request)  # caller must still verify reference/action binding in AASF


def test_unknown_or_unreferenced_payment_status_is_not_completion():
    expected = {
        "expected_partner_reference": "p1",
        "expected_amount_minor": 1000,
        "expected_currency": "INR",
        "expected_bill_reference": "bill-1",
        "retrieved_from_authorized_partner": True,
    }
    assert not payment_result_is_verified(TransactionStatus("p1", "unknown", None), **expected)
    assert not payment_result_is_verified(
        TransactionStatus("p1", "success", None, 1000, "INR", "bill-1"), **expected
    )
    assert payment_result_is_verified(
        TransactionStatus("p1", "success", "provider-status-1", 1000, "INR", "bill-1"), **expected
    )


@pytest.mark.parametrize("state", ["SUCCESS", "settled", "", "processing"])
def test_transaction_status_rejects_unknown_state_values(state):
    with pytest.raises(ValueError):
        TransactionStatus("p1", state, "provider-ref")


def test_transaction_status_requires_partner_reference():
    with pytest.raises(ValueError):
        TransactionStatus(" ", "success", "provider-ref")


def test_audit_event_schema_requires_traceability_and_classification():
    schema_path = Path(__file__).parents[1] / "app" / "security" / "audit_event.schema.json"
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(schema)
    validator = Draft202012Validator(schema, format_checker=FormatChecker())
    event = {
        "schema_version": "1.0",
        "event_id": "evt-1",
        "task_id": "task-1",
        "execution_id": "exec-1",
        "owner": {"component": "IARE", "user_reference": "user-ref"},
        "event_type": "request_received",
        "occurred_at": "2026-12-16T12:00:00Z",
        "actor": "user",
        "source_architecture": "IARE",
        "outcome": "success",
        "data_classification": "confidential",
        "correlation_id": "corr-1",
    }
    assert validator.is_valid(event)
    for required in ("task_id", "execution_id", "data_classification", "correlation_id"):
        incomplete = dict(event)
        incomplete.pop(required)
        assert not validator.is_valid(incomplete)


def test_audit_schema_rejects_unexpected_raw_payload_fields():
    schema_path = Path(__file__).parents[1] / "app" / "security" / "audit_event.schema.json"
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    validator = Draft202012Validator(schema, format_checker=FormatChecker())
    event = {
        "schema_version": "1.0",
        "event_id": "evt",
        "task_id": "task",
        "execution_id": "exec",
        "owner": {"component": "IARE", "user_reference": "u"},
        "event_type": "request_received",
        "occurred_at": "2026-12-16T12:00:00Z",
        "actor": "user",
        "source_architecture": "IARE",
        "outcome": "success",
        "data_classification": "restricted",
        "correlation_id": "corr",
        "raw_password": "must-never-be-present",
    }
    assert not validator.is_valid(event)


def test_simple_profile_preserves_original_voice_utterance_when_applicable():
    assert select_processing_profile(TaskComplexity.SIMPLE).preserve_original_utterance is True


def test_context_manifest_rejects_overlong_ids_instead_of_truncating_or_aliasing():
    long_ref = "x" * 161
    refs = [
        {"reference": long_ref, "kind": "booking"},
        {"reference": long_ref[:160], "kind": "booking"},
    ]
    assert build_context_manifest(refs, max_items=5) == [
        {"reference": long_ref[:160], "kind": "booking"}
    ]


def test_context_manifest_rejects_control_characters():
    assert (
        build_context_manifest([{"reference": "owner\nsecret", "kind": "booking"}], max_items=5)
        == []
    )


@pytest.mark.parametrize(
    "fields",
    [
        ("", "customer", "idem"),
        ("biller", " ", "idem"),
        ("biller", "customer", ""),
    ],
)
def test_bill_fetch_request_rejects_blank_identifiers(fields):
    from app.bbps.contracts import BillFetchRequest

    with pytest.raises(ValueError):
        BillFetchRequest(*fields)


@pytest.mark.parametrize(
    "summary",
    [
        ("ref", "biller", True, "INR", None, "due"),
        ("ref", "biller", -1, "INR", None, "due"),
        ("ref", "biller", 100, "inr", None, "due"),
        (" ", "biller", 100, "INR", None, "due"),
        ("ref", "biller", 100, "INR", " ", "due"),
    ],
)
def test_bill_summary_rejects_malformed_provider_data(summary):
    from app.bbps.contracts import BillSummary

    with pytest.raises(ValueError):
        BillSummary(*summary)


def test_partner_authorization_rejects_malformed_capability_collection():
    with pytest.raises(ValueError):
        PartnerAuthorization("p", "a", {BBPSCapability.BILL_FETCH}, True)


def test_transaction_status_rejects_non_string_state_and_reference():
    with pytest.raises(ValueError):
        TransactionStatus("p1", [], "status-ref")
    with pytest.raises(ValueError):
        TransactionStatus("p1", "success", 123)


def test_audit_schema_exposes_typed_task_trace_references():
    schema_path = Path(__file__).parents[1] / "app" / "security" / "audit_event.schema.json"
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    required_refs = {
        "request_reference",
        "transcription_reference",
        "intent_reference",
        "retrieved_context_references",
        "conflict_decision_reference",
        "tool_call_reference",
        "checkpoint_reference",
        "retry_reason_code",
        "completion_result_reference",
    }
    assert required_refs.issubset(schema["properties"])
    assert "transcription" in schema["properties"]["transcription_reference"]["description"]
