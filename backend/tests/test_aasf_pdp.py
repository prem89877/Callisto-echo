from app.aasf.approvals import parameter_fingerprint
from app.aasf.contracts import (
    ApprovalEvidence,
    AuthorizationRequest,
    DecisionStatus,
    RiskLevel,
    SecuritySignals,
)
from app.aasf.flows import flow_requires_human_approval
from app.aasf.pdp import authorize
from app.aasf.risk import classify_action


def request(**changes):
    values = dict(
        authenticated_user_id="u1",
        resource_owner_id="u1",
        original_user_instruction="Find a flight",
        authorization_scope=("public_search",),
        wore_run_id="run1",
        execution_step_id="step1",
        action="public_search",
        target="airline.example",
        parameters={"query": "Pune to Delhi"},
        session_state="ACTIVE",
    )
    values.update(changes)
    return AuthorizationRequest(**values)


def test_search_permitted_but_cannot_purchase():
    assert authorize(request()).status is DecisionStatus.PERMIT
    assert authorize(request(action="payment_execution")).status is DecisionStatus.REJECT


def test_status_check_cannot_cancel():
    assert authorize(request(authorization_scope=("status_check",), action="status_check")).allowed
    assert (
        authorize(
            request(authorization_scope=("status_check",), action="final_cancellation")
        ).status
        is DecisionStatus.REJECT
    )


def test_itinerary_search_cannot_book():
    assert authorize(
        request(authorization_scope=("itinerary_prepare",), action="itinerary_prepare")
    ).allowed
    assert authorize(request(action="final_booking")).status is DecisionStatus.REJECT


def test_unauthenticated_and_cross_user_blocked():
    assert (
        authorize(request(authenticated_user_id=None)).status
        is DecisionStatus.REQUIRE_AUTHENTICATION
    )
    assert authorize(request(resource_owner_id="u2")).status is DecisionStatus.REJECT


def test_changed_parameters_force_reauthorization():
    d = authorize(
        request(
            action="final_booking", authorization_scope=("final_booking",), parameters_changed=True
        )
    )
    assert d.status is DecisionStatus.REQUIRE_HUMAN_APPROVAL and d.requires_fresh_authorization


def test_expired_session_blocks_sensitive_action():
    d = authorize(
        request(
            action="final_booking", authorization_scope=("final_booking",), session_state="EXPIRED"
        )
    )
    assert d.status is DecisionStatus.REQUIRE_AUTHENTICATION
    assert d.reason_code == "session_not_active"
    expired = authorize(
        request(
            action="status_check", authorization_scope=("status_check",), session_state="EXPIRED"
        )
    )
    assert expired.status is DecisionStatus.REQUIRE_AUTHENTICATION


def test_public_search_does_not_need_a_third_party_session():
    assert authorize(request(session_state="UNKNOWN")).status is DecisionStatus.PERMIT


def test_action_name_is_normalised_so_case_cannot_dodge_policy():
    d = authorize(request(action="PAYMENT_EXECUTION", authorization_scope=("PAYMENT_EXECUTION",)))
    # scope holds the lowercase name only after normalising
    assert d.status is DecisionStatus.REJECT
    d = authorize(request(action="Payment_Execution", authorization_scope=("payment_execution",)))
    assert d.status is DecisionStatus.REQUIRE_HUMAN_APPROVAL


def test_unknown_session_blocks_account_actions():
    d = authorize(
        request(action="bill_fetch", authorization_scope=("bill_fetch",), session_state="UNKNOWN")
    )
    assert d.status is DecisionStatus.REQUIRE_USER_INTERVENTION


def test_aisl_signals_reach_policy():
    assert (
        authorize(request(security_signals=SecuritySignals(prompt_injection=True))).status
        is DecisionStatus.REJECT
    )


def test_untrusted_content_requires_intervention_for_high_risk():
    d = authorize(
        request(
            action="final_booking",
            authorization_scope=("final_booking",),
            security_signals=SecuritySignals(untrusted_content_present=True),
        )
    )
    # untrusted content blocks before approval
    assert d.status is DecisionStatus.REQUIRE_USER_INTERVENTION


def test_llm_cannot_self_authorize():
    d = authorize(
        request(
            action="payment_execution",
            authorization_scope=("payment_execution",),
            requester_type="llm",
            approval=ApprovalEvidence(
                approved_by_user_id="llm",
                approved_at_epoch=1,
                expires_at_epoch=9999999999,
                parameter_fingerprint="forged",
            ),
        )
    )
    assert d.status is DecisionStatus.REQUIRE_HUMAN_APPROVAL


def test_approval_is_bound_to_exact_parameters_and_user():
    p = {"amount": 100, "currency": "INR"}
    fp = parameter_fingerprint("payment_execution", "payee", p)
    evidence = ApprovalEvidence(
        approved_by_user_id="u1",
        approved_at_epoch=10,
        expires_at_epoch=100,
        parameter_fingerprint=fp,
    )
    assert authorize(
        request(
            action="payment_execution",
            target="payee",
            parameters=p,
            authorization_scope=("payment_execution",),
            approval=evidence,
            now_epoch=50,
        )
    ).allowed
    assert not authorize(
        request(
            action="payment_execution",
            target="payee",
            parameters={"amount": 101, "currency": "INR"},
            authorization_scope=("payment_execution",),
            approval=evidence,
            now_epoch=50,
        )
    ).allowed


def test_risk_unknown_action_is_critical():
    assert classify_action("unlisted").level is RiskLevel.CRITICAL


def test_five_flow_approval_boundaries_fail_closed():
    assert flow_requires_human_approval("flight_hotel_train", "final_booking")
    assert not flow_requires_human_approval("flight_hotel_train", "public_search")
    assert flow_requires_human_approval("unknown_flow", "status_check")


def test_all_five_flow_boundaries():
    from app.aasf.flows import FLOW_APPROVAL_ACTIONS, FLOW_AUTOMATIC_ACTIONS

    assert len(FLOW_AUTOMATIC_ACTIONS) == 5
    assert len(FLOW_APPROVAL_ACTIONS) == 5
    for flow, actions in FLOW_APPROVAL_ACTIONS.items():
        for action in actions:
            assert flow_requires_human_approval(flow, action)
    for flow, actions in FLOW_AUTOMATIC_ACTIONS.items():
        for action in actions:
            assert not flow_requires_human_approval(flow, action)


def test_action_intent_recovery_and_risk_factors_are_explicit():
    assessment = classify_action("payment_execution")
    assert "financial_impact" in assessment.factors
    assert "irreversibility" in assessment.factors
    assert assessment.recovery_options
    assert classify_action("bill_fetch").level is RiskLevel.LOW
