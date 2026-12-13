"""Explicit approval boundaries for all five Prompt 4 agentic flows."""

from app.aasf.approvals import HUMAN_APPROVAL_ACTIONS

FLOW_AUTOMATIC_ACTIONS = {
    "returns_refunds_claims": frozenset(
        {
            "eligibility_check",
            "status_check",
            "return_label_generation",
            "communication_draft",
        }
    ),
    "autonomous_cancellation": frozenset(
        {
            "eligibility_check",
            "cancellation_options",
            "communication_draft",
            "temporary_hold",
        }
    ),
    "flight_hotel_train": frozenset(
        {
            "public_search",
            "policy_retrieval",
            "itinerary_prepare",
            "status_check",
        }
    ),
    "grocery_recording_ordering": frozenset(
        {
            "cart_build",
            "item_validation",
            "budget_check",
            "eligibility_check",
            "status_check",
        }
    ),
    "government_utility_complaints_bills": frozenset(
        {
            "bill_fetch",
            "due_date_detection",
            "reminder_draft",
            "public_search",
            "policy_retrieval",
            "status_check",
            "communication_draft",
            "complaint_draft",
        }
    ),
}
FLOW_APPROVAL_ACTIONS = {
    "returns_refunds_claims": frozenset(
        {
            "refund_issue_resolution",
            "refund_acceptance",
            "claim_submission",
            "replacement_approval",
            "fee_waiver_decision",
            "exceptions_and_discounts",
        }
    ),
    "autonomous_cancellation": frozenset(
        {
            "final_cancellation",
            "refund_acceptance",
            "refund_credit_acceptance",
            "non_refundable_booking_cancellation",
        }
    ),
    "flight_hotel_train": frozenset(
        {
            "final_booking",
            "payment_execution",
            "final_cancellation",
            "change_fee_payment",
            "alternate_booking_confirmation",
        }
    ),
    "grocery_recording_ordering": frozenset(
        {
            "payment_execution",
            "final_order_placement",
            "address_change",
            "substitution_approval",
            "high_value_order",
        }
    ),
    "government_utility_complaints_bills": frozenset(
        {
            "official_complaint_submission",
            "bill_payment",
            "escalation",
            "legal_official_communication",
        }
    ),
}


def flow_requires_human_approval(flow: str, action: str) -> bool:
    """Unknown flow/action combinations default to approval-required."""
    if flow not in FLOW_APPROVAL_ACTIONS:
        return True
    if action in FLOW_APPROVAL_ACTIONS[flow] or action in HUMAN_APPROVAL_ACTIONS:
        return True
    return action not in FLOW_AUTOMATIC_ACTIONS[flow]
