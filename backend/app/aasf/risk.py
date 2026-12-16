"""Deterministic risk and A9 side-effect classification; no LLM decisions."""

from __future__ import annotations

from app.aasf.contracts import RiskAssessment, RiskLevel, SideEffect

# Explicit catalog: unknown actions are never silently treated as low-risk.
ACTION_CATALOG: dict[str, tuple[RiskLevel, tuple[SideEffect, ...], tuple[str, ...]]] = {
    "public_search": (RiskLevel.LOW, (SideEffect.READ_ONLY,), ("discard_results",)),
    "policy_retrieval": (RiskLevel.LOW, (SideEffect.READ_ONLY,), ("discard_results",)),
    "summary": (RiskLevel.LOW, (SideEffect.READ_ONLY,), ("regenerate_summary",)),
    "status_check": (RiskLevel.LOW, (SideEffect.READ_ONLY,), ("repeat_read_only_check",)),
    "eligibility_check": (RiskLevel.LOW, (SideEffect.READ_ONLY,), ("repeat_check",)),
    "return_label_generation": (
        RiskLevel.MEDIUM,
        (SideEffect.REVERSIBLE, SideEffect.COST),
        ("void_label",),
    ),
    "cart_build": (
        RiskLevel.MEDIUM,
        (SideEffect.REVERSIBLE, SideEffect.INVENTORY),
        ("clear_cart",),
    ),
    "itinerary_prepare": (RiskLevel.MEDIUM, (SideEffect.REVERSIBLE,), ("discard_itinerary",)),
    "complaint_draft": (
        RiskLevel.MEDIUM,
        (SideEffect.REVERSIBLE, SideEffect.PRIVACY),
        ("discard_draft",),
    ),
    "cancellation_options": (RiskLevel.MEDIUM, (SideEffect.READ_ONLY,), ("discard_options",)),
    "temporary_hold": (
        RiskLevel.MEDIUM,
        (SideEffect.TIME_LIMITED, SideEffect.COST),
        ("release_hold",),
    ),
    "final_booking": (
        RiskLevel.HIGH,
        (SideEffect.FINANCIAL, SideEffect.EXTERNAL, SideEffect.INVENTORY, SideEffect.COST),
        ("cancel_if_permitted", "contact_provider"),
    ),
    "final_cancellation": (
        RiskLevel.HIGH,
        (SideEffect.EXTERNAL, SideEffect.FINANCIAL),
        ("request_reinstatement", "contact_provider"),
    ),
    "refund_issue_resolution": (
        RiskLevel.HIGH,
        (SideEffect.FINANCIAL, SideEffect.EXTERNAL),
        ("contact_provider",),
    ),
    "refund_acceptance": (
        RiskLevel.HIGH,
        (SideEffect.FINANCIAL, SideEffect.EXTERNAL),
        ("contact_provider",),
    ),
    "address_change": (
        RiskLevel.HIGH,
        (SideEffect.PRIVACY, SideEffect.EXTERNAL),
        ("restore_previous_address",),
    ),
    "official_complaint_submission": (
        RiskLevel.HIGH,
        (SideEffect.LEGAL, SideEffect.PRIVACY, SideEffect.EXTERNAL),
        ("contact_authority",),
    ),
    "payment_execution": (
        RiskLevel.CRITICAL,
        (SideEffect.FINANCIAL, SideEffect.IRREVERSIBLE, SideEffect.EXTERNAL),
        ("provider_dispute_process",),
    ),
    "bill_payment": (
        RiskLevel.CRITICAL,
        (SideEffect.FINANCIAL, SideEffect.EXTERNAL),
        ("provider_reversal_or_dispute",),
    ),
    "high_impact_financial_operation": (
        RiskLevel.CRITICAL,
        (SideEffect.FINANCIAL, SideEffect.IRREVERSIBLE, SideEffect.EXTERNAL),
        ("provider_dispute_process",),
    ),
    "claim_submission": (
        RiskLevel.HIGH,
        (SideEffect.LEGAL, SideEffect.PRIVACY, SideEffect.EXTERNAL),
        ("contact_claims_handler",),
    ),
    "replacement_approval": (
        RiskLevel.HIGH,
        (SideEffect.FINANCIAL, SideEffect.INVENTORY, SideEffect.EXTERNAL),
        ("contact_provider",),
    ),
    "fee_waiver_decision": (
        RiskLevel.HIGH,
        (SideEffect.FINANCIAL, SideEffect.EXTERNAL),
        ("contact_provider",),
    ),
    "substitution_approval": (
        RiskLevel.HIGH,
        (SideEffect.INVENTORY, SideEffect.FINANCIAL),
        ("reject_or_return_item",),
    ),
    "escalation": (
        RiskLevel.HIGH,
        (SideEffect.LEGAL, SideEffect.EXTERNAL),
        ("withdraw_if_available",),
    ),
    "communication_draft": (RiskLevel.MEDIUM, (SideEffect.REVERSIBLE,), ("discard_draft",)),
    "item_validation": (RiskLevel.LOW, (SideEffect.READ_ONLY,), ("repeat_validation",)),
    "budget_check": (RiskLevel.LOW, (SideEffect.READ_ONLY,), ("repeat_budget_check",)),
    "bill_fetch": (RiskLevel.LOW, (SideEffect.READ_ONLY, SideEffect.PRIVACY), ("repeat_fetch",)),
    "due_date_detection": (RiskLevel.LOW, (SideEffect.READ_ONLY,), ("repeat_detection",)),
    "reminder_draft": (RiskLevel.MEDIUM, (SideEffect.REVERSIBLE,), ("discard_reminder",)),
    "final_order_placement": (
        RiskLevel.HIGH,
        (SideEffect.FINANCIAL, SideEffect.EXTERNAL, SideEffect.INVENTORY),
        ("cancel_or_contact_merchant",),
    ),
    "high_value_order": (
        RiskLevel.CRITICAL,
        (SideEffect.FINANCIAL, SideEffect.INVENTORY, SideEffect.EXTERNAL),
        ("merchant_dispute_or_cancellation",),
    ),
    "change_fee_payment": (
        RiskLevel.CRITICAL,
        (SideEffect.FINANCIAL, SideEffect.EXTERNAL),
        ("provider_dispute_process",),
    ),
    "alternate_booking_confirmation": (
        RiskLevel.HIGH,
        (SideEffect.FINANCIAL, SideEffect.EXTERNAL, SideEffect.INVENTORY),
        ("cancel_if_permitted",),
    ),
    "refund_credit_acceptance": (
        RiskLevel.HIGH,
        (SideEffect.FINANCIAL, SideEffect.EXTERNAL),
        ("contact_provider",),
    ),
    "non_refundable_booking_cancellation": (
        RiskLevel.CRITICAL,
        (SideEffect.FINANCIAL, SideEffect.IRREVERSIBLE, SideEffect.EXTERNAL),
        ("contact_provider",),
    ),
    "exceptions_and_discounts": (
        RiskLevel.HIGH,
        (SideEffect.FINANCIAL, SideEffect.EXTERNAL),
        ("contact_provider",),
    ),
    "legal_official_communication": (
        RiskLevel.HIGH,
        (SideEffect.LEGAL, SideEffect.PRIVACY, SideEffect.EXTERNAL),
        ("contact_authority",),
    ),
    # AISL Prompt 8 memory/RAG gates. Without an entry these would be unknown -> CRITICAL.
    "memory.read": (
        RiskLevel.LOW,
        (SideEffect.READ_ONLY, SideEffect.PRIVACY),
        ("discard_results",),
    ),
    "memory.write": (
        RiskLevel.MEDIUM,
        (SideEffect.REVERSIBLE, SideEffect.PRIVACY),
        ("umcs_rollback_or_delete",),
    ),
    "rag.retrieve": (
        RiskLevel.LOW,
        (SideEffect.READ_ONLY, SideEffect.PRIVACY),
        ("discard_results",),
    ),
    "rag.chunk.read": (
        RiskLevel.LOW,
        (SideEffect.READ_ONLY, SideEffect.PRIVACY),
        ("discard_results",),
    ),
    "rag.document.ingest": (
        RiskLevel.MEDIUM,
        (SideEffect.REVERSIBLE, SideEffect.PRIVACY),
        ("delete_document_version",),
    ),
    # NEIA browser actions (``neia.<kind>``; kinds from neia/src/actions/types.ts and
    # app/neia/actions.py KINDS). Conservative: whatever can submit, send or change a page is
    # HIGH, because NEIA cannot know what a click or key press triggers. Pure reading or moving
    # around is LOW/MEDIUM. None of them is eligible for a standing approval
    # (``app.aasf.approvals.standing_eligible`` refuses every ``neia.`` action). Kinds that are
    # not listed (download, upload, anything new) stay unknown -> CRITICAL.
    "neia.click": (
        RiskLevel.HIGH,
        (SideEffect.EXTERNAL, SideEffect.IRREVERSIBLE, SideEffect.PRIVACY),
        ("manual_review", "contact_provider"),
    ),
    "neia.fill": (
        RiskLevel.HIGH,
        (SideEffect.EXTERNAL, SideEffect.PRIVACY),
        ("clear_field", "manual_review"),
    ),
    "neia.type": (
        RiskLevel.HIGH,
        (SideEffect.EXTERNAL, SideEffect.PRIVACY),
        ("clear_field", "manual_review"),
    ),
    "neia.select": (
        RiskLevel.HIGH,
        (SideEffect.EXTERNAL, SideEffect.PRIVACY),
        ("reset_selection", "manual_review"),
    ),
    "neia.press": (
        RiskLevel.HIGH,
        (SideEffect.EXTERNAL, SideEffect.IRREVERSIBLE),
        ("manual_review", "contact_provider"),
    ),
    "neia.dialog": (
        RiskLevel.HIGH,
        (SideEffect.EXTERNAL, SideEffect.IRREVERSIBLE),
        ("manual_review", "contact_provider"),
    ),
    "neia.navigate": (RiskLevel.MEDIUM, (SideEffect.EXTERNAL,), ("navigate_back",)),
    "neia.new_tab": (RiskLevel.MEDIUM, (SideEffect.EXTERNAL,), ("close_tab",)),
    "neia.close_tab": (RiskLevel.MEDIUM, (SideEffect.REVERSIBLE,), ("reopen_tab",)),
    "neia.switch_tab": (RiskLevel.LOW, (SideEffect.READ_ONLY,), ("switch_back",)),
    "neia.scroll": (RiskLevel.LOW, (SideEffect.READ_ONLY,), ("scroll_back",)),
    "neia.wait": (RiskLevel.LOW, (SideEffect.READ_ONLY,), ("repeat_wait",)),
}


def classify_action(action: str) -> RiskAssessment:
    item = ACTION_CATALOG.get(action.strip().lower())
    if item is None:
        return RiskAssessment(
            RiskLevel.CRITICAL,
            ("unknown_action",),
            (SideEffect.EXTERNAL, SideEffect.IRREVERSIBLE),
            ("manual_review",),
        )
    level, effects, recovery = item
    factors = list(x.value for x in effects)
    if SideEffect.FINANCIAL in effects:
        factors.append("financial_impact")
    if SideEffect.IRREVERSIBLE in effects:
        factors.append("irreversibility")
    elif SideEffect.REVERSIBLE in effects:
        factors.append("reversibility_available")
    if SideEffect.LEGAL in effects:
        factors.append("legal_significance")
    if SideEffect.PRIVACY in effects:
        factors.append("privacy_impact_and_sensitive_data")
    if SideEffect.EXTERNAL in effects:
        factors.append("externally_visible_user_impact")
    if SideEffect.INVENTORY in effects:
        factors.append("inventory_and_user_impact")
    if SideEffect.COST in effects:
        factors.append("cost_generating")
    if SideEffect.TIME_LIMITED in effects:
        factors.append("time_limited_uncertainty")
    return RiskAssessment(level, tuple(dict.fromkeys(factors)), effects, recovery)
