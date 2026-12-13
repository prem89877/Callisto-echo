from datetime import UTC, datetime, timedelta

import pytest

from app.aasf.notifications import (
    P0_TYPES,
    NotificationRequest,
    cancellation_scope,
    feedback_is_audit_only,
    notification_click_effect,
    notification_registry,
    outbox_values,
    p0_channel_decision,
    retry_key,
)


def request(**overrides):
    data = dict(
        source_architecture="AASF",
        user_reference="opaque-user",
        notification_type="APPROVAL_REQUIRED",
        priority_class="P0",
        safe_title="Approval required",
        safe_message="Review the pending request",
        action_reference="approval:opaque-action",
        expires_at=datetime.now(UTC) + timedelta(minutes=5),
        idempotency_key="stable-key",
        business_reference="opaque-business",
    )
    data.update(overrides)
    return NotificationRequest(**data)


def test_exactly_five_p0_registry_entries():
    registry = notification_registry()
    assert set(registry) == P0_TYPES
    assert len(registry) == 5
    assert all(row["maximum_priority"] == "P0" for row in registry.values())


def test_arbitrary_type_cannot_be_p0():
    with pytest.raises(ValueError):
        request(notification_type="ARBITRARY").validate()


def test_request_requires_aasf_source_and_future_expiry():
    with pytest.raises(ValueError):
        request(source_architecture="WORE").validate()
    with pytest.raises(ValueError):
        request(expires_at=datetime.now(UTC) - timedelta(seconds=1)).validate()


def test_click_is_navigation_only_and_expired_states_non_actionable():
    now = datetime.now(UTC)
    future = now + timedelta(minutes=1)
    assert notification_click_effect(
        authenticated=True, approval_status="PENDING", now=now, expires_at=future
    )
    assert notification_click_effect(
        authenticated=True, approval_status="APPROVED", now=now, expires_at=future
    )
    for status in ("EXPIRED", "REJECTED", "SUPERSEDED", "RESOLVED", "FORGED"):
        assert not notification_click_effect(
            authenticated=True, approval_status=status, now=now, expires_at=future
        )
    assert not notification_click_effect(
        authenticated=False, approval_status="PENDING", now=now, expires_at=future
    )


def test_feedback_only_accepts_known_informational_states():
    for state in (
        "ACCEPTED",
        "PROVIDER_ACCEPTED",
        "FAILED_FINAL",
        "SUPPRESSED",
        "EXPIRED",
        "CANCELLED",
    ):
        assert feedback_is_audit_only(state)
    with pytest.raises(ValueError):
        feedback_is_audit_only("APPROVED")


def test_uncertain_retry_preserves_idempotency_key():
    assert retry_key("same-key") == "same-key"


def test_d44_channel_disable_and_os_permission_are_respected():
    result = p0_channel_decision(
        push_enabled=False,
        os_push_permission=True,
        in_app_enabled=True,
        quiet_hours=False,
        audited_quiet_hours_bypass=False,
    )
    assert result["p0_push_suppressed"] is True
    assert result["in_app_eligible"] is True
    assert result["automatic_channel_escalation"] is False
    assert result["action_unblocked"] is False
    assert result["feedback_state"] == "SUPPRESSED"


def test_d44_quiet_hours_bypass_only_when_push_otherwise_allowed():
    assert (
        p0_channel_decision(
            push_enabled=True,
            os_push_permission=True,
            in_app_enabled=True,
            quiet_hours=True,
            audited_quiet_hours_bypass=True,
            quiet_hours_policy_reference="approved-policy",
        )["push_eligible"]
        is True
    )
    assert (
        p0_channel_decision(
            push_enabled=True,
            os_push_permission=False,
            in_app_enabled=True,
            quiet_hours=True,
            audited_quiet_hours_bypass=True,
        )["push_eligible"]
        is False
    )


def test_notification_cancel_does_not_cancel_business_action():
    result = cancellation_scope(business_reference="opaque")
    assert result["notification_only"] is True
    assert result["business_action_cancelled"] is False


def test_outbox_values_are_stable_and_pending():
    values = outbox_values(request(), event_id="event-1")
    assert values["event_id"] == "event-1"
    assert values["idempotency_key"] == "stable-key"
    assert values["status"] == "PENDING"


def test_notification_rejects_otp_and_full_identifier_in_text():
    with pytest.raises(ValueError):
        request(safe_message="Your code is 123456").validate()
    with pytest.raises(ValueError):
        request(safe_message="Account 1234567890123456 needs review").validate()


def test_default_deny_unregistered_non_p0_notification_type():
    with pytest.raises(ValueError):
        request(notification_type="GENERIC_NOTICE", priority_class="P2").validate()


def test_expired_pending_notification_reference_is_non_actionable():
    now = datetime.now(UTC)
    assert not notification_click_effect(
        authenticated=True,
        approval_status="PENDING",
        now=now,
        expires_at=now - timedelta(seconds=1),
    )


def test_d44_quiet_hours_bypass_requires_policy_reference():
    result = p0_channel_decision(
        push_enabled=True,
        os_push_permission=True,
        in_app_enabled=True,
        quiet_hours=True,
        audited_quiet_hours_bypass=True,
    )
    assert result["push_eligible"] is False
    result = p0_channel_decision(
        push_enabled=True,
        os_push_permission=True,
        in_app_enabled=True,
        quiet_hours=True,
        audited_quiet_hours_bypass=True,
        quiet_hours_policy_reference="policy-ref",
    )
    assert result["push_eligible"] is True
    assert result["quiet_hours_bypass_audited"] is True
