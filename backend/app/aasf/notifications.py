"""AASF notification request boundary. Delivery remains exclusively in SREM."""

import re
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Final

P0_TYPES: Final[frozenset[str]] = frozenset(
    {
        "APPROVAL_REQUIRED",
        "STANDING_APPROVAL_REQUIRED",
        "REAUTH_REQUIRED",
        "SECURITY_CRITICAL",
        "ACCOUNT_SECURITY_CHANGE",
    }
)
ALLOWED_FEEDBACK: Final[frozenset[str]] = frozenset(
    {
        "ACCEPTED",
        "PROVIDER_ACCEPTED",
        "FAILED_FINAL",
        "SUPPRESSED",
        "EXPIRED",
        "CANCELLED",
    }
)
FORBIDDEN_KEYS: Final[frozenset[str]] = frozenset(
    {
        "password",
        "otp",
        "cvv",
        "token",
        "access_token",
        "refresh_token",
        "cookie",
        "session_cookie",
        "secret",
        "credential",
        "card_number",
        "payment_credentials",
    }
)


@dataclass(frozen=True, slots=True)
class NotificationRequest:
    source_architecture: str
    user_reference: str
    notification_type: str
    priority_class: str
    safe_title: str
    safe_message: str
    action_reference: str
    expires_at: datetime
    idempotency_key: str
    business_reference: str

    def validate(self) -> None:
        if self.source_architecture != "AASF":
            raise ValueError("AASF is the only confirmed approval notification producer")
        if not all(
            (
                self.user_reference,
                self.notification_type,
                self.safe_title,
                self.safe_message,
                self.action_reference,
                self.idempotency_key,
                self.business_reference,
            )
        ):
            raise ValueError("required notification request field missing")
        if self.priority_class not in {"P0", "P1", "P2", "P3"}:
            raise ValueError("invalid priority class")
        # Default-deny: this repository has only the five owner-confirmed AASF
        # notification identifiers. New identifiers require an explicit registry change.
        if self.notification_type not in P0_TYPES:
            raise ValueError("notification type is not registered; default-deny")
        if self.priority_class == "P0" and self.notification_type not in P0_TYPES:
            raise ValueError("P0 is restricted to the five registered AASF notification types")
        if self.expires_at.tzinfo is None or self.expires_at <= datetime.now(UTC):
            raise ValueError("notification expiry must be a future timezone-aware timestamp")
        if len(self.safe_title) > 160 or len(self.safe_message) > 500:
            raise ValueError("safe notification text exceeds contract limits")
        safe_text = (self.safe_title + " " + self.safe_message).lower()
        if any(word in safe_text for word in FORBIDDEN_KEYS):
            raise ValueError("notification text contains a prohibited secret field name")
        if re.search(r"(?<!\d)\d{6}(?!\d)", safe_text) or re.search(
            r"(?<!\d)\d{12,19}(?!\d)", safe_text
        ):
            raise ValueError("notification text resembles an OTP or full sensitive identifier")


def outbox_values(
    request: NotificationRequest, *, event_id: str, schema_version: str = "1.0"
) -> dict[str, object]:
    """Validated AASF-owned outbox row values; caller stages alongside business state."""
    request.validate()
    if not event_id:
        raise ValueError("stable event identity required")
    return {
        "event_id": event_id,
        "schema_version": schema_version,
        "source_architecture": request.source_architecture,
        "notification_type": request.notification_type,
        "priority_class": request.priority_class,
        "safe_title": request.safe_title,
        "safe_message": request.safe_message,
        "action_reference": request.action_reference,
        "business_reference": request.business_reference,
        "idempotency_key": request.idempotency_key,
        "expires_at": request.expires_at,
        "status": "PENDING",
        "attempts": 0,
    }


def feedback_is_audit_only(state: str) -> bool:
    """Feedback is an observation, never an authorization or approval signal."""
    if state not in ALLOWED_FEEDBACK:
        raise ValueError("unsupported SREM notification feedback state")
    return True


def notification_click_effect(
    *, authenticated: bool, approval_status: str, now: datetime, expires_at: datetime
) -> bool:
    """Return navigability only; this deliberately cannot approve or execute.

    Callers should pass the approval's authoritative expiry. Expired references are
    non-actionable even if a stale status field still says PENDING or APPROVED.
    """
    if not authenticated or approval_status.upper() not in {"PENDING", "APPROVED"}:
        return False
    if expires_at.tzinfo is None or now.tzinfo is None or now >= expires_at:
        return False
    return True


def retry_key(existing_key: str) -> str:
    """Uncertain dispatch is retried with the exact same logical idempotency key."""
    if not existing_key:
        raise ValueError("idempotency key required")
    return existing_key


def p0_channel_decision(
    *,
    push_enabled: bool,
    os_push_permission: bool,
    in_app_enabled: bool,
    quiet_hours: bool,
    audited_quiet_hours_bypass: bool,
    quiet_hours_policy_reference: str | None = None,
) -> dict[str, object]:
    """D44 decision evidence; actual preference/channel execution belongs to SREM.

    A quiet-hours bypass is accepted only with an explicit auditable policy reference.
    It never overrides an explicit channel disable or denied OS permission.
    """
    push_allowed = push_enabled and os_push_permission
    push_suppressed = not push_allowed
    bypass_valid = bool(audited_quiet_hours_bypass and quiet_hours_policy_reference)
    push_quiet_hours_allowed = push_allowed and (not quiet_hours or bypass_valid)
    return {
        "push_eligible": push_quiet_hours_allowed,
        "p0_push_suppressed": push_suppressed,
        "in_app_eligible": in_app_enabled,
        "automatic_channel_escalation": False,
        "action_unblocked": False,
        "feedback_state": "SUPPRESSED" if push_suppressed else None,
        "quiet_hours_bypass_audited": bool(quiet_hours and bypass_valid and push_allowed),
        "quiet_hours_policy_reference": quiet_hours_policy_reference
        if quiet_hours and bypass_valid and push_allowed
        else None,
    }


def cancellation_scope(
    *, business_reference: str, notification_only: bool = True
) -> dict[str, str | bool]:
    """Cancelling a notice never cancels its underlying business action."""
    if not business_reference:
        raise ValueError("business_reference required")
    return {
        "business_reference": business_reference,
        "notification_only": notification_only,
        "business_action_cancelled": False,
    }


def notification_registry() -> dict[str, dict[str, object]]:
    """D49 default-deny registry. Only these five rows are P0 eligible."""
    return {name: {"enabled": True, "maximum_priority": "P0"} for name in sorted(P0_TYPES)}
