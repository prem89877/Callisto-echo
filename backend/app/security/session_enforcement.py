"""AASF fail-closed session enforcement (A7). Standard library only.

AASF decides and describes; it does not own run/checkpoint state (WORE) or notification
delivery (SREM). Audit details are sanitized with the stdlib ``forbidden_fields`` and
``redaction`` helpers (no database import) and contain no URLs, queries or secrets.
Audit ``outcome`` values match the ``audit_logs`` CHECK constraint: success | denied | error.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Literal

from app.security.forbidden_fields import strip_forbidden_keys
from app.security.redaction import redact_value
from app.services.session_health import (
    Condition,
    RecoveryCheck,
    SessionAssessment,
    SessionState,
    auth_required_status,
    recovery_blockers,
    sensitive_action_allowed,
)

AuditOutcome = Literal["success", "denied", "error"]

AUDIT_ACTION_BLOCKED = "browser_session.action_blocked"
AUDIT_ACTION_ALLOWED = "browser_session.gate_passed"
AUDIT_ACTION_RECOVERY = "browser_session.recovery_check"


def sanitize_details(details: dict[str, Any]) -> dict[str, Any]:
    """Strip forbidden keys and redact values. Stdlib only (no DB import)."""
    cleaned = redact_value(strip_forbidden_keys(details))
    return cleaned if isinstance(cleaned, dict) else {"truncated": True}


_RETRY_LATER = frozenset(
    {Condition.NETWORK_FAILURE, Condition.WEBSITE_OUTAGE, Condition.MAINTENANCE}
)


class SessionBlockedError(PermissionError):
    """Raised when the session gate blocks a browser action."""


@dataclass(frozen=True, slots=True)
class SessionDecision:
    allowed: bool
    session_status: str  # ACTIVE | AUTH_REQUIRED | UNKNOWN (AASF status interface for BREM)
    reason_code: str
    condition: str
    adapter_version: str | None
    wore_should_pause: bool  # WORE decides and owns the actual pause/checkpoint transition
    request_reauth_notification: bool  # only AASF raises this; SREM delivers it
    requires_user_intervention: bool
    external_action_outcome_unknown: bool = False

    def audit_details(self) -> dict[str, object]:
        return sanitize_details(
            {
                "allowed": self.allowed,
                "session_status": self.session_status,
                "reason_code": self.reason_code,
                "condition": self.condition,
                "adapter_version": self.adapter_version,
                "external_action_outcome_unknown": self.external_action_outcome_unknown,
            }
        )


def enforce_session(
    assessment: SessionAssessment,
    *,
    sensitive: bool = True,
    external_action_in_flight: bool = False,
) -> SessionDecision:
    """EXPIRED stops all website actions; UNKNOWN blocks sensitive ones (and any in-flight
    submitted action whose outcome is now uncertain); ACTIVE passes the gate only
    (independent action authorization still applies)."""
    expired = assessment.state is SessionState.EXPIRED
    unknown = assessment.state is SessionState.UNKNOWN
    outcome_unknown = external_action_in_flight and not sensitive_action_allowed(assessment)
    allowed = (
        sensitive_action_allowed(assessment) or (unknown and not sensitive)
    ) and not outcome_unknown
    return SessionDecision(
        allowed=allowed,
        session_status=auth_required_status(assessment),
        reason_code=assessment.reason_code,
        condition=assessment.condition.value,
        adapter_version=assessment.adapter_version,
        wore_should_pause=not allowed,
        request_reauth_notification=expired,
        requires_user_intervention=expired
        or (unknown and assessment.condition not in _RETRY_LATER),
        external_action_outcome_unknown=outcome_unknown,
    )


def require_active_session(assessment: SessionAssessment) -> None:
    """Raise unless deterministic session status is ACTIVE."""
    if not sensitive_action_allowed(assessment):
        raise SessionBlockedError(
            f"Sensitive browser action blocked: {auth_required_status(assessment)}"
        )


def notification_owner(assessment: SessionAssessment) -> str | None:
    """AASF only for confirmed expiry; delivery remains SREM-owned."""
    return "AASF" if assessment.state is SessionState.EXPIRED else None


def brem_may_create_session_notification(aasf_session_status: str) -> bool:
    """BREM must query AASF first and never duplicate an AUTH_REQUIRED notification."""
    return aasf_session_status != "AUTH_REQUIRED"


def reauth_dedupe_key(run_id: str, site: str) -> str:
    """Stable idempotency key so one expiry yields one SREM request per run and site."""
    return f"reauth:{run_id}:{site.lower()}"


def recovery_audit_details(
    assessment: SessionAssessment, check: RecoveryCheck
) -> dict[str, object]:
    blockers = recovery_blockers(assessment, check)
    return sanitize_details({"may_resume": not blockers, "blockers": list(blockers)})


def _outcome(allowed: bool) -> AuditOutcome:
    """allowed/gate_passed -> success, blocked -> denied (audit_logs CHECK constraint)."""
    return "success" if allowed else "denied"


def session_decision_audit(decision: SessionDecision) -> dict[str, object]:
    """Pure audit payload (action, outcome, details) for caller's stage()/record_access()."""
    return {
        "action": AUDIT_ACTION_ALLOWED if decision.allowed else AUDIT_ACTION_BLOCKED,
        "outcome": _outcome(decision.allowed),
        "details": decision.audit_details(),
    }


def recovery_audit(assessment: SessionAssessment, check: RecoveryCheck) -> dict[str, object]:
    """Pure recovery audit payload (action, outcome, details) for stage()/record_access()."""
    details = recovery_audit_details(assessment, check)
    return {
        "action": AUDIT_ACTION_RECOVERY,
        "outcome": _outcome(bool(details.get("may_resume"))),
        "details": details,
    }
