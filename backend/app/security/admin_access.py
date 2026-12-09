"""Fail-closed administrative authorization boundary (A11).

Role names and emergency approver taxonomy remain [VALIDATE WITH AASF]. A deployment
must inject a trusted server-side policy provider; user metadata is never authoritative.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Protocol
from uuid import UUID


@dataclass(frozen=True, slots=True)
class AdminGrant:
    actor_user_id: UUID
    role: str
    permitted_operations: frozenset[str]
    subject_user_id: UUID | None
    expires_at: datetime
    mfa_verified: bool
    emergency: bool = False
    emergency_approval_reference: str | None = None
    approver_user_id: UUID | None = None


class AdminPolicyProvider(Protocol):
    async def grant_for(self, *, actor_user_id: UUID, operation: str,
                        subject_user_id: UUID | None) -> AdminGrant | None: ...


class AdminAccessDenied(PermissionError):
    pass


def validate_admin_grant(grant: AdminGrant | None, *, actor_user_id: UUID,
                          operation: str, subject_user_id: UUID | None,
                          authentication_level: str,
                          now: datetime | None = None) -> AdminGrant:
    """Validate least privilege, MFA, expiry and separation-of-duties evidence."""
    instant = now or datetime.now(UTC)
    if grant is None:
        raise AdminAccessDenied("no trusted administrative grant")
    if grant.actor_user_id != actor_user_id or grant.subject_user_id != subject_user_id:
        raise AdminAccessDenied("administrative grant subject mismatch")
    if operation not in grant.permitted_operations:
        raise AdminAccessDenied("operation is outside the granted least-privilege scope")
    if authentication_level.lower() != "aal2" or not grant.mfa_verified:
        raise AdminAccessDenied("privileged operation requires verified MFA/AAL2")
    if grant.expires_at.tzinfo is None or grant.expires_at <= instant:
        raise AdminAccessDenied("administrative grant expired")
    if subject_user_id == actor_user_id and operation in {"change_privilege", "delete_account",
                                                          "export_all_user_data"}:
        raise AdminAccessDenied("separation of duties required for this operation")
    if grant.emergency:
        if not grant.emergency_approval_reference or not grant.approver_user_id:
            raise AdminAccessDenied("emergency access requires separate approver evidence")
        if grant.approver_user_id == actor_user_id:
            raise AdminAccessDenied("emergency access approver must be a different person")
    return grant
