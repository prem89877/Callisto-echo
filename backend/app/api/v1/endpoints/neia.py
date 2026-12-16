"""NEIA: administrator-only CIMS capability review management, and the web-app handoff notice.

Review management is owner-controlled (decision 2): only an administrator holding a trusted,
short-lived, MFA-backed admin grant for the operation ``manage_cims_capability_reviews`` may
create, edit, approve or expire reviews. Ordinary users get 403. Unavailable admin policy
fails closed (503). ``cims_capability_reviews`` is closed to signed-in users by RLS, so these
routes use the backend's own session (``DbSessionDep``).

``GET /neia/handoff-status`` (any signed-in user, own rows only) is the non-sensitive notice
for the web app (decision 4): it only reports that a human step is required / completed, built
from the user's own ``neia.handoff`` audit rows. It never carries OTPs, passwords, cookies,
tokens or page content.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, Literal

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select

from app.api.deps import DbSessionDep, SensitiveUserDep, UserDbSessionDep
from app.db.models.neia_capability_review import CapabilityReviewRow
from app.db.models.user_data import AuditLog
from app.neia.review_store import (
    ReviewConflictError,
    ReviewNotFoundError,
    approve_review,
    create_review,
    expire_review,
    expire_stale_reviews,
    list_reviews,
    update_review,
)
from app.neia.security import NEIASecurityError
from app.security.admin_access import AdminAccessDenied, validate_admin_grant
from app.security.audit import record_access

router = APIRouter(prefix="/neia", tags=["neia"])

ADMIN_OPERATION = "manage_cims_capability_reviews"


class _Body(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ReviewCreateBody(_Body):
    provider_ref: str = Field(min_length=6, max_length=200)
    origin: str = Field(min_length=8, max_length=300)
    automation: Literal["allowed", "manual_only", "prohibited", "restricted", "unknown"]
    route: Literal["api", "browser", "manual", "unsupported"]
    allowed_operations: list[str] = Field(default_factory=list, max_length=50)
    restricted_operations: list[str] = Field(default_factory=list, max_length=50)
    required_authentication: list[str] = Field(default_factory=list, max_length=50)
    human_steps: list[str] = Field(default_factory=list, max_length=50)
    limitations: list[str] = Field(default_factory=list, max_length=50)
    policy_reference: str | None = Field(default=None, max_length=300)


class ReviewUpdateBody(_Body):
    """Any field may change; any change voids the old review (back to ``pending``)."""

    provider_ref: str | None = Field(default=None, min_length=6, max_length=200)
    origin: str | None = Field(default=None, min_length=8, max_length=300)
    automation: Literal["allowed", "manual_only", "prohibited", "restricted", "unknown"] | None = (
        None
    )
    route: Literal["api", "browser", "manual", "unsupported"] | None = None
    allowed_operations: list[str] | None = Field(default=None, max_length=50)
    restricted_operations: list[str] | None = Field(default=None, max_length=50)
    required_authentication: list[str] | None = Field(default=None, max_length=50)
    human_steps: list[str] | None = Field(default=None, max_length=50)
    limitations: list[str] | None = Field(default=None, max_length=50)
    policy_reference: str | None = Field(default=None, max_length=300)


async def _require_admin(request: Request, user: Any) -> None:
    provider = getattr(request.app.state, "aasf_admin_policy_provider", None)
    if provider is None:
        raise HTTPException(503, detail={"code": "trusted_admin_policy_unavailable"})
    try:
        grant = await provider.grant_for(
            actor_user_id=user.id, operation=ADMIN_OPERATION, subject_user_id=None
        )
    except Exception:
        raise HTTPException(503, detail={"code": "trusted_admin_policy_unavailable"}) from None
    try:
        validate_admin_grant(
            grant,
            actor_user_id=user.id,
            operation=ADMIN_OPERATION,
            subject_user_id=None,
            authentication_level=user.authentication_level,
        )
    except AdminAccessDenied:
        raise HTTPException(403, detail={"code": "neia_review_admin_required"}) from None


def _view(row: CapabilityReviewRow) -> dict[str, Any]:
    return {
        "id": str(row.id),
        "provider_ref": row.provider_ref,
        "origin": row.origin,
        "automation": row.automation,
        "route": row.route,
        "allowed_operations": row.allowed_operations,
        "restricted_operations": row.restricted_operations,
        "required_authentication": row.required_authentication,
        "human_steps": row.human_steps,
        "limitations": row.limitations,
        "policy_reference": row.policy_reference,
        "review_status": row.review_status,
        "reviewed_at": row.reviewed_at.isoformat() if row.reviewed_at else None,
        "reviewed_by": str(row.reviewed_by) if row.reviewed_by else None,
    }


async def _audit(request: Request, user: Any, op: str, review_id: Any, outcome: str) -> None:
    await record_access(
        getattr(request.app.state, "db_session_factory", None),
        user_id=user.id,
        action=f"neia.capability_review.{op}",
        resource_type="cims_capability_review",
        resource_id=str(review_id),
        outcome="success" if outcome == "success" else "error",
        details={"operation": op},
    )


async def _run(request: Request, user: Any, op: str, review_id: Any, call: Any) -> dict[str, Any]:
    try:
        row = await call()
    except NEIASecurityError as error:
        await _audit(request, user, op, review_id, "error")
        raise HTTPException(422, detail={"code": error.code}) from None
    except ReviewNotFoundError:
        raise HTTPException(404, detail={"code": "review_not_found"}) from None
    except ReviewConflictError:
        await _audit(request, user, op, review_id, "error")
        raise HTTPException(409, detail={"code": "reviewed_record_exists_for_origin"}) from None
    await _audit(request, user, op, row.id, "success")
    return _view(row)


@router.get("/capability-reviews")
async def reviews(
    request: Request, user: SensitiveUserDep, session: DbSessionDep
) -> list[dict[str, Any]]:
    await _require_admin(request, user)
    return [_view(row) for row in await list_reviews(session)]


@router.post("/capability-reviews", status_code=201)
async def create(
    body: ReviewCreateBody, request: Request, user: SensitiveUserDep, session: DbSessionDep
) -> dict[str, Any]:
    await _require_admin(request, user)
    return await _run(
        request, user, "create", "new", lambda: create_review(session, body.model_dump())
    )


@router.put("/capability-reviews/{review_id}")
async def update(
    review_id: uuid.UUID,
    body: ReviewUpdateBody,
    request: Request,
    user: SensitiveUserDep,
    session: DbSessionDep,
) -> dict[str, Any]:
    await _require_admin(request, user)
    changes = body.model_dump(exclude_unset=True)
    return await _run(
        request, user, "update", review_id, lambda: update_review(session, review_id, changes)
    )


@router.post("/capability-reviews/{review_id}/approve")
async def approve(
    review_id: uuid.UUID, request: Request, user: SensitiveUserDep, session: DbSessionDep
) -> dict[str, Any]:
    """The only way a record becomes ``reviewed`` (sets reviewed_at now and reviewed_by)."""
    await _require_admin(request, user)
    return await _run(
        request,
        user,
        "approve",
        review_id,
        lambda: approve_review(session, review_id, reviewer=user.id),
    )


@router.post("/capability-reviews/{review_id}/expire")
async def expire(
    review_id: uuid.UUID, request: Request, user: SensitiveUserDep, session: DbSessionDep
) -> dict[str, Any]:
    await _require_admin(request, user)
    return await _run(
        request, user, "expire", review_id, lambda: expire_review(session, review_id)
    )


@router.post("/capability-reviews-expire-stale")
async def expire_stale(request: Request, user: SensitiveUserDep) -> dict[str, int]:
    await _require_admin(request, user)
    factory = request.app.state.db_session_factory
    count = await expire_stale_reviews(factory)
    await _audit(request, user, "expire_stale", "batch", "success")
    return {"expired": count}


_HANDOFF_STATE = {
    "pending": "human_required",
    "resumed": "completed",
    "failed": "failed",
    "blocked": "blocked",
}


class HandoffNotice(BaseModel):
    state: Literal["human_required", "completed", "failed", "blocked"]
    run_id: str | None
    correlation_id: str | None
    at: datetime


@router.get("/handoff-status")
async def handoff_status(user: SensitiveUserDep, session: UserDbSessionDep) -> list[HandoffNotice]:
    """Latest handoff notices of the signed-in user. State only: no page data, no secrets."""
    rows = (
        await session.execute(
            select(AuditLog)
            .where(AuditLog.user_id == user.id, AuditLog.action == "neia.handoff")
            .order_by(AuditLog.created_at.desc())
            .limit(20)
        )
    ).scalars()
    notices = []
    for row in rows:
        details = row.details if isinstance(row.details, dict) else {}
        state = _HANDOFF_STATE.get(str(details.get("neia_outcome")))
        if state is None:
            continue
        notices.append(
            HandoffNotice(
                state=state,  # type: ignore[arg-type]
                run_id=details.get("run_id"),
                correlation_id=details.get("correlation_id"),
                at=row.created_at,
            )
        )
    return notices
