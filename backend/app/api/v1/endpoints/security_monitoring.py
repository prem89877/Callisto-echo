"""Prompt 11 admin-only security dashboard and incident operations API."""

from datetime import UTC, datetime, timedelta
from typing import Any, Literal
from uuid import UUID

from fastapi import APIRouter, HTTPException, Query, Request, Response
from pydantic import BaseModel, Field
from sqlalchemy import desc, select

from app.aisl.security_monitoring import (
    ForensicCipher,
    IncidentAdapters,
    IncidentAssessment,
    IncidentStatus,
    advance_incident_status,
    decrypt_forensic_evidence,
    execute_incident_action,
    monitoring_metrics,
    open_incident,
    record_detection_review,
)
from app.api.deps import CurrentUserDep, DbSessionDep
from app.db.models.aisl_security_monitoring import AislSecurityAlert, AislSecurityIncident
from app.security.admin_access import AdminAccessDenied, validate_admin_grant

router = APIRouter(prefix="/security-monitoring", tags=["security-monitoring"])


class IncidentTriageBody(BaseModel):
    confidence: int = Field(ge=0, le=100)
    impact: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]
    blast_radius: dict = Field(default_factory=dict)
    affected_users: list[str] = Field(default_factory=list, max_length=500)
    affected_agents: list[str] = Field(default_factory=list, max_length=500)
    affected_tools: list[str] = Field(default_factory=list, max_length=500)
    data_exposure: bool = False
    active_workflow_risk: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL", "UNKNOWN"] = "UNKNOWN"


class IncidentActionBody(BaseModel):
    action: str = Field(min_length=1, max_length=64, pattern=r"^[A-Z_]+$")
    target_ref: str | None = Field(default=None, max_length=256)


class IncidentStatusBody(BaseModel):
    status: IncidentStatus


class DetectionReviewBody(BaseModel):
    threat_type: str = Field(min_length=2, max_length=96, pattern=r"^[A-Z][A-Z0-9_]+$")
    label: Literal["TP", "FP", "TN", "FN"]
    event_id: UUID | None = None
    evidence_ref: str | None = Field(default=None, max_length=256, pattern=r"^[A-Za-z0-9_.:/-]+$")


async def _require_admin(request: Request, user: Any, operation: str) -> None:
    """Require a trusted, short-lived, MFA-backed admin grant; never trust user metadata."""
    provider = getattr(request.app.state, "aasf_admin_policy_provider", None)
    if provider is None:
        raise HTTPException(503, detail={"code": "trusted_admin_policy_unavailable"})
    try:
        grant = await provider.grant_for(
            actor_user_id=user.id, operation=operation, subject_user_id=None
        )
    except Exception:
        raise HTTPException(503, detail={"code": "trusted_admin_policy_unavailable"}) from None
    try:
        validate_admin_grant(
            grant,
            actor_user_id=user.id,
            operation=operation,
            subject_user_id=None,
            authentication_level=user.authentication_level,
        )
    except AdminAccessDenied:
        raise HTTPException(403, detail={"code": "security_monitoring_admin_required"}) from None


@router.get("/dashboard")
async def dashboard(
    request: Request,
    user: CurrentUserDep,
    session: DbSessionDep,
    window_hours: int = Query(default=24, ge=1, le=720),
) -> dict:
    await _require_admin(request, user, "view_security_monitoring")
    return await monitoring_metrics(
        session, since=datetime.now(UTC) - timedelta(hours=window_hours)
    )


@router.get("/alerts")
async def list_alerts(
    request: Request,
    user: CurrentUserDep,
    session: DbSessionDep,
    status: Literal["OPEN", "ACKNOWLEDGED", "RESOLVED", "SUPPRESSED"] | None = None,
    limit: int = Query(default=50, ge=1, le=200),
) -> list[dict]:
    await _require_admin(request, user, "view_security_monitoring")
    stmt = select(AislSecurityAlert).order_by(desc(AislSecurityAlert.last_seen_at)).limit(limit)
    if status:
        stmt = stmt.where(AislSecurityAlert.status == status)
    rows = (await session.execute(stmt)).scalars().all()
    return [
        {
            "alert_id": r.alert_id,
            "tenant_id": r.tenant_id,
            "threat_type": r.threat_type,
            "severity": r.severity,
            "status": r.status,
            "title": r.title,
            "summary": r.summary,
            "occurrence_count": r.occurrence_count,
            "event_ids": r.event_ids,
            "first_seen_at": r.first_seen_at.isoformat(),
            "last_seen_at": r.last_seen_at.isoformat(),
            "resolved_at": r.resolved_at.isoformat() if r.resolved_at else None,
        }
        for r in rows
    ]


@router.post("/alerts/{alert_id}/acknowledge")
async def acknowledge_alert(
    alert_id: UUID, request: Request, user: CurrentUserDep, session: DbSessionDep
) -> dict:
    await _require_admin(request, user, "manage_security_incidents")
    alert = (
        await session.execute(
            select(AislSecurityAlert).where(AislSecurityAlert.alert_id == str(alert_id))
        )
    ).scalar_one_or_none()
    if alert is None:
        raise HTTPException(404, detail={"code": "security_alert_not_found"})
    if alert.status == "OPEN":
        alert.status = "ACKNOWLEDGED"
    await session.commit()
    return {"alert_id": alert.alert_id, "status": alert.status}


@router.post("/alerts/{alert_id}/resolve")
async def resolve_alert(
    alert_id: UUID, request: Request, user: CurrentUserDep, session: DbSessionDep
) -> dict:
    await _require_admin(request, user, "manage_security_incidents")
    alert = (
        await session.execute(
            select(AislSecurityAlert).where(AislSecurityAlert.alert_id == str(alert_id))
        )
    ).scalar_one_or_none()
    if alert is None:
        raise HTTPException(404, detail={"code": "security_alert_not_found"})
    alert.status, alert.resolved_at = "RESOLVED", datetime.now(UTC)
    await session.commit()
    return {"alert_id": alert.alert_id, "status": alert.status}


@router.post("/reviews")
async def review_detection(
    body: DetectionReviewBody, request: Request, user: CurrentUserDep, session: DbSessionDep
) -> dict:
    await _require_admin(request, user, "review_security_alerts")
    try:
        row = await record_detection_review(
            session,
            threat_type=body.threat_type,
            review_label=body.label,
            reviewer_user_id=str(user.id),
            event_id=str(body.event_id) if body.event_id else None,
            evidence_ref=body.evidence_ref,
        )
    except ValueError as exc:
        raise HTTPException(422, detail={"code": str(exc)}) from None
    await session.commit()
    return {
        "review_id": row.review_id,
        "threat_type": row.threat_type,
        "label": row.review_label,
        "event_id": row.event_id,
    }


@router.get("/incidents")
async def list_incidents(
    request: Request,
    user: CurrentUserDep,
    session: DbSessionDep,
    status: IncidentStatus | None = None,
    limit: int = Query(default=50, ge=1, le=200),
) -> list[dict]:
    await _require_admin(request, user, "view_security_monitoring")
    stmt = select(AislSecurityIncident).order_by(desc(AislSecurityIncident.opened_at)).limit(limit)
    if status:
        stmt = stmt.where(AislSecurityIncident.status == status.value)
    rows = (await session.execute(stmt)).scalars().all()
    return [
        {
            "incident_id": r.incident_id,
            "alert_id": r.alert_id,
            "tenant_id": r.tenant_id,
            "severity": r.severity,
            "status": r.status,
            "threat_confidence": r.threat_confidence,
            "impact": r.impact,
            "blast_radius": r.blast_radius,
            "affected_users": r.affected_users,
            "affected_agents": r.affected_agents,
            "affected_tools": r.affected_tools,
            "data_exposure": r.data_exposure,
            "active_workflow_risk": r.active_workflow_risk,
            "opened_at": r.opened_at.isoformat(),
            "closed_at": r.closed_at.isoformat() if r.closed_at else None,
        }
        for r in rows
    ]


@router.post("/alerts/{alert_id}/triage")
async def triage_alert(
    alert_id: UUID,
    body: IncidentTriageBody,
    request: Request,
    user: CurrentUserDep,
    session: DbSessionDep,
) -> dict:
    await _require_admin(request, user, "manage_security_incidents")
    alert = (
        await session.execute(
            select(AislSecurityAlert).where(AislSecurityAlert.alert_id == str(alert_id))
        )
    ).scalar_one_or_none()
    if alert is None:
        raise HTTPException(404, detail={"code": "security_alert_not_found"})
    assessment = IncidentAssessment(
        body.confidence,
        body.impact,
        body.blast_radius,
        tuple(body.affected_users),
        tuple(body.affected_agents),
        tuple(body.affected_tools),
        body.data_exposure,
        body.active_workflow_risk,
    )
    incident = await open_incident(session, alert=alert, assessment=assessment)
    await session.commit()
    return {
        "incident_id": incident.incident_id,
        "alert_id": incident.alert_id,
        "severity": incident.severity,
        "status": incident.status,
    }


@router.post("/incidents/{incident_id}/actions")
async def incident_action(
    incident_id: UUID,
    body: IncidentActionBody,
    request: Request,
    user: CurrentUserDep,
    session: DbSessionDep,
) -> dict:
    await _require_admin(request, user, "manage_security_incidents")
    incident = (
        await session.execute(
            select(AislSecurityIncident).where(AislSecurityIncident.incident_id == str(incident_id))
        )
    ).scalar_one_or_none()
    if incident is None:
        raise HTTPException(404, detail={"code": "security_incident_not_found"})
    if incident.status == IncidentStatus.CLOSED.value:
        raise HTTPException(409, detail={"code": "incident_closed"})
    adapters: IncidentAdapters | None = getattr(request.app.state, "aisl_incident_adapters", None)
    if adapters is None:
        raise HTTPException(503, detail={"code": "incident_owner_adapters_unavailable"})
    try:
        action = await execute_incident_action(
            session,
            incident_id=incident.incident_id,
            action=body.action,
            adapters=adapters,
            target_ref=body.target_ref,
        )
    except ValueError:
        raise HTTPException(422, detail={"code": "invalid_incident_action"}) from None
    except RuntimeError:
        raise HTTPException(
            503, detail={"code": "incident_action_not_available_or_not_authorized"}
        ) from None
    await session.commit()
    return {
        "action_id": action.action_id,
        "action_type": action.action_type,
        "owner_system": action.owner_system,
        "outcome": action.outcome,
        "request_ref": action.request_ref,
    }


@router.post("/incidents/{incident_id}/status")
async def update_incident_status(
    incident_id: UUID,
    body: IncidentStatusBody,
    request: Request,
    user: CurrentUserDep,
    session: DbSessionDep,
) -> dict:
    await _require_admin(request, user, "manage_security_incidents")
    incident = (
        await session.execute(
            select(AislSecurityIncident).where(AislSecurityIncident.incident_id == str(incident_id))
        )
    ).scalar_one_or_none()
    if incident is None:
        raise HTTPException(404, detail={"code": "security_incident_not_found"})
    try:
        await advance_incident_status(session, incident, body.status)
    except ValueError:
        raise HTTPException(409, detail={"code": "invalid_incident_transition"}) from None
    await session.commit()
    return {"incident_id": incident.incident_id, "status": incident.status}


@router.get("/incidents/{incident_id}/evidence/{evidence_id}")
async def retrieve_forensic_evidence(
    incident_id: UUID,
    evidence_id: UUID,
    request: Request,
    user: CurrentUserDep,
    session: DbSessionDep,
) -> Response:
    await _require_admin(request, user, "view_forensic_evidence")
    incident = (
        await session.execute(
            select(AislSecurityIncident).where(AislSecurityIncident.incident_id == str(incident_id))
        )
    ).scalar_one_or_none()
    if incident is None:
        raise HTTPException(404, detail={"code": "security_incident_not_found"})
    try:
        cipher = ForensicCipher.from_environment()
        payload = await decrypt_forensic_evidence(
            session,
            incident_id=str(incident_id),
            evidence_id=str(evidence_id),
            cipher=cipher,
            actor_user_id=str(user.id),
        )
        await session.commit()
    except LookupError:
        raise HTTPException(
            404, detail={"code": "forensic_evidence_not_found_or_expired"}
        ) from None
    except (RuntimeError, ValueError):
        raise HTTPException(503, detail={"code": "forensic_evidence_unavailable"}) from None
    return Response(
        content=payload,
        media_type="application/octet-stream",
        headers={
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
            "Content-Disposition": "attachment; filename=forensic-evidence.bin",
        },
    )
