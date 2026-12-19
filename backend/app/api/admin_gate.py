"""Admin gate for API routes: every attempt goes through ``authorize_admin_operation``.

The grant comes only from the trusted server-side policy provider on ``app.state`` (never from
user metadata). Each attempt writes an ALLOWED or DENIED ``administrative_access_events`` row,
committed in its own short session so a DENIED row survives the 403 and an audit failure
refuses the request (fail closed: no audit row, no access).
"""

from __future__ import annotations

from typing import Any

from fastapi import HTTPException, Request

from app.security.admin_access import AdminAccessDenied, AdminGrant, authorize_admin_operation

_UNAVAILABLE = {"code": "trusted_admin_policy_unavailable"}


async def require_admin_operation(
    request: Request, user: Any, operation: str, *, denied_code: str
) -> AdminGrant:
    provider = getattr(request.app.state, "aasf_admin_policy_provider", None)
    factory = getattr(request.app.state, "db_session_factory", None)
    if provider is None or factory is None:
        raise HTTPException(503, detail=dict(_UNAVAILABLE))
    try:
        async with factory() as session:
            try:
                grant = await authorize_admin_operation(
                    session,
                    provider,
                    actor_user_id=user.id,
                    operation=operation,
                    subject_user_id=None,
                    authentication_level=user.authentication_level,
                    reason=f"api:{operation}",
                )
            except AdminAccessDenied:
                await session.commit()  # keep the DENIED evidence row
                raise
            await session.commit()
            return grant
    except AdminAccessDenied:
        raise HTTPException(403, detail={"code": denied_code}) from None
    except Exception:
        raise HTTPException(503, detail=dict(_UNAVAILABLE)) from None
