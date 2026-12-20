"""Chat-turn screening endpoint (AISL G3): the production caller of ``screen_user_turn``.

Scope is deliberately narrow. This route only *screens* a user turn and reports the gate's
decision. There is no model call, no reply generation and no tool execution here (tools are
passed to the gate as empty sets; AASF alone authorizes actions). The output side
(``screen_output`` / output guard) is a separate item.

Identity: ``user_id`` is the verified token's ``sub`` and ``tenant_id`` comes from
``derive_tenant_id``; neither is ever read from the body, query, headers or ``user_metadata``.
User text is never logged and never copied into events (the gate stores IDs only).
"""

import uuid
from typing import Any, Final

from fastapi import APIRouter, Depends, Request, Response

from app.aisl.jailbreak.safe_response import ResponseKind
from app.aisl.types import AISLOutcome
from app.api.deps import AISLGateDep, CurrentUserDep, UserDbSessionDep
from app.core.exceptions import AppError
from app.db.models.user_data import ChatConversation
from app.schemas.chat import ChatTurnDecision, ChatTurnRequest
from app.schemas.common import ErrorResponse
from app.security.ownership import get_owned
from app.security.tenancy import derive_tenant_id


def _no_store(response: Response) -> None:
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"


router = APIRouter(prefix="/chat", tags=["chat"], dependencies=[Depends(_no_store)])

_ERRORS: Final[dict[int | str, dict[str, Any]]] = {
    401: {"model": ErrorResponse, "description": "Missing, invalid or expired access token."},
    403: {"model": ErrorResponse, "description": "Anonymous sessions may not use chat."},
    404: {"model": ErrorResponse, "description": "No such conversation for this user."},
    503: {"model": ErrorResponse, "description": "AI security inspection is unavailable."},
}

_PASSING_OUTCOMES: Final = frozenset({AISLOutcome.ALLOW, AISLOutcome.ALLOW_WITH_RESTRICTIONS})
_PASSING_KINDS: Final = frozenset({ResponseKind.PASS_THROUGH, ResponseKind.SAFE_COMPLETION})


def turn_is_allowed(decision: Any) -> bool:
    """True only when screening passed AND the audit event was recorded."""
    return (
        not decision.audit_failed
        and decision.assessment.outcome in _PASSING_OUTCOMES
        and decision.response.kind in _PASSING_KINDS
    )


@router.post(
    "/turns",
    response_model=ChatTurnDecision,
    summary="Screen one user chat turn (decision only, no model reply)",
    responses=_ERRORS,
)
async def screen_turn(
    request: Request,
    body: ChatTurnRequest,
    user: CurrentUserDep,
    gate: AISLGateDep,
    session: UserDbSessionDep,
) -> ChatTurnDecision:
    # Anonymous sign-ins are denied: a throw-away identity makes per-user risk history and
    # audit attribution meaningless. Decided before any gate or database work.
    if user.is_anonymous:
        raise AppError(
            "Chat is not available to anonymous sessions.",
            status_code=403,
            code="anonymous_not_allowed",
        )

    created = False
    if body.conversation_id is None:
        conversation = ChatConversation(id=uuid.uuid4(), user_id=user.id)
        session.add(conversation)
        await session.flush()
        conversation_id = conversation.id
        created = True
    else:
        # Missing and foreign conversations are indistinguishable (404), and no event is
        # recorded in either case, so another user's history is never touched.
        owned = await get_owned(session, ChatConversation, body.conversation_id, user.id)
        if owned is None:
            raise AppError("Conversation not found.", status_code=404, code="not_found")
        conversation_id = owned.id

    decision = await gate.screen_user_turn(
        body.text,
        conversation_id=str(conversation_id),
        run_id=getattr(request.state, "request_id", None),
        allowed_tools=frozenset(),
        requested_tools=(),
        tenant_id=derive_tenant_id(user),
        user_id=str(user.id),
    )

    if created:
        if decision.audit_failed:
            await session.rollback()  # no audit record, so no new conversation either
        else:
            await session.commit()

    outcome = decision.assessment.outcome
    kind = decision.response.kind
    audit_failed = decision.audit_failed
    allowed = turn_is_allowed(decision)
    # A failed audit write always holds the turn, whatever the assessment said.
    if audit_failed:
        kind = ResponseKind.HOLD
    return ChatTurnDecision(
        conversation_id=conversation_id,
        outcome=str(outcome),
        response_kind=str(kind),
        turn_allowed=allowed,
        audit_failed=audit_failed,
        user_message=None if audit_failed else decision.response.user_message,
    )


__all__ = ["router"]
