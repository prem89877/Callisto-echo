"""TOME search, reference and task-open routes.

Optional app-state ports (none is installed today): ``tome_authorizer``, ``tome_consent``,
``tome_aisl``, ``tome_ref_resolver``. Without AASF and consent, Google metadata is neither
searched nor shown, and a notification/search "open" is non-actionable.
"""

import uuid
from typing import Annotated, Literal

from fastapi import APIRouter, Query, Request
from pydantic import BaseModel

from app.api.deps import CurrentUserDep, UserDbSessionDep
from app.api.v1.endpoints.tome import _authorize
from app.core.exceptions import AppError
from app.tome.ports import authorized
from app.tome.references import ReferenceOut, ReferenceService
from app.tome.schemas import TaskOut
from app.tome.search import SearchPage, SearchQuery, SearchService
from app.tome.service import TomeService

router = APIRouter(prefix="/tome", tags=["tome"])


class OpenOut(BaseModel):
    state: Literal["available", "unavailable"]
    task: TaskOut | None = None


@router.get("/search", response_model=SearchPage)
async def search_tasks(
    request: Request,
    user: CurrentUserDep,
    session: UserDbSessionDep,
    query: Annotated[SearchQuery, Query()],
) -> SearchPage:
    await _authorize(request, user.id, "task.read")
    state = request.app.state
    service = SearchService(
        session,
        user.id,
        authorizer=getattr(state, "tome_authorizer", None),
        consent=getattr(state, "tome_consent", None),
        aisl=getattr(state, "tome_aisl", None),
    )
    return await service.search(query)


@router.get("/tasks/{task_uid}/open", response_model=OpenOut)
async def open_task(
    task_uid: uuid.UUID, request: Request, user: CurrentUserDep, session: UserDbSessionDep
) -> OpenOut:
    """Target of search and notification links. Read only; authorization is checked again.

    Missing, foreign, deleted, archived and refused all look the same.
    """
    port = getattr(request.app.state, "tome_authorizer", None)
    if not await authorized(port, user.id, "task.open"):
        return OpenOut(state="unavailable")
    try:
        task = await TomeService(session, user.id).get(task_uid)
    except AppError as exc:
        if exc.status_code != 404:
            raise
        return OpenOut(state="unavailable")
    if task.deleted_at or task.archived_at:
        return OpenOut(state="unavailable")
    return OpenOut(state="available", task=task)


@router.get("/tasks/{task_uid}/references", response_model=list[ReferenceOut])
async def task_references(
    task_uid: uuid.UUID, request: Request, user: CurrentUserDep, session: UserDbSessionDep
) -> list[ReferenceOut]:
    await _authorize(request, user.id, "task.read")
    service = ReferenceService(
        session, user.id, resolver=getattr(request.app.state, "tome_ref_resolver", None)
    )
    return await service.list_refs(task_uid)
