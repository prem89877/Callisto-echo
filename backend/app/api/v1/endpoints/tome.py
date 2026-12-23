"""TOME API. Identity always comes from the verified token; all access is owner-scoped.

Optional app-state ports (none is installed today):
* ``tome_authorizer``: AASF adapter, ``async allows(user_id, action) -> bool``.
* ``tome_external_verifier``: CIMS adapter, ``async verify(user_id, data) -> bool``.
  Without it, linking a Google object is refused.
"""

import uuid
from typing import Annotated, Protocol

from fastapi import APIRouter, Depends, Header, Query, Request, Response

from app.api.deps import CurrentUserDep, SensitiveUserDep, UserDbSessionDep
from app.core.exceptions import AppError
from app.tome.models import Category, SavedFilter, SyncConflict, SyncState, Tag
from app.tome.schemas import (
    ConflictOut,
    ConflictResolveIn,
    HistoryOut,
    LinkedTaskCreate,
    NamedOut,
    NameIn,
    SavedFilterIn,
    SavedFilterOut,
    SyncStatusOut,
    TaskCreate,
    TaskFilter,
    TaskListQuery,
    TaskOut,
    TaskPage,
    TaskUpdate,
    VersionIn,
)
from app.tome.service import Action, TomeService


class TaskAuthorizationPort(Protocol):
    async def allows(self, user_id: uuid.UUID, action: str) -> bool: ...


class ExternalReferenceVerifierPort(Protocol):
    async def verify(self, user_id: uuid.UUID, data: LinkedTaskCreate) -> bool: ...


def _service(user: CurrentUserDep, session: UserDbSessionDep) -> TomeService:
    return TomeService(session, user.id)


Service = Annotated[TomeService, Depends(_service)]
Limit = Annotated[int, Query(ge=1, le=100)]
Offset = Annotated[int, Query(ge=0, le=100_000)]

router = APIRouter(prefix="/tome", tags=["tome"])


async def _authorize(request: Request, user_id: uuid.UUID, action: str) -> None:
    port: TaskAuthorizationPort | None = getattr(request.app.state, "tome_authorizer", None)
    if port is not None and not await port.allows(user_id, action):
        raise AppError("This action is not allowed.", status_code=403, code="forbidden")


@router.post("/tasks", response_model=TaskOut, status_code=201)
async def create_task(
    data: TaskCreate,
    service: Service,
    request: Request,
    idempotency_key: Annotated[str, Header(min_length=8, max_length=128)],
) -> TaskOut:
    await _authorize(request, service.user_id, "task.create")
    return await service.create(data, idempotency_key)


@router.post("/tasks/linked", response_model=TaskOut, status_code=201)
async def link_task(data: LinkedTaskCreate, service: Service, request: Request) -> TaskOut:
    await _authorize(request, service.user_id, "task.link")
    verifier: ExternalReferenceVerifierPort | None = getattr(
        request.app.state, "tome_external_verifier", None
    )
    if verifier is None:
        raise AppError(
            "Linking Google items is not available yet.",
            status_code=503,
            code="google_link_unavailable",
        )
    if not await verifier.verify(service.user_id, data):
        raise AppError("This item cannot be linked.", status_code=403, code="forbidden")
    return await service.link_google(data)


@router.get("/tasks", response_model=TaskPage)
async def list_tasks(
    service: Service, request: Request, query: Annotated[TaskListQuery, Query()]
) -> TaskPage:
    await _authorize(request, service.user_id, "task.read")
    if query.saved_filter_id:
        saved = await service.get_filter(query.saved_filter_id)
        criteria = TaskFilter.model_validate(saved.criteria)
    else:
        criteria = TaskFilter(**query.model_dump(include=set(TaskFilter.model_fields)))
    items, total = await service.list_tasks(criteria, query.limit, query.offset)
    return TaskPage(items=items, total=total, limit=query.limit, offset=query.offset)


@router.get("/tasks/{task_uid}", response_model=TaskOut)
async def get_task(task_uid: uuid.UUID, service: Service, request: Request) -> TaskOut:
    await _authorize(request, service.user_id, "task.read")
    return await service.get(task_uid)


@router.patch("/tasks/{task_uid}", response_model=TaskOut)
async def update_task(
    task_uid: uuid.UUID, data: TaskUpdate, service: Service, request: Request
) -> TaskOut:
    await _authorize(request, service.user_id, "task.update")
    return await service.update(task_uid, data)


async def _act(
    request: Request, service: TomeService, task_uid: uuid.UUID, action: Action, data: VersionIn
) -> TaskOut:
    await _authorize(request, service.user_id, f"task.{action}")
    return await service.act(task_uid, action, data.expected_version)


@router.post("/tasks/{task_uid}/complete", response_model=TaskOut)
async def complete_task(
    task_uid: uuid.UUID, data: VersionIn, service: Service, request: Request
) -> TaskOut:
    return await _act(request, service, task_uid, "complete", data)


@router.post("/tasks/{task_uid}/archive", response_model=TaskOut)
async def archive_task(
    task_uid: uuid.UUID, data: VersionIn, service: Service, request: Request
) -> TaskOut:
    return await _act(request, service, task_uid, "archive", data)


@router.post("/tasks/{task_uid}/unarchive", response_model=TaskOut)
async def unarchive_task(
    task_uid: uuid.UUID, data: VersionIn, service: Service, request: Request
) -> TaskOut:
    return await _act(request, service, task_uid, "unarchive", data)


@router.post("/tasks/{task_uid}/delete", response_model=TaskOut)
async def delete_task(
    task_uid: uuid.UUID,
    data: VersionIn,
    service: Service,
    request: Request,
    _user: SensitiveUserDep,  # live session check for the destructive operation
) -> TaskOut:
    return await _act(request, service, task_uid, "delete", data)


@router.post("/tasks/{task_uid}/restore", response_model=TaskOut)
async def restore_task(
    task_uid: uuid.UUID, data: VersionIn, service: Service, request: Request
) -> TaskOut:
    return await _act(request, service, task_uid, "restore", data)


@router.get("/tasks/{task_uid}/history", response_model=list[HistoryOut])
async def task_history(
    task_uid: uuid.UUID,
    service: Service,
    request: Request,
    limit: Limit = 50,
    offset: Offset = 0,
) -> list[HistoryOut]:
    await _authorize(request, service.user_id, "task.read")
    return await service.history(task_uid, limit, offset)


def _named_routes(path: str, model: type[Category] | type[Tag]) -> None:
    async def index(service: Service, request: Request) -> list[NamedOut]:
        await _authorize(request, service.user_id, "task.read")
        return [NamedOut(id=r.id, name=r.name) for r in await service.list_owned(model)]

    async def create(data: NameIn, service: Service, request: Request) -> NamedOut:
        await _authorize(request, service.user_id, "task.organize")
        row = await service.create_named(model, data.name)
        return NamedOut(id=row.id, name=row.name)

    async def rename(
        item_id: uuid.UUID, data: NameIn, service: Service, request: Request
    ) -> NamedOut:
        await _authorize(request, service.user_id, "task.organize")
        row = await service.rename(model, item_id, data.name)
        return NamedOut(id=row.id, name=row.name)

    async def remove(item_id: uuid.UUID, service: Service, request: Request) -> Response:
        await _authorize(request, service.user_id, "task.organize")
        await service.delete_named(model, item_id)
        return Response(status_code=204)

    name = model.__tablename__
    router.add_api_route(f"/{path}", index, methods=["GET"], name=f"{name}_list")
    router.add_api_route(
        f"/{path}", create, methods=["POST"], status_code=201, name=f"{name}_create"
    )
    router.add_api_route(f"/{path}/{{item_id}}", rename, methods=["PATCH"], name=f"{name}_rename")
    router.add_api_route(
        f"/{path}/{{item_id}}", remove, methods=["DELETE"], status_code=204, name=f"{name}_delete"
    )


_named_routes("categories", Category)
_named_routes("tags", Tag)


def _filter_out(row: SavedFilter) -> SavedFilterOut:
    return SavedFilterOut(
        id=row.id, name=row.name, criteria=TaskFilter.model_validate(row.criteria)
    )


@router.get("/saved-filters", response_model=list[SavedFilterOut])
async def list_filters(service: Service, request: Request) -> list[SavedFilterOut]:
    await _authorize(request, service.user_id, "task.read")
    return [_filter_out(r) for r in await service.list_filters()]


@router.post("/saved-filters", response_model=SavedFilterOut, status_code=201)
async def create_filter(data: SavedFilterIn, service: Service, request: Request) -> SavedFilterOut:
    await _authorize(request, service.user_id, "task.organize")
    return _filter_out(await service.save_filter(data.name, data.criteria))


@router.put("/saved-filters/{filter_id}", response_model=SavedFilterOut)
async def update_filter(
    filter_id: uuid.UUID, data: SavedFilterIn, service: Service, request: Request
) -> SavedFilterOut:
    await _authorize(request, service.user_id, "task.organize")
    return _filter_out(await service.save_filter(data.name, data.criteria, filter_id))


@router.delete("/saved-filters/{filter_id}", status_code=204)
async def delete_filter(filter_id: uuid.UUID, service: Service, request: Request) -> Response:
    await _authorize(request, service.user_id, "task.organize")
    await service.delete_filter(filter_id)
    return Response(status_code=204)


# --- Google sync status and conflicts ------------------------------------------------

_SYNC_LABELS = {"gmail": "Gmail", "drive": "Google Drive", "calendar": "Google Calendar"}


def _sync_status(row: SyncState) -> SyncStatusOut:
    if row.error_code in ("scope_missing", "reauth_required", "not_permitted"):
        state = "reconnect_required"
    elif row.status in ("blocked", "error", "waiting"):
        state = "unavailable"
    elif row.status in ("running", "pending") or row.push_pending:
        state = "syncing"
    else:
        state = "ok" if row.last_success_at else "never_synced"
    return SyncStatusOut(
        source_label=_SYNC_LABELS[row.resource],
        state=state,
        last_success_at=row.last_success_at,
    )


def _conflict_out(row: SyncConflict) -> ConflictOut:
    return ConflictOut(
        id=row.id,
        task_uid=row.task_id,
        kind=row.kind,
        status=row.status,
        created_at=row.created_at,
    )


@router.get("/sync-status", response_model=list[SyncStatusOut])
async def sync_status(
    request: Request, service: Service
) -> list[SyncStatusOut]:
    await _authorize(request, service.user_id, "task.read")
    return [_sync_status(row) for row in await service.list_sync_states()]


@router.get("/conflicts", response_model=list[ConflictOut])
async def list_conflicts(
    request: Request,
    service: Service,
    limit: Limit = 25,
    offset: Offset = 0,
) -> list[ConflictOut]:
    await _authorize(request, service.user_id, "task.read")
    return [_conflict_out(row) for row in await service.list_conflicts(limit, offset)]


@router.post("/conflicts/{conflict_id}/resolve", response_model=ConflictOut)
async def resolve_conflict(
    conflict_id: uuid.UUID,
    body: ConflictResolveIn,
    request: Request,
    service: Service,
) -> ConflictOut:
    await _authorize(request, service.user_id, "task.update")
    return _conflict_out(await service.resolve_conflict(conflict_id, body.status))
