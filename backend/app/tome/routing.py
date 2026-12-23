"""Storage routing: Google-native items stay in Google, everything else stays in TOME.

A Google item never falls back to an internal task: if the connector is unavailable the
operation fails with a safe state.
"""

import uuid
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from typing import Any, Literal

from app.tome.connector import Capability, ConnectorError, GoogleConnector, ObjectMeta
from app.tome.schemas import LinkedTaskCreate, TaskCreate, TaskOut
from app.tome.service import TomeService

Origin = Literal["gmail", "drive", "calendar", "custom"]


class Store(StrEnum):
    GMAIL = "gmail"
    DRIVE = "drive"
    CALENDAR = "calendar"
    INTERNAL = "internal"


_KINDS = {
    Store.GMAIL: ("gmail_message", "gmail_thread"),
    Store.DRIVE: ("drive_file",),
    Store.CALENDAR: ("calendar_event",),
}


@dataclass(frozen=True, slots=True)
class RoutingItem:
    origin: Origin
    scheduled_at: datetime | None = None  # a date *and time*; date-only ``due_on`` is not it


def classify(item: RoutingItem) -> Store:
    """Gmail and Drive items stay there; calendar and date/time items go to Calendar.

    UNRESOLVED (source conflict): "custom reminders" are listed as CALLISTO ECHO tasks,
    while "date/time-based scheduled tasks" are listed as Google Calendar items. A custom
    reminder with a date and time follows the second, more specific, rule.
    """
    if item.origin == "gmail":
        return Store.GMAIL
    if item.origin == "drive":
        return Store.DRIVE
    if item.origin == "calendar" or item.scheduled_at is not None:
        return Store.CALENDAR
    return Store.INTERNAL


class TaskRouter:
    def __init__(self, service: TomeService, connector: GoogleConnector) -> None:
        self.service = service
        self.connector = connector

    async def create(
        self,
        item: RoutingItem,
        data: TaskCreate,
        *,
        idempotency_key: str,
        account_ref: str | None = None,
        content: dict[str, Any] | None = None,
    ) -> TaskOut:
        """``content`` goes to Google through CIMS and is never written to TOME."""
        store = classify(item)
        if store is Store.INTERNAL:
            return await self.service.create(data, idempotency_key)
        if not account_ref:
            raise ConnectorError("account_required")
        payload = dict(content or {})
        payload["title"] = data.title
        if data.description is not None:
            payload["description"] = data.description
        if item.scheduled_at is not None:
            payload["scheduled_at"] = item.scheduled_at.isoformat()
        reply = await self.connector.call(
            user_id=self.service.user_id,
            account_ref=account_ref,
            resource=store.value,
            capability=Capability.CREATE,
            payload=payload,
            idempotency_key=idempotency_key,
        )
        meta = ObjectMeta.parse(reply, require_time=False)
        if meta.object_kind not in _KINDS[store]:
            raise ConnectorError("invalid_response")
        return await self.service.link_google(
            LinkedTaskCreate(
                account_ref=account_ref,
                object_kind=meta.object_kind,
                external_id=meta.external_id,
                content_hash=meta.content_hash,
                priority=data.priority,
                status=data.status,
                category_id=data.category_id,
                tag_ids=data.tag_ids,
            )
        )

    async def change_google_object(
        self,
        task_id: uuid.UUID,
        *,
        idempotency_key: str,
        content: dict[str, Any] | None = None,
        delete: bool = False,
    ) -> bool:
        """Update or delete the object in Google, then record metadata in the sidecar."""
        await self.service.get(task_id)  # ownership check
        link = await self.service.get_link(task_id)
        if link is None:
            raise ConnectorError("not_google_item")
        resource = next(
            store.value for store, kinds in _KINDS.items() if link.object_kind in kinds
        )
        payload = dict(content or {})
        payload.update(external_id=link.external_id, object_kind=link.object_kind)
        external_id = link.external_id
        reply = await self.connector.call(
            user_id=self.service.user_id,
            account_ref=link.account_ref,
            resource=resource,
            capability=Capability.DELETE if delete else Capability.UPDATE,
            payload=payload,
            idempotency_key=idempotency_key,
        )
        meta = ObjectMeta.parse(reply, require_time=True)
        if meta.external_id != external_id or meta.changed_at is None:
            raise ConnectorError("invalid_response")
        return await self.service.apply_external_change(
            task_id, "deleted" if delete else "updated", meta.content_hash, meta.changed_at
        )
