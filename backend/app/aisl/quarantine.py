"""Tenant-owned quarantine metadata and gated release workflow.

Blob storage must be private, encrypted, non-public, and accessed through a server-only port.
Release requires a fresh external authorization callback; scanning clean never releases data.
"""

from __future__ import annotations

import asyncio
import hashlib
import logging
import re
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, Protocol

logger = logging.getLogger("callisto.aisl.quarantine")

# Upper bound for every private-storage and AASF call. A hung dependency must fail closed.
_STORAGE_TIMEOUT_SECONDS = 15.0
_AASF_TIMEOUT_SECONDS = 15.0


class QuarantineError(RuntimeError):
    pass


async def _bounded(awaitable: Any, *, timeout: float, what: str) -> Any:
    """Await with a deadline; a timeout is a QuarantineError (restrictive), never a pass."""
    try:
        return await asyncio.wait_for(awaitable, timeout)
    except TimeoutError:
        logger.warning("aisl_quarantine_timeout", extra={"operation": what})
        raise QuarantineError(f"{what} timed out") from None


class PrivateQuarantineStorage(Protocol):
    async def put_private(self, object_key: str, content: bytes) -> None: ...
    async def get_private(self, object_key: str) -> bytes: ...
    async def delete_private(self, object_key: str) -> None: ...


class QuarantineRepository(Protocol):
    async def create(self, record: QuarantineRecord) -> None: ...
    async def get(self, quarantine_id: str) -> QuarantineRecord | None: ...
    async def list_expired(self, now: datetime, limit: int) -> list[QuarantineRecord]: ...
    async def mark_released(self, quarantine_id: str, released_at: datetime) -> bool: ...
    async def mark_expired(self, quarantine_id: str) -> None: ...


@dataclass(frozen=True, slots=True)
class QuarantineRecord:
    quarantine_id: str
    owner_user_id: str
    tenant_id: str
    object_key: str
    content_sha256: str
    original_filename: str
    size_bytes: int
    detected_media_type: str | None
    scan_results: dict[str, Any]
    security_evidence: tuple[str, ...]
    quarantine_reason: str
    retention_expires_at: datetime
    status: str = "QUARANTINED"
    created_at: datetime = datetime.min.replace(tzinfo=UTC)


class QuarantineService:
    def __init__(
        self,
        *,
        storage: PrivateQuarantineStorage,
        repository: QuarantineRepository,
        retention_days: int = 30,
    ) -> None:
        if not 1 <= retention_days <= 365:
            raise ValueError("retention_days must be 1..365")
        self.storage, self.repository, self.retention_days = storage, repository, retention_days

    async def quarantine(
        self,
        *,
        owner_user_id: str,
        tenant_id: str,
        filename: str,
        content: bytes,
        detected_media_type: str | None,
        scan_results: dict[str, Any],
        evidence: tuple[str, ...],
        reason: str,
    ) -> QuarantineRecord:
        # owner_user_id and tenant_id MUST come from trusted authenticated AASF/platform
        # context, never directly from upload form fields or untrusted content metadata.
        if (
            not owner_user_id
            or not tenant_id
            or len(owner_user_id) > 128
            or len(tenant_id) > 128
            or not re.fullmatch(r"[A-Za-z0-9_-]+", owner_user_id)
            or not re.fullmatch(r"[A-Za-z0-9_-]+", tenant_id)
        ):
            raise QuarantineError("verified owner and tenant identifiers are required")
        if not isinstance(content, bytes) or not content:
            raise QuarantineError("non-empty bytes required")
        safe_name = re.sub(
            r"[^A-Za-z0-9._-]", "_", filename.rsplit("/", 1)[-1].rsplit("\\", 1)[-1]
        )[:255]
        digest = hashlib.sha256(content).hexdigest()
        qid = str(uuid.uuid4())
        object_key = f"quarantine/{tenant_id}/{qid}/{digest}"
        now = datetime.now(UTC)
        record = QuarantineRecord(
            qid,
            owner_user_id,
            tenant_id,
            object_key,
            digest,
            safe_name or "unnamed",
            len(content),
            detected_media_type,
            scan_results,
            tuple(evidence),
            reason[:500],
            now + timedelta(days=self.retention_days),
            created_at=now,
        )
        # Store blob first; metadata failure triggers compensating delete.
        try:
            await _bounded(
                self.storage.put_private(object_key, content),
                timeout=_STORAGE_TIMEOUT_SECONDS,
                what="quarantine storage write",
            )
        except QuarantineError:
            # The write may have partly landed: compensate (best effort) and stay restrictive.
            await self._compensating_delete(object_key)
            raise
        try:
            await self.repository.create(record)
        except Exception:
            await self._compensating_delete(object_key)
            raise
        return record

    async def _compensating_delete(self, object_key: str) -> None:
        try:
            await _bounded(
                self.storage.delete_private(object_key),
                timeout=_STORAGE_TIMEOUT_SECONDS,
                what="quarantine compensating delete",
            )
        except QuarantineError:
            pass  # already logged; the original failure is what the caller receives

    async def metadata_for_owner(
        self, *, quarantine_id: str, owner_user_id: str, tenant_id: str
    ) -> QuarantineRecord:
        record = await self.repository.get(quarantine_id)
        if (
            record is None
            or record.owner_user_id != owner_user_id
            or record.tenant_id != tenant_id
            or record.retention_expires_at <= datetime.now(UTC)
        ):
            raise QuarantineError("quarantine item unavailable")
        # Metadata visibility is not a grant to fetch, open, execute or otherwise use the blob.
        return record

    async def release(
        self, *, quarantine_id: str, owner_user_id: str, tenant_id: str, fresh_aasf_authorize: Any
    ) -> bytes:
        record = await self.repository.get(quarantine_id)
        if (
            record is None
            or record.status != "QUARANTINED"
            or record.owner_user_id != owner_user_id
            or record.tenant_id != tenant_id
            or record.retention_expires_at <= datetime.now(UTC)
        ):
            raise QuarantineError("quarantine item unavailable")
        if fresh_aasf_authorize is None or not callable(fresh_aasf_authorize):
            raise QuarantineError("fresh AASF authorization is required for release")
        decision = await _bounded(
            fresh_aasf_authorize(
                action="quarantine.release",
                resource_id=record.quarantine_id,
                owner_user_id=owner_user_id,
                tenant_id=tenant_id,
            ),
            timeout=_AASF_TIMEOUT_SECONDS,
            what="AASF release authorization",
        )
        decision_status = getattr(decision, "status", decision)
        decision_value = getattr(decision_status, "value", decision_status)
        decision_allowed = getattr(decision, "allowed", decision_value == "PERMIT")
        if decision_value != "PERMIT" or decision_allowed is not True:
            raise QuarantineError("AASF did not permit quarantine release")
        content = await _bounded(
            self.storage.get_private(record.object_key),
            timeout=_STORAGE_TIMEOUT_SECONDS,
            what="quarantine storage read",
        )
        if hashlib.sha256(content).hexdigest() != record.content_sha256:
            raise QuarantineError("quarantine content integrity mismatch")
        updated = await self.repository.mark_released(quarantine_id, datetime.now(UTC))
        if updated is False:
            raise QuarantineError(
                "quarantine release state changed; retry with fresh authorization"
            )
        _ret: bytes = content
        return _ret

    async def expire_due(self, *, batch_size: int = 100) -> int:
        if not 1 <= batch_size <= 1000:
            raise ValueError("batch_size must be 1..1000")
        due = await self.repository.list_expired(datetime.now(UTC), batch_size)
        expired = 0
        for record in due:
            await _bounded(
                self.storage.delete_private(record.object_key),
                timeout=_STORAGE_TIMEOUT_SECONDS,
                what="quarantine storage delete",
            )
            await self.repository.mark_expired(record.quarantine_id)
            expired += 1
        return expired

    async def expire(self, *, quarantine_id: str) -> None:
        record = await self.repository.get(quarantine_id)
        if record is None or record.status != "QUARANTINED":
            return
        if record.retention_expires_at > datetime.now(UTC):
            raise QuarantineError("retention period has not elapsed")
        await _bounded(
            self.storage.delete_private(record.object_key),
            timeout=_STORAGE_TIMEOUT_SECONDS,
            what="quarantine storage delete",
        )
        await self.repository.mark_expired(quarantine_id)
