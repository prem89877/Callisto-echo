"""SQLAlchemy repository for quarantine metadata; blob bytes stay in private object storage."""

from datetime import datetime
from typing import Any, cast

from sqlalchemy import CursorResult, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.aisl.quarantine import QuarantineRecord
from app.db.models.aisl_quarantine import AislQuarantineObject


class SQLAlchemyQuarantineRepository:
    def __init__(self, session: AsyncSession) -> None:
        self.session = session

    async def create(self, record: QuarantineRecord) -> None:
        self.session.add(
            AislQuarantineObject(
                quarantine_id=record.quarantine_id,
                owner_user_id=record.owner_user_id,
                tenant_id=record.tenant_id,
                object_key=record.object_key,
                content_sha256=record.content_sha256,
                original_filename=record.original_filename,
                size_bytes=record.size_bytes,
                detected_media_type=record.detected_media_type,
                scan_results=record.scan_results,
                security_evidence=list(record.security_evidence),
                quarantine_reason=record.quarantine_reason,
                retention_expires_at=record.retention_expires_at,
                status=record.status,
                created_at=record.created_at,
            )
        )
        await self.session.flush()

    async def get(self, quarantine_id: str) -> QuarantineRecord | None:
        row = await self.session.scalar(
            select(AislQuarantineObject).where(AislQuarantineObject.quarantine_id == quarantine_id)
        )
        if row is None:
            return None
        return QuarantineRecord(
            row.quarantine_id,
            row.owner_user_id,
            row.tenant_id,
            row.object_key,
            row.content_sha256,
            row.original_filename,
            row.size_bytes,
            row.detected_media_type,
            row.scan_results,
            tuple(row.security_evidence),
            row.quarantine_reason,
            row.retention_expires_at,
            row.status,
            row.created_at,
        )

    async def list_expired(self, now: datetime, limit: int) -> list[QuarantineRecord]:
        rows = (
            await self.session.scalars(
                select(AislQuarantineObject)
                .where(
                    AislQuarantineObject.status == "QUARANTINED",
                    AislQuarantineObject.retention_expires_at <= now,
                )
                .order_by(AislQuarantineObject.retention_expires_at)
                .limit(limit)
            )
        ).all()
        return [
            QuarantineRecord(
                row.quarantine_id,
                row.owner_user_id,
                row.tenant_id,
                row.object_key,
                row.content_sha256,
                row.original_filename,
                row.size_bytes,
                row.detected_media_type,
                row.scan_results,
                tuple(row.security_evidence),
                row.quarantine_reason,
                row.retention_expires_at,
                row.status,
                row.created_at,
            )
            for row in rows
        ]

    async def mark_released(self, quarantine_id: str, released_at: datetime) -> bool:
        result = await self.session.execute(
            update(AislQuarantineObject)
            .where(
                AislQuarantineObject.quarantine_id == quarantine_id,
                AislQuarantineObject.status == "QUARANTINED",
            )
            .values(status="RELEASED", released_at=released_at)
        )
        await self.session.flush()
        return bool(cast(CursorResult[Any], result).rowcount == 1)

    async def mark_expired(self, quarantine_id: str) -> None:
        await self.session.execute(
            update(AislQuarantineObject)
            .where(
                AislQuarantineObject.quarantine_id == quarantine_id,
                AislQuarantineObject.status == "QUARANTINED",
            )
            .values(status="EXPIRED")
        )
        await self.session.flush()
