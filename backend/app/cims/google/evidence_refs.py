"""CM12 references to legal evidence kept in Google Drive.

Metadata only: no upload, download or ToS research. A reference grants no permission and
does not change any route's legal status. Refused unless the deployment says Drive is set
up. The caller commits.
"""

from __future__ import annotations

import re
import uuid

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.cims.redaction import AdminAccessPort, require_admin
from app.db.models.cims_registry import LegalEvidenceRefRow

# A bare file id, so a shared link (which can carry access keys) is never stored.
_FILE_ID = re.compile(r"[A-Za-z0-9_-]{10,200}")


class LegalEvidenceRefs:
    def __init__(
        self,
        session: AsyncSession,
        *,
        access: AdminAccessPort | None = None,
        drive_configured: bool = False,
    ) -> None:
        self._session, self._access, self._configured = session, access, drive_configured

    async def add(
        self,
        *,
        provider_id: str,
        drive_file_id: str,
        evidence_type: str,
        actor_id: str,
        operation_id: str | None = None,
    ) -> uuid.UUID:
        await require_admin(self._access, actor_id, "cims.legal_evidence.add")
        if not self._configured:
            raise ValueError("Google Drive is not configured")
        if not _FILE_ID.fullmatch(drive_file_id):
            raise ValueError("drive_file_id must be a bare Drive file id")
        if not evidence_type.strip() or len(evidence_type) > 64:
            raise ValueError("invalid evidence_type")
        row = LegalEvidenceRefRow(
            id=uuid.uuid4(),
            provider_id=provider_id,
            operation_id=operation_id,
            drive_file_id=drive_file_id,
            evidence_type=evidence_type,
            actor_id=actor_id,
        )
        self._session.add(row)
        await self._session.flush()
        return row.id

    async def list_for(self, provider_id: str) -> list[LegalEvidenceRefRow]:
        statement = select(LegalEvidenceRefRow).where(
            LegalEvidenceRefRow.provider_id == provider_id
        )
        return list((await self._session.scalars(statement)).all())
