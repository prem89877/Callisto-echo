"""Shared PostgreSQL store for signed AISL provenance records (G5, D-147).

Rows hold only the signed ``ProvenanceMetadata`` (jsonb) plus ``content_sha256``: never content.
Writes go through the SECURITY DEFINER function ``public.aisl_provenance_put`` (the app role has
SELECT only). The store is never trusted: ``ProvenanceVerifier`` re-verifies the HMAC, the owner
and the content hash on every read, so a miss, an error or a tampered row can only ever mean
"unverified". Errors are re-raised content-free: driver exceptions embed bound parameters
(the record text), so they are never chained or logged here.
"""

from __future__ import annotations

import dataclasses
import json
from typing import Any

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.aisl.types import ProvenanceMetadata

_MAX_KEY = 256
_FIELDS = frozenset(f.name for f in dataclasses.fields(ProvenanceMetadata))

_PUT_SQL = text(
    "SELECT public.aisl_provenance_put("
    ":owner, :source_id, CAST(:record AS jsonb), :sha, :ttl, :max_per_owner)"
)
_GET_SQL = text(
    "SELECT record FROM public.aisl_provenance_records "
    "WHERE owner = :owner AND source_id = :source_id AND retention_until > now()"
)
_PURGE_SQL = text("SELECT public.aisl_provenance_purge_expired()")


class ProvenanceStoreError(RuntimeError):
    """Store unavailable or write refused (message never contains record content)."""


class ProvenanceQuotaError(ProvenanceStoreError):
    """The owner reached its row quota."""


class PostgresProvenanceStore:
    def __init__(
        self,
        session_factory: async_sessionmaker[AsyncSession],
        *,
        ttl_seconds: int = 86_400,
        max_per_owner: int = 10_000,
    ) -> None:
        if not 60 <= ttl_seconds <= 604_800:
            raise ValueError("ttl_seconds must be between 60 and 604800")
        if not 1 <= max_per_owner <= 1_000_000:
            raise ValueError("max_per_owner must be between 1 and 1000000")
        self._factory = session_factory
        self._ttl, self._max = ttl_seconds, max_per_owner

    async def put(self, provenance: ProvenanceMetadata) -> None:
        owner, source_id = provenance.owner, provenance.source_id
        sha, signature = provenance.content_sha256, provenance.signature
        for name, value in (("owner", owner), ("source_id", source_id)):
            if not isinstance(value, str) or not 1 <= len(value) <= _MAX_KEY:
                raise ValueError(f"provenance {name} must contain 1-{_MAX_KEY} characters")
        if not sha or not signature:
            raise ValueError("provenance must be signed and carry content_sha256")
        params: dict[str, Any] = {
            "owner": owner,
            "source_id": source_id,
            "record": json.dumps(dataclasses.asdict(provenance), separators=(",", ":")),
            "sha": sha,
            "ttl": self._ttl,
            "max_per_owner": self._max,
        }
        try:
            async with self._factory() as session:
                await session.execute(_PUT_SQL, params)
                await session.commit()
        except Exception as exc:
            if "provenance quota exceeded" in str(getattr(exc, "orig", "")):
                raise ProvenanceQuotaError("provenance quota exceeded") from None
            raise ProvenanceStoreError("provenance store write failed") from None

    async def get(self, source_id: str, *, owner: str) -> ProvenanceMetadata | None:
        try:
            async with self._factory() as session:
                row = (
                    await session.execute(_GET_SQL, {"owner": owner, "source_id": source_id})
                ).first()
        except Exception:
            raise ProvenanceStoreError("provenance store read failed") from None
        if row is None:
            return None
        return _reconstruct(row[0], source_id=source_id, owner=owner)

    async def purge_expired(self) -> int:
        try:
            async with self._factory() as session:
                deleted = (await session.execute(_PURGE_SQL)).scalar_one()
                await session.commit()
        except Exception:
            raise ProvenanceStoreError("provenance purge failed") from None
        return int(deleted)


def _reconstruct(raw: Any, *, source_id: str, owner: str) -> ProvenanceMetadata | None:
    """Rebuild a record from jsonb; anything malformed or mismatched is a miss (fail closed)."""
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except ValueError:
            return None
    if not isinstance(raw, dict) or not set(raw) <= _FIELDS:
        return None
    try:
        record = ProvenanceMetadata(**raw)
    except (TypeError, ValueError):
        return None
    if record.source_id != source_id or record.owner != owner:
        return None
    return record
