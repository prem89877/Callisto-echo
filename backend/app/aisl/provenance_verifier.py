"""Server-side provenance verification: the ``verify_provenance`` callback for UMCS/memory paths.

AISL ingress signs provenance and registers the signed record here. A downstream stage
(memory write, UMCS extraction) can then ask ``(source_id, tenant_id, content_sha256)``. The
answer is True only when a registered record exists, its owner is that tenant/owner, its
content hash matches, and its HMAC verifies against the current or a previous key.
Anything else (unknown source, other owner, changed content, bad or missing signature, any
error) is False: fail closed. The in-memory store is per-process and bounded (non-production
only); production uses the shared PostgreSQL store (``provenance_store_pg``) behind the same
interface. A miss in any store only ever means "unverified", never "verified".
"""

from __future__ import annotations

import time
from collections import OrderedDict
from typing import Protocol

from app.aisl.provenance_signing import ProvenanceKeyRing
from app.aisl.types import ProvenanceMetadata


class ProvenanceRecordStore(Protocol):
    """Async, owner-scoped store: the key is ``(owner, source_id)``, never ``source_id`` alone."""

    async def put(self, provenance: ProvenanceMetadata) -> None: ...

    async def get(self, source_id: str, *, owner: str) -> ProvenanceMetadata | None: ...


class InMemoryProvenanceStore:
    """Per-process store for development/tests; production refuses it (see app.main)."""

    def __init__(self, *, max_entries: int = 10_000, ttl_seconds: float = 3600.0) -> None:
        self._max, self._ttl = max_entries, ttl_seconds
        self._items: OrderedDict[tuple[str, str], tuple[float, ProvenanceMetadata]] = OrderedDict()

    async def put(self, provenance: ProvenanceMetadata) -> None:
        source_id, owner = provenance.source_id, provenance.owner
        if source_id is None or owner is None:  # no (owner, source_id) key: it can never verify
            return
        key = (owner, source_id)
        self._items.pop(key, None)
        self._items[key] = (time.monotonic(), provenance)
        while len(self._items) > self._max:
            self._items.popitem(last=False)

    async def get(self, source_id: str, *, owner: str) -> ProvenanceMetadata | None:
        key = (owner, source_id)
        entry = self._items.get(key)
        if entry is None:
            return None
        stored_at, provenance = entry
        if time.monotonic() - stored_at > self._ttl:
            self._items.pop(key, None)
            return None
        return provenance


class ProvenanceVerifier:
    """Async callable matching the ``verify_provenance`` keyword contract."""

    def __init__(self, keyring: ProvenanceKeyRing, store: ProvenanceRecordStore) -> None:
        self._keyring, self._store = keyring, store

    async def __call__(self, *, source_id: str, tenant_id: str, content_sha256: str) -> bool:
        try:
            record = await self._store.get(source_id, owner=tenant_id)
            return (
                record is not None
                and record.owner == tenant_id
                and record.content_sha256 == content_sha256
                and self._keyring.verify(record)
            )
        except Exception:
            return False
