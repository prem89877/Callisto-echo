"""UMCS integration boundary for AISL taint metadata.

UMCS owns persistence. This adapter defines the required atomic payload+taint envelope;
it deliberately does not implement a second memory store or bypass AASF access controls.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

from app.aisl.taint_transport import AISLTaintedPayload, TaintAwareMemoryPort, TaintAwareRAGPort


class UMCSMemoryPort(TaintAwareMemoryPort, Protocol):
    """Concrete UMCS adapter must atomically persist and return the taint envelope."""


class UMCSTaintBoundary:
    def __init__(self, memory: UMCSMemoryPort, rag: TaintAwareRAGPort) -> None:
        self.memory = memory
        self.rag = rag

    async def write(self, *, owner_id: str, item: AISLTaintedPayload) -> str:
        if not owner_id:
            raise ValueError("owner_id is required")
        return await self.memory.write_tainted(owner_id=owner_id, item=item)

    async def read(self, *, owner_id: str, item_id: str) -> AISLTaintedPayload:
        if not owner_id or not item_id:
            raise ValueError("owner_id and item_id are required")
        item = await self.memory.read_tainted(owner_id=owner_id, item_id=item_id)
        if not isinstance(item, AISLTaintedPayload):
            raise ValueError("UMCS returned an item without AISL taint metadata")
        return item

    async def retrieve(self, *, owner_id: str, query: str,
                       limit: int = 10) -> tuple[AISLTaintedPayload, ...]:
        if not owner_id or not query.strip() or not 1 <= limit <= 100:
            raise ValueError("invalid owner, query or retrieval limit")
        items = await self.rag.retrieve_tainted(owner_id=owner_id, query=query, limit=limit)
        if not isinstance(items, tuple) or any(not isinstance(item, AISLTaintedPayload) for item in items):
            raise ValueError("RAG returned a chunk without AISL taint metadata")
        return items
