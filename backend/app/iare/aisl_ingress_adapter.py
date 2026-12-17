"""Production ``AISLInspectPort`` over ``AISLIngress`` (kept apart: it needs SQLAlchemy)."""

from __future__ import annotations

from app.aisl.ingress import AISLIngress
from app.aisl.types import AISLInspectionResult


class AISLIngressAdapter:
    def __init__(self, ingress: AISLIngress) -> None:
        self._ingress = ingress

    async def inspect(
        self, *, content: str, source_id: str, source_kind: str, owner: str
    ) -> AISLInspectionResult:
        inspected = await self._ingress.inspect(
            content=content, source_id=source_id, source_kind=source_kind, owner=owner
        )
        return inspected.result
