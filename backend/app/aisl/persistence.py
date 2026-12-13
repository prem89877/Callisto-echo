"""REBUILT 2026-12-10 from caller contracts and migration 0010 (original lost).

Database errors propagate: a failed write is never reported as success.
Not yet tested against a live PostgreSQL database.
"""

from __future__ import annotations

from hashlib import sha256

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.aisl.jailbreak_compat import MultiTurnRiskTracker, signature_records
from app.aisl.shared_contracts import scoped_conversation_key
from app.db.models.aisl import AislConversationRiskTurn, AislJailbreakSignatureRecord


class AISLPrompt3Repository:
    def __init__(self, sessions: async_sessionmaker[AsyncSession]) -> None:
        self._sessions = sessions

    async def seed_signature_registry(self) -> None:
        """Insert missing (id, version) rows; existing rows are never overwritten."""
        async with self._sessions() as session:
            for row in signature_records():
                key = (row["id"], row["version"])
                if await session.get(AislJailbreakSignatureRecord, key) is None:
                    session.add(AislJailbreakSignatureRecord(**row))
            await session.commit()

    async def record_risk_turn(
        self,
        conversation_id: str,
        score: int,
        level: str,
        finding_ids: tuple[str, ...],
        *,
        tenant_id: str | None = None,
        user_id: str | None = None,
    ) -> int:
        digest = sha256(
            scoped_conversation_key(conversation_id, tenant_id=tenant_id, user_id=user_id).encode()
        ).hexdigest()
        turn = AislConversationRiskTurn
        async with self._sessions() as session:
            earlier = (
                (
                    await session.execute(
                        select(turn.risk_score)
                        .where(turn.conversation_hash == digest)
                        .order_by(turn.created_at.desc())
                        .limit(11)
                    )
                )
                .scalars()
                .all()
            )
            session.add(
                turn(
                    conversation_hash=digest,
                    risk_score=score,
                    risk_level=level,
                    finding_ids=list(finding_ids),
                )
            )
            await session.commit()
        return MultiTurnRiskTracker.roll((*reversed(earlier), score))
