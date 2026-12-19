"""Schemas for the chat-turn screening endpoint (AISL G3).

Requests use ``extra="forbid"``: a body that carries ``user_id``, ``tenant_id``, tools or
anything else is rejected with 422 instead of being silently ignored. Identity comes only
from the verified token.
"""

import uuid
from typing import Final

from pydantic import BaseModel, ConfigDict, Field, field_validator

# 8000 characters is roughly 2k tokens of prose: far above a normal chat message, small
# enough to bound classifier/DLP work and the cost of one screening call.
MAX_TURN_CHARS: Final = 8000


class ChatTurnRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    text: str = Field(min_length=1, max_length=MAX_TURN_CHARS, description="The user's message.")
    conversation_id: uuid.UUID | None = Field(
        default=None,
        description="Existing conversation owned by the caller; omit to start a new one.",
    )

    @field_validator("text")
    @classmethod
    def _not_blank(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("text must not be blank")
        return value  # unchanged: the gate must see exactly what the user sent


class ChatTurnDecision(BaseModel):
    """Screening result only. There is no model reply and no tool execution here."""

    conversation_id: uuid.UUID
    outcome: str = Field(description="AISL outcome, e.g. ALLOW, BLOCK, QUARANTINE.")
    response_kind: str = Field(description="Safe-response kind: PASS_THROUGH, REFUSE, HOLD, ...")
    turn_allowed: bool = Field(
        description="True only when screening passed AND the audit event was recorded."
    )
    audit_failed: bool
    user_message: str | None = Field(
        default=None, description="Fixed safe message from policy; never echoes user input."
    )
