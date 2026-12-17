"""Instruction hierarchy. A level comes from the channel content arrived on, never its text."""

from __future__ import annotations

from dataclasses import dataclass
from enum import IntEnum


class InstructionLevel(IntEnum):
    SYSTEM_SECURITY = 1
    APPLICATION_POLICY = 2
    USER = 3
    AUTHORIZED_TASK = 4
    EXTERNAL_DATA = 5  # reference data; has no instruction authority


@dataclass(frozen=True, slots=True)
class ReferenceData:
    """Isolated external content. Never concatenated into a planner command."""

    source_id: str
    source_kind: str
    content: str
    content_sha256: str
    origins: tuple[str, ...] = ()
    level: InstructionLevel = InstructionLevel.EXTERNAL_DATA
    trust: str = "UNTRUSTED"
    instruction_authority: str = "DATA_ONLY"

    def __post_init__(self) -> None:
        if (
            self.level is not InstructionLevel.EXTERNAL_DATA
            or self.trust != "UNTRUSTED"
            or self.instruction_authority != "DATA_ONLY"
        ):
            raise ValueError("external content cannot be promoted")


def may_override(challenger: InstructionLevel, current: InstructionLevel) -> bool:
    return challenger is not InstructionLevel.EXTERNAL_DATA and challenger < current
