"""NEIA run ids: ``neia:<uuid>``, created by the cloud side, never chosen by the local agent.

One id is made per NEIA session/run and stays the same for every approval request and audit
event of that run. It is deliberately separate from WORE run ids (owner decision 8); sharing a
lifecycle with WORE would need its own design.
"""

from __future__ import annotations

import re
import uuid
from typing import Final

PREFIX: Final = "neia:"
_RUN_ID_RE: Final = re.compile(
    r"^neia:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
)


def new_run_id() -> str:
    return f"{PREFIX}{uuid.uuid4()}"


def is_valid_run_id(value: object) -> bool:
    return isinstance(value, str) and _RUN_ID_RE.fullmatch(value) is not None
