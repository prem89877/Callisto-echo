"""One index of status enums. Existing enums are re-exported, never redefined.

Unrelated states stay in separate types; there is deliberately no universal status.
Values owned by ``reliability/execution_contract.schema.json`` are read from that file.
"""

from __future__ import annotations

import json
from pathlib import Path

from app.aasf.contracts import DecisionStatus, RiskLevel
from app.cims.evidence import EvidenceClass
from app.cims.provider_status import ProviderStatus
from app.cims.retry import RetryStatus
from app.iare.contracts import TaskStatus
from app.reliability.conflicts import ConflictStatus
from app.verification.contracts import Outcome as VerificationStatus

SCHEMA_VERSION = "1.0"

_EXECUTION_SCHEMA = json.loads(
    (Path(__file__).parents[1] / "reliability" / "execution_contract.schema.json").read_text(
        encoding="utf-8"
    )
)
_PROPERTIES = _EXECUTION_SCHEMA["properties"]
EXECUTION_STATES: frozenset[str] = frozenset(
    _PROPERTIES["external_actions"]["items"]["properties"]["outcome"]["enum"]
)
RECOVERY_STATES: frozenset[str] = frozenset(_PROPERTIES["recovery_status"]["enum"])
APPROVAL_STATES: frozenset[str] = frozenset(_PROPERTIES["approval_status"]["enum"])

# Mirrors app.sre.engine.State without importing SRE internals; a test guards drift.
SUGGESTION_STATES: frozenset[str] = frozenset(
    {"proposed", "deferred", "accepted", "handed_off", "handoff_failed", "dismissed", "expired"}
)


__all__ = [
    "APPROVAL_STATES",
    "EXECUTION_STATES",
    "RECOVERY_STATES",
    "SCHEMA_VERSION",
    "SUGGESTION_STATES",
    "ConflictStatus",
    "DecisionStatus",
    "EvidenceClass",
    "ProviderStatus",
    "RetryStatus",
    "RiskLevel",
    "TaskStatus",
    "VerificationStatus",
]
