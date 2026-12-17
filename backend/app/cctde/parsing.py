"""Strict validation of the LLM's JSON. Anything unexpected rejects the whole output.

There is deliberately no key for identity, approval, permission, risk level, idempotency,
tool parameters or execution status: the model cannot set what it cannot express.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

from app.aasf.flows import FLOW_APPROVAL_ACTIONS, FLOW_AUTOMATIC_ACTIONS
from app.cctde.contracts import Provenance

MAX_RAW_CHARS = 32_000
MAX_ITEMS = 20
MAX_TEXT = 500

TOP_KEYS = frozenset(
    {"language", "intent", "entities", "unknown_fields", "subtasks", "risk_signals", "ambiguities"}
)
ENTITY_KEYS = frozenset({"name", "value", "provenance", "evidence_ids"})
SUBTASK_KEYS = frozenset(
    {
        "key",
        "description",
        "flow",
        "action",
        "required_inputs",
        "produces",
        "depends_on",
        "condition",
        "expected_output",
    }
)
CONDITION_KEYS = frozenset({"subtask", "outcome"})


class ContractError(ValueError):
    """Carries a safe code only; never echoes model or user text."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


@dataclass(frozen=True, slots=True)
class RawEntity:
    name: str
    value: str
    provenance: Provenance
    evidence_ids: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class RawSubtask:
    key: str
    description: str
    flow: str
    action: str
    required_inputs: tuple[str, ...]
    produces: tuple[str, ...]
    depends_on: tuple[str, ...]
    condition: tuple[str, str] | None
    expected_output: str


@dataclass(frozen=True, slots=True)
class LLMPlan:
    language: str
    intent: str
    entities: tuple[RawEntity, ...]
    unknown_fields: tuple[str, ...]
    subtasks: tuple[RawSubtask, ...]
    risk_signals: tuple[str, ...]
    ambiguities: tuple[str, ...]


def _object(value: Any, keys: frozenset[str]) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) != keys:
        raise ContractError("schema_keys")
    return value


def _text(value: Any) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > MAX_TEXT:
        raise ContractError("schema_text")
    return value.strip()


def _items(value: Any) -> list[Any]:
    if not isinstance(value, list) or len(value) > MAX_ITEMS:
        raise ContractError("schema_list")
    return value


def _texts(value: Any) -> tuple[str, ...]:
    return tuple(_text(item) for item in _items(value))


def _entity(value: Any) -> RawEntity:
    data = _object(value, ENTITY_KEYS)
    try:
        provenance = Provenance(data["provenance"])
    except ValueError as exc:
        raise ContractError("schema_provenance") from exc
    return RawEntity(
        _text(data["name"]), _text(data["value"]), provenance, _texts(data["evidence_ids"])
    )


def _subtask(value: Any) -> RawSubtask:
    data = _object(value, SUBTASK_KEYS)
    flow, action = _text(data["flow"]), _text(data["action"])
    if flow not in FLOW_APPROVAL_ACTIONS:
        raise ContractError("unknown_flow")
    if action not in FLOW_APPROVAL_ACTIONS[flow] | FLOW_AUTOMATIC_ACTIONS[flow]:
        raise ContractError("unknown_action")
    condition = None
    if data["condition"] is not None:
        raw = _object(data["condition"], CONDITION_KEYS)
        condition = (_text(raw["subtask"]), _text(raw["outcome"]))
    return RawSubtask(
        _text(data["key"]),
        _text(data["description"]),
        flow,
        action,
        _texts(data["required_inputs"]),
        _texts(data["produces"]),
        _texts(data["depends_on"]),
        condition,
        _text(data["expected_output"]),
    )


def _check_graph(subtasks: tuple[RawSubtask, ...]) -> None:
    keys = [s.key for s in subtasks]
    if len(set(keys)) != len(keys):
        raise ContractError("duplicate_subtask")
    for s in subtasks:
        if any(d not in keys or d == s.key for d in s.depends_on):
            raise ContractError("bad_dependency")
        if s.condition and s.condition[0] not in s.depends_on:
            raise ContractError("bad_condition")
    done: set[str] = set()
    pending = list(subtasks)
    while pending:
        ready = [s for s in pending if set(s.depends_on) <= done]
        if not ready:
            raise ContractError("dependency_cycle")
        done.update(s.key for s in ready)
        pending = [s for s in pending if s.key not in done]


def parse_llm_output(raw: str) -> LLMPlan:
    if len(raw) > MAX_RAW_CHARS:
        raise ContractError("output_too_large")
    try:
        decoded = json.loads(raw)
    except (json.JSONDecodeError, RecursionError) as exc:
        raise ContractError("invalid_json") from exc
    data = _object(decoded, TOP_KEYS)
    entities = tuple(_entity(item) for item in _items(data["entities"]))
    if len({e.name for e in entities}) != len(entities):
        raise ContractError("duplicate_entity")
    subtasks = tuple(_subtask(item) for item in _items(data["subtasks"]))
    _check_graph(subtasks)
    return LLMPlan(
        _text(data["language"]),
        _text(data["intent"]),
        entities,
        _texts(data["unknown_fields"]),
        subtasks,
        _texts(data["risk_signals"]),
        _texts(data["ambiguities"]),
    )
