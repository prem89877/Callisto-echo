"""Python orchestration contract for neia.action-result/1.x. No browser logic here.

Python plans and asks the user; NEIA executes. Candidate names, context and dialog
text are UNTRUSTED page content: scan them with AISL before any model sees them.
"""

from __future__ import annotations

import json
import re
from typing import Any, Protocol

from app.neia.context_ir import ContextIRError

_VERSION = re.compile(r"neia\.action-result/1\.\d+")
MAX_BYTES = 200_000
STATES = frozenset({"dispatched", "completed", "verified", "failed", "uncertain"})
ESCALATIONS = frozenset({"none", "clarify", "approve", "human"})
TARGETED = frozenset({"click", "fill", "type", "select"})
KINDS = TARGETED | frozenset(
    {"press", "scroll", "navigate", "wait", "dialog", "new_tab", "switch_tab", "close_tab"}
)


class NEIAActionPort(Protocol):
    """Transport to the TypeScript ActionEngine; not implemented yet."""

    async def execute(self, request_json: str) -> str: ...


def build_request(
    *, request_id: str, target_id: str, kind: str, consequential: bool = False, **params: Any
) -> str:
    if not request_id or not target_id or kind not in KINDS:
        raise ContextIRError("invalid action request")
    if kind in TARGETED and not isinstance(params.get("target"), dict):
        raise ContextIRError(f"{kind} needs a target")
    reserved = {"id", "targetId", "kind", "consequential"} & params.keys()
    if reserved:
        raise ContextIRError("reserved field in params")
    body: dict[str, Any] = {"id": request_id, "targetId": target_id, "kind": kind, **params}
    if consequential:  # may only raise the risk class
        body["consequential"] = True
    return json.dumps(body)


def parse_result(payload: str, *, request_id: str) -> dict[str, Any]:
    if len(payload.encode("utf-8")) > MAX_BYTES:
        raise ContextIRError("payload too large")
    try:
        data = json.loads(payload)
    except (json.JSONDecodeError, RecursionError) as error:
        raise ContextIRError("payload is not valid JSON") from error
    if not isinstance(data, dict):
        raise ContextIRError("payload must be an object")
    version = data.get("schemaVersion")
    if not isinstance(version, str) or not _VERSION.fullmatch(version):
        raise ContextIRError("unsupported schemaVersion")
    if data.get("requestId") != request_id:
        raise ContextIRError("result belongs to another request")
    state, dispatched = data.get("state"), data.get("dispatched")
    if state not in STATES or data.get("escalate") not in ESCALATIONS:
        raise ContextIRError("unknown state or escalation")
    if type(dispatched) is not bool or type(data.get("retrySafe")) is not bool:
        raise ContextIRError("dispatched and retrySafe must be booleans")
    if state in {"dispatched", "completed", "verified", "uncertain"} and not dispatched:
        # A verified wait is the only success that sends nothing.
        if not (data.get("kind") == "wait" and state == "verified"):
            raise ContextIRError("state requires a dispatched action")
    if dispatched and data["retrySafe"]:
        raise ContextIRError("a dispatched action is never retry safe")
    return data


def succeeded(result: dict[str, Any]) -> bool:
    """Only 'verified' is success; 'completed' and 'uncertain' are not."""
    return result["state"] == "verified" and result.get("failure") is None
