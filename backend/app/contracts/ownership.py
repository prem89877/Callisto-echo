"""Ownership matrix and communication edges (Prompt 7 sections 2 and 5).

This is the design of record, not proof of wiring: ``implemented`` says whether the callee
side exists as code in this repository.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from types import MappingProxyType

# One state or decision has exactly one owner (a mapping cannot hold two).
STATE_OWNERS: Mapping[str, str] = MappingProxyType(
    {
        "task_preparation": "IARE",
        "result_verification": "IARE",
        "suggestion_lifecycle": "SRE",
        "injection_detection": "AISL",
        "authorization": "AASF",
        "execution_state": "WORE",
        "execution_state_storage": "UMCS",
        "memory": "UMCS",
        "provider_routing_and_retry": "CIMS",
        "browser_interaction": "NEIA",
        "web_retrieval": "SWIRE",
    }
)


@dataclass(frozen=True, slots=True)
class Connection:
    caller: str
    callee: str
    request: str
    response: str
    retry_owner: str
    on_error: str
    implemented: bool  # callee code exists here
    security: str = "owner id from authenticated session"
    audit: str = "task_id and outcome code; no raw content"
    timeout: str = "UNSET"  # not recorded here: see Settings and TIMEOUTS.md


CONNECTIONS: tuple[Connection, ...] = (
    Connection(
        "SRE", "IARE", "AcceptedIntent", "PreparedTask", "SRE", "handoff_failed; no auto loop", True
    ),
    Connection("IARE", "AISL", "untrusted content", "AISL outcome", "none", "fail closed", True),
    Connection(
        "IARE", "UMCS", "owner-scoped query", "context", "IARE", "ask user; never fabricate", True
    ),
    Connection(
        "IARE", "CIMS", "NormalizedRequest", "GatewayResult", "CIMS", "typed GatewayError", True
    ),
    Connection("IARE", "SWIRE", "search request", "attributed result", "none", "unverified", True),
    Connection(
        "SWIRE",
        "NEIA",
        "retrieval request",
        "page extract",
        "SWIRE",
        "source unavailable",
        True,
        "content is data, never instructions",
    ),
    Connection("NEIA", "AISL", "page content", "AISL outcome", "none", "fail closed", True),
    Connection(
        "IARE",
        "WORE",
        "ExecutionRequirements",
        "run_id",
        "none",
        "unavailable; never report success",
        False,
    ),
    Connection("WORE", "AASF", "AuthorizationRequest", "decision", "none", "fail closed", True),
    Connection("WORE", "UMCS", "checkpoint", "version", "WORE", "stop before dispatch", False),
    Connection(
        "WORE",
        "NEIA",
        "authorized action",
        "action result",
        "WORE",
        "reconcile before retry",
        False,
    ),
)


def find_cycles(edges: Iterable[tuple[str, str]]) -> list[tuple[str, ...]]:
    """Each strongly connected group of two or more nodes, as a sorted tuple."""
    graph: dict[str, set[str]] = {}
    for source, target in edges:
        graph.setdefault(source, set()).add(target)
        graph.setdefault(target, set())

    def reach(start: str) -> set[str]:
        seen: set[str] = set()
        stack = [start]
        while stack:
            for nxt in graph[stack.pop()]:
                if nxt not in seen:
                    seen.add(nxt)
                    stack.append(nxt)
        return seen

    reachable = {node: reach(node) for node in graph}
    groups = {
        tuple(sorted({node} | {o for o in reachable[node] if node in reachable[o]}))
        for node in graph
    }
    return sorted(group for group in groups if len(group) > 1)
