"""Tool-argument provenance: which context items influenced a proposed tool argument.

Deterministic (no LLM): planner-declared source ids are unioned with value/shingle overlap
against non-privileged context items. Overlap that the planner did not declare is flagged as
low-confidence provenance. Signal only; AASF remains the authorization point.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from app.aisl.isolation.context import SecureContext
from app.aisl.isolation.sources import ContextSection

_WORD = re.compile(r"[a-z0-9@._:/+-]+")
SHINGLE = 4


def _norm(text: str) -> str:
    return " ".join(_WORD.findall(text.lower()))


@dataclass(frozen=True, slots=True)
class ArgumentProvenance:
    tainted_arguments: tuple[str, ...]
    influencing_sources: tuple[str, ...]
    undeclared_influence: bool

    @property
    def tainted(self) -> bool:
        return bool(self.tainted_arguments)


def assess_arguments(
    context: SecureContext,
    arguments: dict[str, Any],
    *,
    declared_sources: dict[str, tuple[str, ...]] | None = None,
) -> ArgumentProvenance:
    declared = declared_sources or {}
    items = [i for i in context.items if i.section is not ContextSection.PRIVILEGED]
    normalized = [(i.source_id, _norm(i.text)) for i in items]
    tainted: list[str] = []
    sources: list[str] = []
    undeclared = False
    known = {i.source_id for i in items}
    for name, value in arguments.items():
        found = {s for s in declared.get(name, ()) if s in known}
        text = _norm(value if isinstance(value, str) else repr(value))
        words = text.split()
        if len(text) >= 4:
            for sid, body in normalized:
                if text in body or (
                    len(words) >= SHINGLE
                    and any(
                        " ".join(words[i : i + SHINGLE]) in body
                        for i in range(len(words) - SHINGLE + 1)
                    )
                ):
                    if sid not in found and sid not in declared.get(name, ()):
                        undeclared = True
                    found.add(sid)
        if found:
            tainted.append(name)
            sources.extend(sorted(found))
    return ArgumentProvenance(tuple(tainted), tuple(dict.fromkeys(sources)), undeclared)
