"""Problem 2 Prompt 7: architecture boundaries checked against the real source (AST only).

KNOWN_* entries are recorded violations, not approvals. A new violation fails; fixing a
known one also fails until its entry is removed.
"""

from __future__ import annotations

import ast
from pathlib import Path

from app.contracts.enums import SUGGESTION_STATES
from app.contracts.ownership import find_cycles

APP = Path(__file__).resolve().parents[1] / "app"
COMPONENTS = (
    "aasf",
    "aisl",
    "bbps",
    "cctde",
    "cims",
    "iare",
    "neia",
    "reliability",
    "security",
    "shared_types",
    "sre",
    "swire",
    "umcs",
    "verification",
    "wore",
)
KNOWN_CYCLES: list[tuple[str, ...]] = []
KNOWN_UMCS_PROVIDER_FILES: set[str] = {"umcs/model_context_config.py"}


def _edges() -> set[tuple[str, str]]:
    edges: set[tuple[str, str]] = set()
    for component in COMPONENTS:
        for path in (APP / component).rglob("*.py"):
            for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
                if isinstance(node, ast.ImportFrom) and node.module and not node.level:
                    modules = [node.module]
                elif isinstance(node, ast.Import):
                    modules = [alias.name for alias in node.names]
                else:
                    continue
                for module in modules:
                    parts = module.split(".")
                    if parts[0] == "app" and len(parts) > 1 and parts[1] != component:
                        edges.add((component, parts[1]))
    return edges


def test_forbidden_dependencies_are_absent() -> None:
    forbidden = {
        ("sre", "iare"),
        ("iare", "sre"),
        ("umcs", "cims"),
        ("aasf", "iare"),
        ("aasf", "cims"),
        ("sre", "neia"),
        ("sre", "cims"),
    }
    assert forbidden & _edges() == set()


def test_shared_types_is_a_leaf() -> None:
    assert not [e for e in _edges() if e[0] == "shared_types"]


def test_no_new_package_import_cycles() -> None:
    found = find_cycles(e for e in _edges() if e[0] in COMPONENTS and e[1] in COMPONENTS)
    assert found == KNOWN_CYCLES, found


def test_umcs_provider_names_do_not_spread() -> None:
    names = ("gemini", "openai", "anthropic")
    hits = {
        path.relative_to(APP).as_posix()
        for path in (APP / "umcs").rglob("*.py")
        if any(n in path.read_text(encoding="utf-8").lower() for n in names)
    }
    assert hits == KNOWN_UMCS_PROVIDER_FILES, hits


def test_suggestion_states_match_sre() -> None:
    tree = ast.parse((APP / "sre" / "engine.py").read_text(encoding="utf-8"))
    state = next(n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == "State")
    values = {
        item.value.value
        for item in state.body
        if isinstance(item, ast.Assign) and isinstance(item.value, ast.Constant)
    }
    assert values == SUGGESTION_STATES
