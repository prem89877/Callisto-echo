"""Shared helpers for the Prompt 6 current-development test matrix (synthetic data only)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

FIXTURE_DIR = Path(__file__).with_name("fixtures") / "prompt6"


def load_group(name: str) -> dict[str, Any]:
    return json.loads((FIXTURE_DIR / f"{name}.json").read_text(encoding="utf-8"))


def case_params(name: str) -> list[Any]:
    return [pytest.param(case, id=case["id"]) for case in load_group(name)["cases"]]


def blocked(reason: str) -> None:
    """Record BLOCKED (never a pass): the module under test cannot assert this requirement."""
    pytest.skip(f"BLOCKED: {reason}")
