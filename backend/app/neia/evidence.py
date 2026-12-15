"""Validator for NEIA test evidence. Mirrors neia/tests/harness/validate.ts."""

from __future__ import annotations

import json
import math
from pathlib import Path
from typing import Any

_ROOT = Path(__file__).resolve().parents[3]
SCHEMA_PATH = _ROOT / "neia" / "contracts" / "test-evidence.schema.json"


def _is_type(value: Any, wanted: str) -> bool:
    if wanted == "null":
        return value is None
    if wanted == "boolean":
        return isinstance(value, bool)
    if wanted in ("number", "integer"):
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            return False
        if not math.isfinite(value):
            return False
        return wanted == "number" or float(value).is_integer()
    return isinstance(value, {"string": str, "array": list, "object": dict}[wanted])


def _check(value: Any, schema: dict[str, Any], path: str, errors: list[str]) -> None:
    declared = schema.get("type", [])
    types = [declared] if isinstance(declared, str) else declared
    if types and not any(_is_type(value, t) for t in types):
        errors.append(f"{path}: type")
        return
    if "enum" in schema and value not in schema["enum"]:
        errors.append(f"{path}: enum")
    if _is_type(value, "number"):
        if "minimum" in schema and value < schema["minimum"]:
            errors.append(f"{path}: minimum")
        if "maximum" in schema and value > schema["maximum"]:
            errors.append(f"{path}: maximum")
    if isinstance(value, str) and len(value) < schema.get("minLength", 0):
        errors.append(f"{path}: minLength")
    if isinstance(value, list) and "items" in schema:
        for index, item in enumerate(value):
            _check(item, schema["items"], f"{path}[{index}]", errors)
    if "properties" in schema and isinstance(value, dict):
        for key in schema.get("required", []):
            if key not in value:
                errors.append(f"{path}.{key}: required")
        for key, item in value.items():
            if key in schema["properties"]:
                _check(item, schema["properties"][key], f"{path}.{key}", errors)
            elif schema.get("additionalProperties") is False:
                errors.append(f"{path}.{key}: additional")


def validate_evidence(evidence: Any) -> list[str]:
    """Return every problem; an empty list means the evidence is acceptable."""
    errors: list[str] = []
    _check(evidence, json.loads(SCHEMA_PATH.read_text(encoding="utf-8")), "$", errors)
    if errors:
        return errors
    for index, test in enumerate(evidence["tests"]):
        at = f"$.tests[{index}]"
        passed = test["status"] == "PASS" and test["executed"] is True
        if test["capabilityLevel"] == "verified" and not passed:
            errors.append(f"{at}: verified needs an executed PASS")
        if test["status"] == "PASS" and test["executed"] is not True:
            errors.append(f"{at}: PASS needs an executed run")
        if test["status"] != "PASS" and not test["reason"].strip():
            errors.append(f"{at}: reason required")
    return errors
