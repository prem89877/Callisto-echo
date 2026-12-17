"""Small, fail-closed JSON Schema subset used to check structured model output.

Unsupported keywords are rejected instead of ignored, so a constraint is never
silently skipped. Error text never contains response values.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

_KEYWORDS = frozenset({"type", "properties", "required", "additionalProperties", "items", "enum"})
_ANNOTATIONS = frozenset({"$schema", "$id", "title", "description"})
_TYPES: dict[str, tuple[type, ...]] = {
    "object": (Mapping,),
    "array": (list, tuple),
    "string": (str,),
    "integer": (int,),
    "number": (int, float),
    "boolean": (bool,),
    "null": (type(None),),
}


class SchemaViolation(ValueError):
    pass


def check_schema_supported(schema: Any) -> None:
    if not isinstance(schema, Mapping) or set(schema) - _KEYWORDS - _ANNOTATIONS:
        raise SchemaViolation("unsupported_schema")
    kinds = schema.get("type", [])
    kinds = [kinds] if isinstance(kinds, str) else kinds
    if not isinstance(kinds, list) or any(k not in _TYPES for k in kinds):
        raise SchemaViolation("unsupported_schema")
    properties = schema.get("properties", {})
    required = schema.get("required", [])
    extra = schema.get("additionalProperties", True)
    if (
        not isinstance(properties, Mapping)
        or not isinstance(required, list)
        or not isinstance(schema.get("enum", []), list)
    ):
        raise SchemaViolation("unsupported_schema")
    for child in properties.values():
        check_schema_supported(child)
    if not isinstance(extra, bool):
        check_schema_supported(extra)
    if "items" in schema:
        check_schema_supported(schema["items"])


def _is(value: Any, kind: str) -> bool:
    if isinstance(value, bool) and kind in {"integer", "number"}:
        return False
    return isinstance(value, _TYPES[kind])


def validate(value: Any, schema: Mapping[str, Any]) -> None:
    kinds = schema.get("type")
    if kinds is not None:
        kinds = [kinds] if isinstance(kinds, str) else kinds
        if not any(_is(value, k) for k in kinds):
            raise SchemaViolation("type_mismatch")
    if "enum" in schema and not any(
        type(value) is type(option) and value == option for option in schema["enum"]
    ):
        raise SchemaViolation("enum_mismatch")
    if isinstance(value, Mapping):
        properties = schema.get("properties", {})
        if any(name not in value for name in schema.get("required", [])):
            raise SchemaViolation("required_property_missing")
        extra = schema.get("additionalProperties", True)
        for name, child in value.items():
            if name in properties:
                validate(child, properties[name])
            elif extra is False:
                raise SchemaViolation("additional_property")
            elif isinstance(extra, Mapping):
                validate(child, extra)
    elif isinstance(value, (list, tuple)) and "items" in schema:
        for child in value:
            validate(child, schema["items"])
