"""Validation and delta application for neia.context-ir/1.x (see neia/contracts/).

Every page-derived string is UNTRUSTED. Scan the wire payload with
``AISLNEIAAdapter.scan_snapshot`` before any of it reaches a model.
Unknown additive fields are tolerated (minor versions); other major versions are rejected.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from typing import Any, cast

from app.neia.security import NEIASecurityError, provenance_from_wire

_IR_VERSION = re.compile(r"neia\.context-ir/1\.\d+")
_DELTA_VERSION = re.compile(r"neia\.context-delta/1\.\d+")
_ELEMENT_ID = re.compile(r".+:\d+:\d+")
MAX_BYTES = 4_000_000
MAX_ELEMENTS = 500


class ContextIRError(ValueError):
    """The payload does not satisfy the contract."""


class RevisionGapError(ContextIRError):
    """A delta was missed; request a full snapshot."""


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise ContextIRError(message)


def _load(payload: str, version: re.Pattern[str]) -> dict[str, Any]:
    _require(len(payload.encode("utf-8")) <= MAX_BYTES, "payload too large")
    try:
        data = json.loads(payload)
    except (json.JSONDecodeError, RecursionError) as error:
        raise ContextIRError("payload is not valid JSON") from error
    _require(isinstance(data, dict), "payload must be an object")
    schema = data.get("schemaVersion")
    _require(
        isinstance(schema, str) and version.fullmatch(schema) is not None,
        "unsupported schemaVersion",
    )
    _require(isinstance(data.get("documentId"), str), "documentId is required")
    _require(type(data.get("revision")) is int and data["revision"] >= 1, "invalid revision")
    return cast(dict[str, Any], data)


def _items(data: Mapping[str, Any], field: str, key: str) -> list[dict[str, Any]]:
    items = data.get(field)
    _require(isinstance(items, list), f"{field} must be a list")
    assert isinstance(items, list)
    for item in items:
        _require(
            isinstance(item, dict) and isinstance(item.get(key), str),
            f"{field} entries need a string {key}",
        )
    _require(len({item[key] for item in items}) == len(items), f"duplicate {key} in {field}")
    return items


def _check_elements(elements: list[dict[str, Any]]) -> None:
    _require(len(elements) <= MAX_ELEMENTS, "too many elements")
    for element in elements:
        _require(_ELEMENT_ID.fullmatch(element["id"]) is not None, "malformed element id")
        expected = (
            f"{element.get('frameId')}:{element.get('generation')}:{element.get('backendNodeId')}"
        )
        _require(element["id"] == expected, "element id does not match its identity fields")


_PROVENANCE_KEYS = {
    "sourceId": "source_id",
    "origin": "origin",
    "frameId": "frame_id",
    "capturedAt": "captured_at",
    "contentKind": "content_kind",
    "trust": "trust",
    "taint": "taint",
}


def _check_provenance(data: Mapping[str, Any]) -> None:
    """Required from 1.1; a 1.0 payload may omit it but may not carry a bad one."""
    version = str(data["schemaVersion"]).rsplit("/", 1)[1]
    records = data.get("provenance")
    if records is None and version == "1.0":
        return
    _require(isinstance(records, list), "provenance is required")
    assert isinstance(records, list)
    for record in records:
        _require(
            isinstance(record, dict) and all(name in record for name in _PROVENANCE_KEYS),
            "incomplete provenance",
        )
        try:
            provenance_from_wire({new: record[old] for old, new in _PROVENANCE_KEYS.items()})
        except NEIASecurityError as error:
            raise ContextIRError(f"invalid provenance: {error.code}") from error


def parse_ir(payload: str) -> dict[str, Any]:
    data = _load(payload, _IR_VERSION)
    elements = _items(data, "elements", "id")
    _check_elements(elements)
    frames = {frame["frameId"]: frame for frame in _items(data, "frames", "frameId")}
    for element in elements:
        frame = frames.get(element["frameId"])
        _require(frame is not None, "element references an unknown frame")
        assert frame is not None
        _require(frame.get("generation") == element["generation"], "element reference is stale")
    _check_provenance(data)
    return data


def _merge(
    items: list[dict[str, Any]], upserted: list[dict[str, Any]], removed: object, key: str
) -> list[dict[str, Any]]:
    _require(
        isinstance(removed, list) and all(isinstance(value, str) for value in removed),
        "removed ids must be strings",
    )
    assert isinstance(removed, list)
    merged = {item[key]: item for item in items}
    for value in removed:
        merged.pop(value, None)
    for item in upserted:
        merged[item[key]] = item
    return list(merged.values())


def apply_delta(base: Mapping[str, Any], payload: str) -> dict[str, Any]:
    """Return a new IR; ``base`` is not modified."""
    delta = _load(payload, _DELTA_VERSION)
    if delta["documentId"] != base["documentId"] or delta.get("baseRevision") != base["revision"]:
        raise RevisionGapError("delta does not follow the held revision")
    _require(delta["revision"] > base["revision"], "revision must increase")
    result = dict(base)
    for field in ("revision", "capturedAt", "page", "reconciliation", "truncated"):
        _require(field in delta, f"{field} is required")
        result[field] = delta[field]
    if str(delta["schemaVersion"]) != "neia.context-delta/1.0":
        _require(isinstance(delta.get("provenance"), list), "provenance is required")
        result["schemaVersion"] = "neia.context-ir/1.1"
    for field in ("shadowRoots", "warnings", "provenance"):
        if delta.get(field) is not None:
            result[field] = delta[field]
    result["frames"] = _merge(
        base["frames"],
        _items(delta, "upsertedFrames", "frameId"),
        delta.get("removedFrames"),
        "frameId",
    )
    result["elements"] = _merge(
        base["elements"],
        _items(delta, "upsertedElements", "id"),
        delta.get("removedElements"),
        "id",
    )
    # Re-validate the merged document so a bad delta cannot leave stale references behind.
    return parse_ir(json.dumps(result))
