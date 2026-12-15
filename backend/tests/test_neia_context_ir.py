import json

import pytest

from app.neia.context_ir import ContextIRError, RevisionGapError, apply_delta, parse_ir


def _element(element_id: str, name: str) -> dict:
    frame_id, generation, node = element_id.split(":")
    return {
        "id": element_id,
        "frameId": frame_id,
        "generation": int(generation),
        "backendNodeId": int(node),
        "name": name,
    }


def _ir(**changes: object) -> dict:
    data = {
        "schemaVersion": "neia.context-ir/1.0",
        "documentId": "T",
        "revision": 1,
        "page": {"url": "", "title": ""},
        "capturedAt": "2026-01-01T00:00:00Z",
        "frames": [{"frameId": "M", "generation": 1}],
        "elements": [_element("M:1:1", "Save")],
        "shadowRoots": [],
        "warnings": [],
        "reconciliation": "complete",
        "truncated": False,
    }
    return {**data, **changes}


def _delta(**changes: object) -> str:
    data = {
        "schemaVersion": "neia.context-delta/1.0",
        "documentId": "T",
        "baseRevision": 1,
        "revision": 2,
        "capturedAt": "2026-01-01T00:00:01Z",
        "page": {"url": "", "title": ""},
        "upsertedFrames": [],
        "removedFrames": [],
        "upsertedElements": [_element("M:1:2", "New")],
        "removedElements": ["M:1:1"],
        "shadowRoots": None,
        "warnings": None,
        "reconciliation": "complete",
        "truncated": False,
    }
    return json.dumps({**data, **changes})


def test_parses_and_applies_delta_without_mutating_base() -> None:
    base = parse_ir(json.dumps(_ir()))
    updated = apply_delta(base, _delta())
    assert [element["name"] for element in updated["elements"]] == ["New"]
    assert updated["revision"] == 2
    assert base["revision"] == 1


def test_rejects_revision_gap() -> None:
    with pytest.raises(RevisionGapError):
        apply_delta(_ir(revision=4), _delta())


def test_rejects_stale_reference_after_frame_navigation() -> None:
    delta = _delta(
        upsertedFrames=[{"frameId": "M", "generation": 2}],
        upsertedElements=[],
        removedElements=[],
    )
    with pytest.raises(ContextIRError):
        apply_delta(_ir(), delta)


@pytest.mark.parametrize(
    "payload",
    [
        "not json",
        "[]",
        json.dumps(_ir(schemaVersion="neia.context-ir/2.0")),
        json.dumps(_ir(revision=True)),
        json.dumps(_ir(frames=[])),
        json.dumps(_ir(elements=[_element("M:1:1", "a"), _element("M:1:1", "b")])),
    ],
)
def test_rejects_invalid_payloads(payload: str) -> None:
    with pytest.raises(ContextIRError):
        parse_ir(payload)
