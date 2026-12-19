"""Provenance from NEIA to AISL: validation, hand-off and contract parity."""

import asyncio
import json
import unittest
from dataclasses import dataclass, field, fields
from pathlib import Path
from types import SimpleNamespace

from app.aisl.neia_adapter import AISLNEIAAdapter, NEIAPageSnapshot, snapshot_from_wire
from app.aisl.types import AISLOutcome
from app.neia.context_ir import ContextIRError, apply_delta, parse_ir
from app.neia.security import CONTENT_KINDS, BrowserProvenance, NEIASecurityError

CONTRACTS = Path(__file__).resolve().parents[2] / "neia" / "contracts"


def record(**changes):
    return {
        "source_id": "s",
        "origin": "https://shop.test",
        "frame_id": "M",
        "captured_at": "2026-01-01T00:00:00Z",
        "content_kind": "visible_text",
        "trust": "untrusted",
        "taint": ["web-content"],
        **changes,
    }


def wire(**changes):
    return {
        "raw_content": "a\nb",
        "compact_ir": "{}",
        "source_uri": None,
        "provenance": [record()],
        "segments": [{"text": "a", "provenance": 0}, {"text": "b", "provenance": 0}],
        **changes,
    }


def ir(version="1.1", **changes):
    camel = {
        "sourceId": "T",
        "origin": "https://shop.test",
        "frameId": "M",
        "capturedAt": "t",
        "contentKind": "document",
        "trust": "untrusted",
        "taint": ["web-content"],
    }
    return {
        "schemaVersion": f"neia.context-ir/{version}",
        "documentId": "T",
        "revision": 1,
        "page": {},
        "capturedAt": "t",
        "frames": [],
        "elements": [],
        "shadowRoots": [],
        "warnings": [],
        "reconciliation": "complete",
        "truncated": False,
        "provenance": [camel],
        **changes,
    }


class Validation(unittest.TestCase):
    def test_valid_wire(self):
        snapshot = snapshot_from_wire("T", wire())
        self.assertEqual(snapshot.provenance[0].origin, "https://shop.test")

    def test_opaque_origin_needs_the_taint(self):
        ok = record(origin="null", taint=["web-content", "opaque-origin"])
        snapshot = snapshot_from_wire("T", wire(provenance=[ok]))
        self.assertEqual(snapshot.provenance[0].origin, "null")
        with self.assertRaises(NEIASecurityError):
            snapshot_from_wire("T", wire(provenance=[record(origin="null")]))

    def test_invalid_provenance_rejects_the_snapshot(self):
        bad = [
            wire(provenance=None),
            wire(provenance=[]),
            wire(segments=None),
            wire(segments=["a"]),
            wire(provenance=[record(trust="trusted")]),
            wire(provenance=[record(origin="file:///etc")]),
            wire(provenance=[record(content_kind="instructions")]),
            wire(provenance=[record(frame_id="")]),
            wire(segments=[{"text": "a\nb", "provenance": 1}]),
            wire(segments=[{"text": "a\nb", "provenance": -1}]),
            wire(segments=[{"text": "a", "provenance": 0}]),  # "b" would be unattributed
        ]
        untrusted_missing = record()
        del untrusted_missing["trust"]
        bad.append(wire(provenance=[untrusted_missing]))
        for value in bad:
            with self.subTest(value=value), self.assertRaises(NEIASecurityError):
                snapshot_from_wire("T", value)

    def test_direct_construction_is_checked_too(self):
        with self.assertRaises(NEIASecurityError):
            NEIAPageSnapshot("T", "a", "{}", provenance=(record(),), segments=(("a", 0),))
        NEIAPageSnapshot("T", "legacy", "{}")  # pre-1.1 producers keep working

    def test_context_ir(self):
        parse_ir(json.dumps(ir()))
        legacy = ir("1.0")
        del legacy["provenance"]
        parse_ir(json.dumps(legacy))
        for bad in (
            ir(provenance=None),
            ir(provenance=[{}]),
            ir(provenance=[{**ir()["provenance"][0], "trust": "trusted"}]),
        ):
            with self.assertRaises(ContextIRError):
                parse_ir(json.dumps(bad))

    def test_delta_replaces_provenance(self):
        delta = {
            "schemaVersion": "neia.context-delta/1.1",
            "documentId": "T",
            "baseRevision": 1,
            "revision": 2,
            "capturedAt": "t",
            "page": {},
            "upsertedFrames": [],
            "removedFrames": [],
            "upsertedElements": [],
            "removedElements": [],
            "shadowRoots": None,
            "warnings": None,
            "reconciliation": "complete",
            "truncated": False,
            "provenance": [],
        }
        self.assertEqual(apply_delta(ir(), json.dumps(delta))["provenance"], [])
        del delta["provenance"]
        with self.assertRaises(ContextIRError):
            apply_delta(ir(), json.dumps(delta))


class Parity(unittest.TestCase):
    def test_schemas_match_the_python_record(self):
        def snake(name):
            return "".join(f"_{c.lower()}" if c.isupper() else c for c in name)

        python = {f.name for f in fields(BrowserProvenance)}
        for schema in ("page-snapshot", "context-ir", "context-delta"):
            data = json.loads((CONTRACTS / f"{schema}.schema.json").read_text())
            block = data["$defs"]["provenance"]
            self.assertIn("provenance", data["required"])
            self.assertEqual({snake(k) for k in block["required"]}, python, schema)
            self.assertEqual(set(block["properties"]["contentKind"]["enum"]), CONTENT_KINDS)
            self.assertEqual(block["properties"]["trust"], {"const": "untrusted"})


@dataclass(frozen=True)
class Request:
    source_kind: str = "webpage"
    metadata: dict = field(default_factory=dict)


class HandOff(unittest.TestCase):
    def test_aisl_receives_provenance_and_taint_on_both_scans(self):
        calls = []

        class Ingress:
            async def inspect(self, **kwargs):
                calls.append(kwargs)
                taint = SimpleNamespace(derive=lambda name: name)
                return SimpleNamespace(
                    request=Request(),
                    result=SimpleNamespace(outcome=AISLOutcome.ALLOW),
                    payload=SimpleNamespace(taint=taint),
                )

        class Boundary:
            async def from_neia(self, inspected):
                return "segment"

        adapter = AISLNEIAAdapter(ingress=Ingress(), boundary=Boundary())
        result = asyncio.run(adapter.scan_snapshot(snapshot_from_wire("T", wire())))
        self.assertEqual(result.context_segment, "segment")
        self.assertEqual(len(result.provenance), 1)
        for call in calls:
            metadata = call["metadata"]
            self.assertEqual(metadata["neia_taint"], ["web-content"])
            self.assertEqual(metadata["neia_origins"], ["https://shop.test"])
            self.assertEqual(metadata["neia_provenance"][0]["frame_id"], "M")
        self.assertEqual(calls[1]["metadata"]["representation"], "NEIA_COMPACT_IR")


if __name__ == "__main__":
    unittest.main()
