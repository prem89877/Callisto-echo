import json
from pathlib import Path

import pytest

from app.neia.evidence import validate_evidence

_FIXTURES = Path(__file__).resolve().parents[2] / "neia" / "tests" / "fixtures"
CASES = json.loads((_FIXTURES / "evidence-parity.json").read_text())


def _evidence(record: dict[str, object]) -> dict[str, object]:
    return {
        "schemaVersion": "neia.test-evidence/1.0",
        "runAt": "2026-01-01T00:00:00Z",
        "gitSha": "unknown",
        "browser": None,
        "tests": [record],
    }


@pytest.mark.parametrize("case", CASES, ids=[c["name"] for c in CASES])
def test_evidence_parity(case: dict[str, object]) -> None:
    record: dict[str, object] = case["record"]  # type: ignore[assignment]
    assert (validate_evidence(_evidence(record)) == []) is case["valid"]


def test_missing_top_level_field_is_rejected() -> None:
    assert validate_evidence({"tests": []})
