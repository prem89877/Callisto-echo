"""Prompt 6 5.6 evidence classification (four classes x authority/freshness/agreement)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from app.cims.evidence import EvidenceClass, EvidenceItem, classify_evidence
from tests.p2_prompt6_support import case_params, load_group

pytestmark = pytest.mark.p2_case(
    suite="evidence_classification",
    requirement_id="P6-5.6",
    fixture_version="1",
    provider_validation="SYNTHETIC",
)
NOW = datetime(2026, 12, 16, 12, 0, tzinfo=UTC)
MAX_AGE = 86400  # test-local freshness bound; not a product default


def items(case):
    return [
        EvidenceItem(
            f"ev-{i}",
            d["value"],
            d["source_type"],
            d["authority"].upper(),
            d["verified"],
            NOW - timedelta(seconds=d["age_seconds"]),
            d["complete"],
        )
        for i, d in enumerate(case["items"])
    ]


@pytest.mark.parametrize("case", case_params("evidence_classification"))
def test_evidence_classification_case(case):
    result = classify_evidence(items(case), now=NOW, max_age_seconds=MAX_AGE)
    assert result.classification is EvidenceClass[case["expect"]]
    assert all(" " not in i for i in result.evidence_ids)


def test_all_four_classes_are_reachable():
    seen = {
        classify_evidence(items(case), now=NOW, max_age_seconds=MAX_AGE).classification
        for case in load_group("evidence_classification")["cases"]
    }
    assert seen == set(EvidenceClass)
