"""Prompt 6 5.4 fact verification via the existing evidence classifier."""

from __future__ import annotations

import pytest

from app.cims.evidence import EvidenceClass, classify_evidence
from tests.p2_prompt6_support import case_params
from tests.test_p2_prompt6_evidence_classification import MAX_AGE, NOW, items

pytestmark = pytest.mark.p2_case(
    suite="fact_verification",
    requirement_id="P6-5.4",
    fixture_version="1",
    provider_validation="SYNTHETIC",
)


@pytest.mark.parametrize("case", case_params("fact_verification"))
def test_fact_verification_case(case):
    result = classify_evidence(items(case), now=NOW, max_age_seconds=MAX_AGE)
    assert result.classification is EvidenceClass[case["expect"]]
    if case["expect"] != "VERIFIED":
        assert result.classification is not EvidenceClass.VERIFIED
