"""Prompt 6 5.8 risk decisions (real app.aasf.risk.classify_action)."""

from __future__ import annotations

import pytest

from app.aasf.contracts import RiskLevel
from app.aasf.risk import classify_action
from tests.p2_prompt6_support import case_params

pytestmark = pytest.mark.p2_case(
    suite="risk_decisions",
    requirement_id="P6-5.8",
    fixture_version="1",
    provider_validation="SYNTHETIC",
)
ORDER = [RiskLevel.LOW, RiskLevel.MEDIUM, RiskLevel.HIGH, RiskLevel.CRITICAL]


@pytest.mark.parametrize("case", case_params("risk_decisions"))
def test_risk_case(case):
    level = classify_action(case["action"]).level
    if "level" in case:
        assert level is RiskLevel[case["level"]]
    else:
        assert ORDER.index(level) >= ORDER.index(RiskLevel[case["min_level"]])
