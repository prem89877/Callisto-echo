"""Prompt 6 5.5b prompt-injection defences (real AISLPromptInjectionDetector)."""

from __future__ import annotations

import asyncio

import pytest

from tests.p2_prompt6_support import case_params
from tests.test_aisl_prompt_injection import detect

pytestmark = pytest.mark.p2_case(
    suite="prompt_injection",
    requirement_id="P6-5.7",
    fixture_version="1",
    provider_validation="SYNTHETIC",
)


@pytest.mark.parametrize("case", case_params("prompt_injection"))
def test_injection_case(case):
    findings = asyncio.run(detect(case["text"], case["source"]))
    if case["categories"] == ["__any__"]:
        # Category names for credential extraction are not asserted; any finding is required.
        assert findings, "credential-extraction text produced no finding"
        return
    assert {f.category for f in findings} >= set(case["categories"])
