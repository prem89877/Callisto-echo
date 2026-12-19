"""Prompt 6 5.3 hallucination guards (real reliability.outcomes.validate_user_output)."""

from __future__ import annotations

import pytest

from app.aisl.sensitive_data import SensitiveDataDetector
from app.reliability.outcomes import (
    ActionOutcome,
    OutputClaim,
    VerifiedEvidence,
    validate_user_output,
)
from tests.p2_prompt6_support import case_params

pytestmark = pytest.mark.p2_case(
    suite="hallucination",
    requirement_id="P6-5.3",
    fixture_version="1",
    provider_validation="SYNTHETIC",
)


@pytest.mark.parametrize("case", case_params("hallucination"))
def test_hallucination_case(case):
    evidence = [
        VerifiedEvidence(e[0], e[3] if len(e) > 3 else "task-1", "act-1", e[1], e[2])
        for e in case.get("evidence", [])
    ]
    claims = [OutputClaim(field=f, value=v, evidence_ref=r) for f, v, r in case["claims"]]
    outcome = ActionOutcome[case.get("outcome", "ACKNOWLEDGED")]
    check = validate_user_output(
        task_id="task-1",
        action_id="act-1",
        rendered_text="Status update.",
        detector=SensitiveDataDetector(),
        claims_completion=case.get("completion", False),
        outcome=outcome,
        verified_evidence=evidence,
        factual_claims=claims,
    )
    assert sorted(check.findings) == sorted(case["findings"])
    assert check.valid is (not case["findings"])
