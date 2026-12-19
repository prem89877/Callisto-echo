"""Prompt 6 5.10 multilingual and STT behaviour (real app.language.analysis)."""

from __future__ import annotations

import pytest

from app.language.analysis import analyse
from app.language.contracts import InputMode
from tests.iare_fakes import say
from tests.p2_prompt6_support import blocked, case_params

pytestmark = pytest.mark.p2_case(
    suite="multilingual_stt",
    requirement_id="P6-5.10",
    fixture_version="1",
    provider_validation="SYNTHETIC",
)
GROUP = "multilingual_stt"


@pytest.mark.parametrize("case", case_params(GROUP))
def test_multilingual_case(case):
    kind = case["kind"]
    if kind == "blocked":
        blocked(case["reason"])
    if kind == "preserve":
        utterance = say(case["text"], mode=InputMode.VOICE, confidence=0.9)
        result = analyse(utterance)
        assert result.original.transcript == case["text"]
        assert result.original.sha256 == utterance.sha256
        return
    if kind == "voice":
        utterance = say(case["text"], mode=InputMode.VOICE, confidence=case["confidence"])
        result = analyse(utterance)
        assert sorted(a.kind.value for a in result.ambiguities) == case["ambiguities"]
        assert result.original.transcript == case["text"]
        return
    result = analyse(say(case["text"]))
    assert list(result.intent.action_groups) == case["groups"]
    assert sorted(a.kind.value for a in result.ambiguities) == sorted(case["ambiguities"])
    assert result.intent.negated is case["negated"]
