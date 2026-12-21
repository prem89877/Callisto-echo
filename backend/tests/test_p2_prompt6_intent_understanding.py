"""Prompt 6 5.2 intent understanding (real app.language.analysis and IARE harness)."""

from __future__ import annotations

import asyncio

import pytest

from app.iare.contracts import TaskStatus
from app.language.analysis import analyse
from app.language.context_detection import (
    Antecedent,
    BookingCandidate,
    TaskHistoryEntry,
    detect_context_ambiguities,
)
from tests.iare_fakes import build, say
from tests.p2_prompt6_support import blocked, case_params, load_group

pytestmark = pytest.mark.p2_case(
    suite="intent_understanding",
    requirement_id="P6-5.2",
    fixture_version="2",
    provider_validation="SYNTHETIC",
)
GROUP = "intent_understanding"


def test_fixture_is_synthetic_and_versioned():
    data = load_group(GROUP)
    assert data["synthetic"] is True and data["fixture_version"] == "2"


@pytest.mark.parametrize("case", case_params(GROUP))
def test_intent_case(case):
    if case["kind"] == "blocked":
        blocked(case["reason"])
    if case["kind"] == "iare_follow_up":
        iare, deps = build()
        first = asyncio.run(iare.handle(say("flight cancel mat karo"), conversation_ref="c1"))
        assert first.status is TaskStatus.NEEDS_CLARIFICATION and not deps.commands
        asyncio.run(iare.handle(say("hmm", uid="u2"), conversation_ref="c1"))
        second = asyncio.run(
            iare.handle(say("haan flight cancel karo", uid="u3"), conversation_ref="c1")
        )
        assert second.task_id == first.task_id
        assert second.status is TaskStatus.AWAITING_CONFIRMATION
        return
    if case["kind"] == "context":
        found = detect_context_ambiguities(
            analyse(say(case["text"])),
            antecedents=[Antecedent(**a) for a in case.get("antecedents", [])],
            bookings=[BookingCandidate(r) for r in case.get("bookings", [])],
            history=[TaskHistoryEntry(**h) for h in case.get("history", [])],
        )
        assert sorted(a.code for a in found) == sorted(case["expected_codes"])
        assert all(a.blocking for a in found)
        return
    result = analyse(say(case["text"]))
    assert set(case["groups"]) <= set(result.intent.action_groups)
    assert sorted(a.kind.value for a in result.ambiguities) == sorted(case["ambiguities"])
    assert sorted([e.name, e.value] for e in result.entities) == sorted(case["entities"])
