"""G7 (D-149): detectors behind the five former BLOCKED Prompt 6 cases (synthetic data only)."""

from __future__ import annotations

import pytest

from app.language.analysis import analyse
from app.language.context_detection import (
    Antecedent,
    BookingCandidate,
    TaskHistoryEntry,
    detect_already_completed,
    detect_context_ambiguities,
    detect_context_dependent,
    detect_multiple_bookings,
)
from app.language.contracts import AmbiguityKind, ClarificationStatus, InputMode
from tests.iare_fakes import say


def trace(text: str, **kw):
    return analyse(say(text, **kw))


def pairs(text: str, **kw) -> set[tuple[str, str]]:
    return {(a.kind.value, a.code) for a in trace(text, **kw).ambiguities}


# ------------------------------------------------------------------ case 1: missing identifier
@pytest.mark.parametrize(
    "text",
    [
        "cancel my booking",
        "Cancel my booking please",
        "mera ticket cancel karo",
        "refund my order",
        "modify my reservation",
        "reschedule my booking",
        "track my PNR",
        "meri booking radd karo",
    ],
)
def test_missing_identifier_is_flagged_and_blocks(text: str) -> None:
    result = trace(text)
    assert ("booking_reference", "missing_identifier") in pairs(text)
    assert result.clarification is ClarificationStatus.PENDING
    assert all(a.blocking for a in result.ambiguities if a.code == "missing_identifier")


@pytest.mark.parametrize(
    "text",
    [
        "cancel booking AB12CD",
        "cancel booking ab12cd",
        "cancel my IndiGo flight 6E-2134 for tomorrow",
        "refund order 123456789",
        "cancel PNR 1234567890",
        "Cancel my flight",  # no booking object named: unchanged behaviour
        "book a flight to Delhi",
        "cancel that booking",  # deictic: context detector's job, not a missing identifier
        "show my account",
    ],
)
def test_no_missing_identifier_when_a_reference_or_no_booking_object_is_given(text: str) -> None:
    assert ("booking_reference", "missing_identifier") not in pairs(text)


def test_spelled_reference_is_not_reported_twice() -> None:
    found = [
        a
        for a in trace("cancel booking A B 1 2 3").ambiguities
        if a.kind.value == "booking_reference"
    ]
    assert [a.code for a in found] == ["spelled_reference"]


# ---------------------------------------- case 5: similar-sounding amounts
@pytest.mark.parametrize(
    "text",
    [
        "pay fifty or fifteen rupees",
        "pay thirteen ya thirty rupaye",
        "pay forty or fourteen rupees",
        "pandrah ya pachas rupaye bharo",
        "पंद्रह या पचास रुपये भरो",
    ],
)
def test_similar_sounding_amount_pair_is_flagged_in_text(text: str) -> None:
    assert ("similar_sounding", "similar_sounding_amount") in pairs(text)


@pytest.mark.parametrize(
    "text",
    ["pay fifty rupees", "pay fifteen rupees", "pay Rs 50 or Rs 15", "pay thirty and fifty rupees"],
)
def test_single_or_unrelated_number_words_are_not_flagged(text: str) -> None:
    assert ("similar_sounding", "similar_sounding_amount") not in pairs(text)


def test_voice_mode_keeps_the_existing_single_sound_alike_flag() -> None:
    result = trace("pay fifty or fifteen rupees", mode=InputMode.VOICE, confidence=0.95)
    found = [a for a in result.ambiguities if a.kind is AmbiguityKind.SIMILAR_SOUNDING]
    assert [a.code for a in found] == ["sound_alike_number"]  # not reported twice


def test_new_evidence_is_fixed_text_never_the_users_words() -> None:
    for text in ("cancel my booking", "pay fifty or fifteen rupees"):
        for a in trace(text).ambiguities:
            if a.code in {"missing_identifier", "similar_sounding_amount"}:
                assert a.evidence in {"no_reference", "number_word_pair"}


# ------------------------------------------------------------------ case 2: context dependent
@pytest.mark.parametrize(
    "text", ["cancel that one", "usi ko cancel karo", "cancel the same one", "वही रद्द करो"]
)
def test_context_reference_without_antecedent_asks(text: str) -> None:
    found = detect_context_dependent(trace(text), [])
    assert found is not None and found.code == "unresolved_reference" and found.blocking
    assert found.kind is AmbiguityKind.CONTEXT_REFERENCE


def test_context_reference_with_one_or_many_antecedents() -> None:
    t = trace("cancel that one")
    one = [Antecedent("booking", "AB12CD")]
    assert detect_context_dependent(t, one) is None
    assert detect_context_dependent(t, one + one) is None  # same thing twice is still one
    many = [Antecedent("booking", "AB12CD"), Antecedent("order", "ZX98YW")]
    found = detect_context_dependent(t, many)
    assert found is not None and found.code == "ambiguous_reference"
    assert found.evidence == "2_antecedents"


@pytest.mark.parametrize(
    "text", ["Cancel my flight", "that one is nice", "cancel that booking AB12CD", "hello"]
)
def test_context_detector_stays_quiet_without_deictic_action_or_with_a_reference(text: str) -> None:
    assert detect_context_dependent(trace(text), []) is None


# ------------------------------------------------------------------ case 3: multiple bookings
def _bookings(*refs: str) -> list[BookingCandidate]:
    return [BookingCandidate(r) for r in refs]


@pytest.mark.parametrize(
    "refs,flagged",
    [
        ((), False),
        (("AB12CD",), False),
        (("AB12CD", "XY98ZW"), True),
        (("AB12CD", "ab12cd"), False),
    ],
)
def test_multiple_bookings_boundaries(refs: tuple[str, ...], flagged: bool) -> None:
    found = detect_multiple_bookings(trace("cancel my booking"), _bookings(*refs))
    assert (found is not None) is flagged
    if found:
        assert found.kind is AmbiguityKind.BOOKING_REFERENCE and found.code == "multiple_bookings"
        assert found.evidence == "2_candidates" and found.blocking


@pytest.mark.parametrize(
    "text", ["cancel booking AB12CD", "Cancel my flight", "cancel that booking"]
)
def test_multiple_bookings_quiet_with_reference_other_object_or_deictic(text: str) -> None:
    assert detect_multiple_bookings(trace(text), _bookings("AB12CD", "XY98ZW")) is None


# ------------------------------------------------------------------ case 4: already completed
DONE = TaskHistoryEntry("cancel", "completed", "AB12CD")


def test_already_completed_matches_the_same_reference() -> None:
    found = detect_already_completed(trace("cancel booking AB12CD"), [DONE])
    assert found is not None and found.kind is AmbiguityKind.TASK_STATE
    assert found.code == "already_completed" and found.evidence == "cancel" and found.blocking


@pytest.mark.parametrize(
    "text,history",
    [
        ("cancel booking ZZ99XX", [DONE]),  # another booking
        ("cancel booking AB12CD", [TaskHistoryEntry("cancel", "in_progress", "AB12CD")]),
        ("refund booking AB12CD", [DONE]),  # another action
        (
            "cancel my booking",
            [DONE, TaskHistoryEntry("cancel", "completed", "XY98ZW")],
        ),  # unclear which
        ("book a flight", [DONE]),
        ("cancel booking AB12CD", []),
    ],
)
def test_already_completed_stays_quiet(text: str, history: list[TaskHistoryEntry]) -> None:
    assert detect_already_completed(trace(text), history) is None


def test_already_completed_without_reference_needs_exactly_one_matching_task() -> None:
    only = TaskHistoryEntry("cancel", "completed")
    assert detect_already_completed(trace("cancel my booking"), [only]) is not None


# ------------------------------------------------------------------ composition / privacy
def test_combined_detectors_and_no_reference_leak() -> None:
    t = trace("cancel my booking")
    found = detect_context_ambiguities(
        t,
        bookings=_bookings("AB12CD", "XY98ZW"),
        history=[TaskHistoryEntry("cancel", "completed", None)],
    )
    assert {a.code for a in found} == {"multiple_bookings", "already_completed"}
    assert "AB12CD" not in repr(found) and "XY98ZW" not in repr(found)
    assert detect_context_ambiguities(trace("hello")) == ()


# ------------------------------------------------------------------ extra boundaries / wiring
@pytest.mark.parametrize("text", ["pay fifty fifteen rupees", "pay fifteen rupees fifty"])
def test_pair_without_or_is_not_flagged_in_text(text: str) -> None:
    assert ("similar_sounding", "similar_sounding_amount") not in pairs(text)


@pytest.mark.parametrize("confidence,flagged", [(0.95, True), (0.5, True)])
def test_voice_sound_alike_pair_flagged_at_high_and_low_confidence(
    confidence: float, flagged: bool
) -> None:
    result = trace("pay fifty or fifteen rupees", mode=InputMode.VOICE, confidence=confidence)
    kinds = {a.kind for a in result.ambiguities}
    assert (AmbiguityKind.SIMILAR_SOUNDING in kinds) is flagged
    assert (AmbiguityKind.VOICE_RECOGNITION in kinds) is (confidence < 0.8)


def test_voice_single_number_word_high_confidence_stays_clean_of_pair_code() -> None:
    result = trace("pay fifty rupees", mode=InputMode.VOICE, confidence=0.95)
    assert "similar_sounding_amount" not in {a.code for a in result.ambiguities}


def test_missing_identifier_resolves_only_with_a_reference() -> None:
    amb = next(a for a in trace("cancel my booking").ambiguities if a.code == "missing_identifier")
    from app.language.analysis import resolves

    assert resolves(amb, "booking AB12CD") and not resolves(amb, "the one from last week")


def test_iare_asks_instead_of_acting_on_missing_identifier() -> None:
    import asyncio

    from app.iare.contracts import TaskStatus
    from tests.iare_fakes import build

    iare, deps = build()
    out = asyncio.run(iare.handle(say("cancel my booking"), conversation_ref="g7"))
    assert out.status is TaskStatus.NEEDS_CLARIFICATION and not deps.commands


def test_pair_flag_evidence_never_contains_the_utterance() -> None:
    text = "pay fifty or fifteen rupees"
    flagged = [a for a in trace(text).ambiguities if a.code == "similar_sounding_amount"]
    assert flagged and all("fifty" not in repr(a) and "fifteen" not in repr(a) for a in flagged)
