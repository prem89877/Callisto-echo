import pytest

from app.contracts.enums import EXECUTION_STATES
from app.reliability.outcomes import ActionOutcome as S
from app.wore.state_machine import TRANSITIONS, StepState, TransitionRejected, transition


def move(step, target, **kwargs):
    kwargs.setdefault("actor", "WORE")
    kwargs.setdefault("expected_version", step.version)
    return transition(step, target, **kwargs)


def test_states_match_execution_schema():
    assert {s.value for s in TRANSITIONS} == EXECUTION_STATES


def test_happy_path():
    step = move(StepState("t", "r", "s"), S.AUTHORIZED, authorization_reference="a1")
    step = move(step, S.DISPATCHED)
    step = move(step, S.EXTERNALLY_VERIFIED, external_reference="x1")
    assert (step.state, step.version) == (S.EXTERNALLY_VERIFIED, 3)


@pytest.mark.parametrize(
    ("target", "kwargs", "code"),
    [
        (S.AUTHORIZED, {"actor": "IARE"}, "not_state_owner"),
        (S.AUTHORIZED, {"expected_version": 9}, "stale_version"),
        (S.DISPATCHED, {}, "transition_not_allowed"),
        (S.AUTHORIZED, {}, "authorization_reference_required"),
    ],
)
def test_rejections(target, kwargs, code):
    with pytest.raises(TransitionRejected) as error:
        move(StepState("t", "r", "s"), target, **kwargs)
    assert error.value.code == code


def test_unknown_is_never_resent_and_terminals_are_final():
    assert S.DISPATCHED not in TRANSITIONS[S.UNKNOWN]
    assert not TRANSITIONS[S.FAILED] and not TRANSITIONS[S.EXTERNALLY_VERIFIED]


def test_verification_needs_external_reference():
    with pytest.raises(TransitionRejected):
        move(StepState("t", "r", "s", state=S.ACKNOWLEDGED), S.EXTERNALLY_VERIFIED)
