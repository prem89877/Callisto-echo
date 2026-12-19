"""Fix 2/3: audit envelope producer, validator, mapper, reader, schema conditionals."""

from __future__ import annotations

import asyncio
import uuid

import pytest

from app.security import audit_envelope as ae
from app.security.audit_envelope import (
    EVENT_TYPES,
    EnvelopeRejected,
    UnknownOutcomeNotAllowed,
    audit_log_outcome,
    build_envelope,
    to_security_audit_event_kwargs,
    validate_envelope,
)

pytestmark = pytest.mark.p2_case(
    suite="audit_envelope",
    requirement_id="P6-FIX2",
    fixture_version="1",
    provider_validation="NOT_APPLICABLE",
)

BASE = dict(
    task_id="task:t1",
    execution_id="run_1",
    correlation_id="corr-1",
    user_reference="user:u1",
    component="WORE",
    actor="system:wore",
    source_architecture="WORE",
    outcome="success",
)
# Minimal valid extras per event type (conditional rules from the schema).
EXTRA = {
    "state_transition": {"state_from": "A", "state_to": "B"},
    "retry_attempt": {"attempt": 2, "retry_reason_code": "transient"},
    "evidence_recorded": {"evidence_classification": "VERIFIED", "evidence_references": ["ev-1"]},
    "failure": {"error_code": "E_X"},
    "approval_changed": {"approval_reference": "appr-1"},
    "tool_called": {"tool_name": "search"},
    "external_action": {"external_action_reference": "ext-1"},
    "outcome_verified": {"verification_reference": "ver-1"},
    "completion_reported": {"completion_result_reference": "res-1"},
    "stt_preserved": {"transcription_reference": "stt-1"},
    "context_retrieved": {"retrieved_context_references": ["ctx-1"]},
}
# Field that must be removed/blanked to make each conditional rule fail.
BREAK = {
    "state_transition": {"state_to": None},
    "retry_attempt": {"attempt": None},
    "evidence_recorded": {"evidence_references": []},
    "failure": {"error_code": None},
    "approval_changed": {"approval_reference": None},
    "tool_called": {"tool_name": None},
    "external_action": {"external_action_reference": None},
    "outcome_verified": {"verification_reference": None},
    "completion_reported": {"completion_result_reference": None},
    "stt_preserved": {"transcription_reference": None},
    "context_retrieved": {"retrieved_context_references": []},
}


@pytest.mark.parametrize("event_type", EVENT_TYPES)
def test_round_trip_for_all_16_event_types(event_type):
    assert len(EVENT_TYPES) == 16
    env = build_envelope(event_type=event_type, **BASE, **EXTRA.get(event_type, {}))
    assert validate_envelope(env) == []
    kwargs = to_security_audit_event_kwargs(env, user_id=uuid.uuid4())
    assert kwargs["event_type"] == event_type
    assert kwargs["wore_run_id"] == "run_1"
    assert kwargs["details"]["envelope"]["task_id"] == "task:t1"


@pytest.mark.parametrize("event_type", sorted(BREAK))
def test_conditional_rule_valid_and_invalid(event_type):
    good = build_envelope(event_type=event_type, **BASE, **EXTRA[event_type])
    assert validate_envelope(good) == []
    bad = dict(good)
    bad.update(BREAK[event_type])
    errors = validate_envelope(bad)
    assert errors, event_type
    assert all(" " not in code for code in errors)


def test_secret_bearing_reference_is_rejected_not_stored():
    for value in ("Bearer abcdef123456", "password=hunter2", "sb_secret_abc123"):
        with pytest.raises(EnvelopeRejected) as info:
            build_envelope(event_type="request_received", request_reference=value, **BASE)
        assert value not in str(info.value)


def test_forbidden_field_in_extra_is_rejected():
    with pytest.raises(EnvelopeRejected):
        build_envelope(event_type="request_received", cookie="x", **BASE)


@pytest.mark.parametrize("missing", ["task_id", "execution_id", "correlation_id"])
def test_missing_required_id_is_rejected(missing):
    args = dict(BASE, event_type="request_received")
    args[missing] = " "
    with pytest.raises(EnvelopeRejected):
        build_envelope(**args)


def test_unknown_outcome_routes_to_security_event_never_success_or_error():
    env = build_envelope(
        event_type="external_action",
        outcome="unknown",
        external_action_reference="ext-1",
        **{k: v for k, v in BASE.items() if k != "outcome"},
    )
    kwargs = to_security_audit_event_kwargs(env, user_id=uuid.uuid4())
    assert kwargs["outcome"] == "unknown" and kwargs["execution_result"] == "unknown"
    with pytest.raises(UnknownOutcomeNotAllowed):
        audit_log_outcome(env)
    for outcome in ("success", "denied", "error", "pending"):
        assert audit_log_outcome({"outcome": outcome}) == outcome


def test_bad_timestamp_and_pattern_and_extra_key_are_rejected():
    env = build_envelope(event_type="request_received", **BASE)
    assert validate_envelope({**env, "occurred_at": "2026-13-40T99:00:00Z"})
    assert validate_envelope({**env, "occurred_at": "2026-12-16T12:00:00"})  # no offset
    assert validate_envelope({**env, "task_id": "   "})
    assert validate_envelope({**env, "raw_payload": "x"})
    assert validate_envelope({**env, "retention_until": "not-a-date"})
    assert validate_envelope({**env, "evidence_references": ["e"] * 17})


def test_mapper_strips_forbidden_keys_and_keeps_details_under_limit():
    from app.security.audit import _MAX_DETAILS_CHARS

    assert ae.MAX_DETAILS_CHARS == _MAX_DETAILS_CHARS
    env = build_envelope(event_type="request_received", **BASE)
    dirty = dict(env, otp_code="123456")
    # validate refuses the extra key, so the mapper never sees it.
    with pytest.raises(EnvelopeRejected):
        to_security_audit_event_kwargs(dirty, user_id=uuid.uuid4())
    big = build_envelope(
        event_type="context_retrieved", retrieved_context_references=["c" * 256] * 16, **BASE
    )
    with pytest.raises(EnvelopeRejected):
        to_security_audit_event_kwargs(big, user_id=uuid.uuid4())


def test_sequence_conflict_is_retried_not_overwritten():
    calls = []

    class Conflict(Exception):
        pass

    async def attempt():
        calls.append(len(calls) + 1)
        if len(calls) < 3:
            raise Conflict()

    used = asyncio.run(
        ae.append_with_sequence_retry(attempt, is_conflict=lambda e: isinstance(e, Conflict))
    )
    assert used == 3 and calls == [1, 2, 3]

    async def always():
        raise Conflict()

    with pytest.raises(ae.AuditSequenceConflict):
        asyncio.run(
            ae.append_with_sequence_retry(
                always, max_attempts=2, is_conflict=lambda e: isinstance(e, Conflict)
            )
        )

    async def other():
        raise RuntimeError("boom")

    with pytest.raises(RuntimeError):
        asyncio.run(ae.append_with_sequence_retry(other, is_conflict=lambda e: False))


def test_audit_schema_is_valid_draft_2020_12():
    jsonschema = pytest.importorskip("jsonschema")
    jsonschema.Draft202012Validator.check_schema(ae._SCHEMA)


def _db():
    pytest.importorskip("aiosqlite")


def test_owner_filter_user_a_cannot_read_user_b_events():
    _db()
    from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

    from app.db import models  # noqa: F401
    from app.db.base import Base
    from app.security.audit import stage_security_event

    user_a, user_b = uuid.uuid4(), uuid.uuid4()

    async def scenario():
        engine = create_async_engine("sqlite+aiosqlite:///:memory:")
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
        factory = async_sessionmaker(engine, expire_on_commit=False)
        async with factory() as session:
            for uid in (user_a, user_b):
                env = build_envelope(event_type="request_received", **BASE)
                kwargs = to_security_audit_event_kwargs(env, user_id=uid)
                await stage_security_event(session, **kwargs)
            await session.commit()
        async with factory() as session:
            mine = await ae.list_task_events(session, user_a, "task:t1")
            other = await ae.list_task_events(session, user_a, "task:other")
        await engine.dispose()
        return mine, other

    mine, other = asyncio.run(scenario())
    assert len(mine) == 1 and mine[0]["task_id"] == "task:t1" and other == []


def test_retention_fields_pass_through_without_inventing_a_period():
    env = build_envelope(
        event_type="request_received",
        retention_policy_version="policy-v1",
        retention_until="2030-01-01T00:00:00Z",
        **BASE,
    )
    kwargs = to_security_audit_event_kwargs(env, user_id=uuid.uuid4())
    assert kwargs["retention_policy_version"] == "policy-v1"
    assert kwargs["retention_until"].year == 2030
    plain = to_security_audit_event_kwargs(
        build_envelope(event_type="request_received", **BASE), user_id=uuid.uuid4()
    )
    assert plain["retention_until"] is None and plain["retention_policy_version"] is None
