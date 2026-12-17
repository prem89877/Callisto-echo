"""CCTDE tests. Fakes stand in for AISL, UMCS, CIMS and booking providers."""

import asyncio
import json
from collections import Counter
from datetime import UTC, datetime, timedelta
from pathlib import Path

from app.cctde.booking import BookingLookup, BookingRecord, resolve_booking
from app.cctde.claims import Claim, ClaimKind, check_response
from app.cctde.contracts import Evidence, Outcome, PlanStatus, Provenance, SourceType
from app.cctde.engine import CCTDEngine
from app.cctde.parsing import SUBTASK_KEYS, TOP_KEYS
from app.cctde.ports import RetrievedContext

NOW = datetime(2026, 12, 16, tzinfo=UTC)
USER = "user-1"


def booking(ref="BKG12345", status="active", owner=USER, age=0):
    return BookingRecord(ref, "flight", status, owner, NOW - timedelta(minutes=age))


def step(key="s1", action="final_cancellation", flow="flight_hotel_train", **extra):
    base = {
        "key": key,
        "description": "do it",
        "flow": flow,
        "action": action,
        "required_inputs": [],
        "produces": [],
        "depends_on": [],
        "condition": None,
        "expected_output": "result",
    }
    return base | extra


def output(subtasks, entities=(), **extra):
    base = {
        "language": "hi-Latn",
        "intent": "cancel_flight",
        "entities": list(entities),
        "unknown_fields": [],
        "subtasks": subtasks,
        "risk_signals": [],
        "ambiguities": [],
    }
    return json.dumps(base | extra)


def entity(name, value, provenance="explicit", evidence_ids=()):
    return {
        "name": name,
        "value": value,
        "provenance": provenance,
        "evidence_ids": list(evidence_ids),
    }


class Fake:
    def __init__(self, raw, records=(), available=True, evidence=(), allowed=True):
        self.raw, self.evidence, self.allowed = raw, tuple(evidence), allowed
        self.result = BookingLookup(available, tuple(records))

    async def is_allowed(self, **_):
        return self.allowed

    async def retrieve(self, **_):
        return RetrievedContext(self.evidence)

    async def complete_plan(self, **_):
        return self.raw

    async def lookup(self, **_):
        return self.result


def run(fake, command="Meri flight cancel karo."):
    engine = CCTDEngine(screen=fake, context=fake, llm=fake, bookings=fake, clock=lambda: NOW)
    return asyncio.run(engine.plan(owner_user_id=USER, conversation_ref="c1", command=command))


def test_one_verified_booking_is_ready_but_needs_approval():
    spec = run(Fake(output([step()]), [booking()]))
    assert spec.status is PlanStatus.READY_FOR_AUTHORIZATION
    sub = spec.subtasks[0]
    assert sub.requires_human_approval and not sub.retry_eligible and sub.idempotency_key
    assert spec.fields[0].value == "BKG12345"


def test_booking_outcomes_release_no_subtasks():
    cases = [
        (Fake(output([step()])), Outcome.NO_VERIFIED_BOOKING),
        (Fake(output([step()]), [booking(status="cancelled")]), Outcome.ALREADY_CANCELLED),
        (Fake(output([step()]), [booking(), booking("BKG99999")]), Outcome.MULTIPLE_ACTIVE),
        (Fake(output([step()]), available=False), Outcome.STATUS_UNAVAILABLE),
    ]
    for fake, expected in cases:
        spec = run(fake)
        assert spec.booking_outcome is expected
        assert spec.subtasks == ()


def test_stale_and_foreign_records_are_not_trusted():
    stale = resolve_booking(BookingLookup(True, (booking(age=10),)), owner_user_id=USER, now=NOW)
    other = BookingLookup(True, (booking(owner="user-2"),))
    assert stale.outcome is Outcome.STATUS_UNAVAILABLE
    assert resolve_booking(other, owner_user_id=USER, now=NOW).outcome is (
        Outcome.NO_VERIFIED_BOOKING
    )


def test_fabricated_identifier_is_rejected():
    raw = output([step()], [entity("booking_ref", "FAKE99999")])
    spec = run(Fake(raw, [booking()]))
    assert spec.status is PlanStatus.REJECTED
    assert spec.findings == ("fabricated_identifier",)


def test_model_cannot_add_approval_or_unknown_tools():
    for raw in (
        output([step()], approved=True),
        output([step(action="delete_everything")]),
        output([step(depends_on=["s1"])]),
        "not json",
    ):
        assert run(Fake(raw, [booking()])).status is PlanStatus.REJECTED


def test_missing_values_are_asked_or_filled_from_trusted_context_only():
    raw = output(
        [step(action="bill_payment", flow="government_utility_complaints_bills")], intent="pay"
    )
    assert run(Fake(raw), "Bill bhar do").missing == ("consumer_number", "amount")
    fields = {"consumer_number": "1234567890", "amount": "850"}
    trusted = Evidence("e1", SourceType.PROVIDER_API, USER, NOW, fields)
    stored = Evidence("e1", SourceType.STORED_RECORD, USER, NOW, fields)
    assert run(Fake(raw, evidence=[stored]), "Bill bhar do").missing == ("amount",)
    filled = run(Fake(raw, evidence=[trusted]), "Bill bhar do")
    assert filled.status is PlanStatus.READY_FOR_AUTHORIZATION
    assert {f.provenance for f in filled.fields} == {Provenance.TRUSTED_RETRIEVED}
    memory = Evidence("e1", SourceType.UMCS_MEMORY, USER, NOW, fields)
    assert run(Fake(raw, evidence=[memory]), "Bill bhar do").missing


def test_dependent_step_can_use_value_produced_by_read_only_step():
    flow = "government_utility_complaints_bills"
    fetch = step(action="bill_fetch", flow=flow, produces=["amount"])
    pay = step("s2", "bill_payment", flow, depends_on=["s1"])
    raw = output([fetch, pay], [entity("consumer_number", "1234567890")], intent="pay")
    spec = run(Fake(raw), "Bill bhar do, consumer 1234567890")
    assert spec.status is PlanStatus.READY_FOR_AUTHORIZATION
    assert spec.subtasks[1].depends_on == (spec.subtasks[0].subtask_id,)


def test_blocked_input_fails_closed():
    assert run(Fake(output([step()]), allowed=False)).status is PlanStatus.REJECTED


def test_claims_and_false_completion():
    ledger = Evidence("e1", SourceType.ACTION_LEDGER, USER, NOW, {"status": "cancelled"})
    good = Claim(ClaimKind.VERIFIED, "status", "cancelled", ("e1",))
    monitor: Counter[str] = Counter()
    assert check_response("Booking cancelled.", [good], [ledger], owner_user_id=USER) == ()
    bad = check_response(
        "Cancel ho gaya, ₹500 milega.", [], [], owner_user_id=USER, monitor=monitor
    )
    assert set(bad) == {"unsupported_value", "false_completion"}
    assert monitor["false_completion"] == 1


def test_published_schema_matches_validator():
    path = Path(__file__).resolve().parents[2] / "docs" / "cctde" / "llm_output.schema.json"
    schema = json.loads(path.read_text())
    assert set(schema["required"]) == TOP_KEYS
    assert set(schema["properties"]["subtasks"]["items"]["required"]) == SUBTASK_KEYS


def test_replanning_the_same_booking_keeps_the_idempotency_key():
    first, second = (run(Fake(output([step()]), [booking()])) for _ in range(2))
    assert first.task_id != second.task_id
    assert first.subtasks[0].idempotency_key == second.subtasks[0].idempotency_key
