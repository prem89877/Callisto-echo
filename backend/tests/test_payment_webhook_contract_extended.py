"""Extra Razorpay contract checks: raw-body signature, ordering, type confusion (no database).

The helpers in ``app.cims.razorpay_contract`` are pure functions. There is no webhook route and no
database table for provider event IDs yet, so duplicate-event uniqueness under concurrency is NOT
tested here (see the NOT_IMPLEMENTED note in the checklist).
"""

import hashlib
import hmac
import itertools
import json

import pytest

from app.cims.razorpay_contract import (
    PROVIDER_STATUS,
    STATES,
    accept_event,
    next_state,
    parse_webhook_event,
    payment_mismatches,
    valid_event_id,
    verify_webhook,
)

SECRET = "whsec"
APPROVED = {"amount": 2000, "currency": "INR", "beneficiary": "m1", "reference": "t1"}


def _sign(body: bytes, secret: str = SECRET) -> str:
    return hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()


def test_signature_is_over_the_exact_raw_bytes_not_the_parsed_json() -> None:
    body = b'{"event":"payment.captured","payload":{"payment":{"id":"p1"}}}'
    signature = _sign(body)
    assert verify_webhook(body, signature, SECRET)
    assert verify_webhook(body, signature.upper(), SECRET)
    reserialized = json.dumps(json.loads(body)).encode()  # same data, different bytes
    assert reserialized != body and not verify_webhook(reserialized, signature, SECRET)
    for tampered in (body + b"\n", body.replace(b"p1", b"p2"), body[:-1], b""):
        assert not verify_webhook(tampered, signature, SECRET)
    assert not verify_webhook(body, signature, "other-secret")
    assert not verify_webhook(body, signature[:-1], SECRET)
    assert not verify_webhook(body, "g" * 64, SECRET)
    assert not verify_webhook(body.decode(), signature, SECRET)  # type: ignore[arg-type]


def test_unsafe_webhook_bodies_are_not_parsed() -> None:
    assert parse_webhook_event(b"") is None
    assert parse_webhook_event(b"[]") is None
    assert parse_webhook_event(b'{"event": "", "payload": {}}') is None
    assert parse_webhook_event(b'{"event": "x"}') is None
    assert parse_webhook_event(b"\xff\xfe") is None
    assert parse_webhook_event(b" " * 256_001) is None
    assert parse_webhook_event(b'{"event": "payment.captured", "payload": {}}') is not None


def test_event_ids_are_validated_and_only_accepted_once() -> None:
    seen: set[str] = set()
    for bad in ("", "x" * 129, "é", "a\nb", None, 7):
        assert not valid_event_id(bad)  # type: ignore[arg-type]
    assert accept_event("evt_1", seen) and not accept_event("evt_1", seen)


def test_out_of_order_statuses_never_move_a_payment_backwards() -> None:
    statuses = sorted(PROVIDER_STATUS)
    for start in STATES:
        for order in itertools.permutations(statuses, 3):
            state = start
            for status in order:
                new = next_state(state, status)
                assert new == state or new in STATES[state], (start, order, state, new)
                state = new
    assert next_state("SUCCESSFUL", "failed") == "SUCCESSFUL"
    assert next_state("SUCCESSFUL", "created") == "SUCCESSFUL"
    assert next_state("REVERSED", "captured") == "REVERSED"
    assert next_state("PENDING", "unknown-status") == "PENDING"
    assert next_state("FAILED", "captured") == "SUCCESSFUL"  # late provider capture, by design
    with pytest.raises(ValueError):
        next_state("NOPE", "captured")


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("amount", 2000.0),  # float is not the approved int
        ("amount", "2000"),
        ("amount", True),
        ("amount", 2001),
        ("currency", "inr"),
        ("currency", "USD"),
        ("beneficiary", "m2"),
        ("reference", "t2"),
        ("reference", None),
    ],
)
def test_payment_snapshot_mismatch_is_exact_and_type_strict(field: str, value: object) -> None:
    assert payment_mismatches(APPROVED, {**APPROVED, field: value}) == [field]


def test_missing_snapshot_fields_block() -> None:
    assert payment_mismatches(APPROVED, {}) == ["amount", "currency", "beneficiary", "reference"]
    assert payment_mismatches({}, APPROVED) == ["amount", "currency", "beneficiary", "reference"]
    assert payment_mismatches(APPROVED, dict(APPROVED)) == []
