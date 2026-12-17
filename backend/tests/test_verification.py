"""Verification engine tests with fake sources."""

import asyncio
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

from app.cctde.booking import ACTIVE
from app.verification.adapters import BookingListing, VerifiedBookingPort
from app.verification.authority import Domain, SourceKind
from app.verification.contracts import (
    LookupState,
    Observation,
    Outcome,
    SourceResponse,
    VerificationRequest,
    VerificationResult,
)
from app.verification.engine import VerificationEngine

NOW = datetime(2026, 12, 16, tzinfo=UTC)
USER, REF = "user-1", "BKG12345"
API, PORTAL = SourceKind.PROVIDER_API, SourceKind.AUTH_PORTAL
MESSAGE, UPLOAD = SourceKind.CONFIRMATION_MESSAGE, SourceKind.USER_EVIDENCE


def seen(kind, status="confirmed", age=0, issued=None, owner=USER):
    at = NOW - timedelta(minutes=age)
    return Observation(kind, kind.value, owner, REF, status, at, issued or at, "ref-1")


class Source:
    supports = frozenset({Domain.BOOKING_STATUS})

    def __init__(self, kind, status=None, state=LookupState.FOUND, **extra):
        self.kind, self.source_id, self.state, self.calls = kind, kind.value, state, 0
        self.observation = seen(kind, status, **extra) if status else None

    async def lookup(self, **_):
        self.calls += 1
        if self.state is LookupState.UNAVAILABLE:
            raise ConnectionError
        return SourceResponse(self.state, self.observation)


class Store:
    def __init__(self, broken=False):
        self.rows, self.broken = [], broken

    async def append(self, _owner, observations):
        if self.broken:
            raise OSError
        self.rows += observations


def check(*sources, supplied=(), store=None, **options):
    engine = VerificationEngine(sources, store=store or Store(), clock=lambda: NOW)
    request = VerificationRequest(Domain.BOOKING_STATUS, USER, REF, **options)
    return asyncio.run(engine.verify(request, supplied))


def test_agreeing_authoritative_sources_verify():
    result = check(Source(PORTAL, "confirmed"), Source(API, "confirmed"))
    assert result.outcome is Outcome.VERIFIED and result.safe_to_act
    assert result.supporting[0].source_kind is API


def test_authoritative_disagreement_is_a_conflict():
    result = check(Source(API, "confirmed"), Source(PORTAL, "cancelled"))
    assert result.outcome is Outcome.CONFLICT and result.status is None and result.needs_human


def test_older_notice_is_history_but_cancellation_notice_conflicts():
    old = seen(MESSAGE, "confirmed", issued=NOW - timedelta(days=9))
    assert check(Source(API, "cancelled"), supplied=[old]).outcome is Outcome.VERIFIED
    cancelled = seen(MESSAGE, "cancelled")
    assert check(Source(API, "confirmed"), supplied=[cancelled]).outcome is Outcome.CONFLICT


def test_user_evidence_disagreement_blocks_only_consequential_checks():
    upload = [seen(UPLOAD, "cancelled")]
    assert check(Source(API, "confirmed"), supplied=upload).outcome is Outcome.VERIFIED
    strict = check(Source(API, "confirmed"), supplied=upload, consequential=True)
    assert strict.outcome is Outcome.CONFLICT


def test_messages_alone_are_unverified_and_cannot_pose_as_api():
    assert check(supplied=[seen(MESSAGE)]).outcome is Outcome.UNVERIFIED
    forged = check(supplied=[seen(API)])
    assert forged.outcome is Outcome.UNKNOWN
    assert "supplied_source_rejected" in forged.findings


def test_unknown_reasons_and_stale_evidence_is_preserved():
    down = check(Source(API, state=LookupState.UNAVAILABLE))
    assert down.reason == "source_unavailable" and down.manual_retry_allowed
    assert check(Source(API, state=LookupState.NOT_FOUND)).reason == "record_not_found"
    store = Store()
    old = check(Source(API, "confirmed", age=10), store=store)
    assert old.reason == "stale_evidence" and len(store.rows) == 1


def test_foreign_record_and_unrecorded_evidence_are_not_used():
    foreign = check(Source(API, "confirmed", owner="user-2"))
    assert foreign.outcome is Outcome.UNKNOWN and "ownership_mismatch" in foreign.findings
    lost = check(Source(API, "confirmed"), store=Store(broken=True), consequential=True)
    assert lost.outcome is Outcome.UNKNOWN


def test_repeated_failures_open_the_breaker():
    source = Source(API, state=LookupState.UNAVAILABLE)
    engine = VerificationEngine([source], store=Store(), clock=lambda: NOW)
    request = VerificationRequest(Domain.BOOKING_STATUS, USER, REF)
    for _ in range(5):
        asyncio.run(engine.verify(request))
    assert source.calls == 6


def test_cctde_booking_adapter():
    class Directory:
        def __init__(self, complete):
            self.complete = complete

        async def list_bookings(self, **_):
            return BookingListing(self.complete, ((REF, "flight"),))

    engine = VerificationEngine([Source(API, "confirmed")], store=Store(), clock=lambda: NOW)
    good = VerifiedBookingPort(Directory(True), engine, clock=lambda: NOW)
    assert asyncio.run(good.lookup(owner_user_id=USER)).records[0].status == ACTIVE
    partial = VerifiedBookingPort(Directory(False), engine, clock=lambda: NOW)
    assert not asyncio.run(partial.lookup(owner_user_id=USER)).available


def test_schema_matches_result_fields():
    path = Path(__file__).resolve().parents[2] / "docs/verification/verification_result.schema.json"
    schema = json.loads(path.read_text())
    assert set(schema["required"]) == set(VerificationResult.__dataclass_fields__)
