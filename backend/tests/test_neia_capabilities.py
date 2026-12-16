"""CIMS capability_handler: decisions only from reviewed records, everything else denies."""

import asyncio
import unittest
from dataclasses import replace
from datetime import UTC, datetime, timedelta

from app.neia.capabilities import CapabilityReview, ReviewedCapabilityHandler
from app.neia.security import NEIASecurityError, validate_cims_decision

ORIGIN = "https://shop.test"
REVIEWED_AT = datetime(2026, 12, 1, tzinfo=UTC)
NOW = datetime(2026, 12, 15, tzinfo=UTC)  # fixed clock: the 90-day rule must not age the tests
ADMIN = "5d1c2b6e-8c1d-4a53-9a43-0d3a3b0e8c11"

RECORD = CapabilityReview(
    provider_ref="cims:shop",
    origin=ORIGIN,
    automation="allowed",
    route="browser",
    allowed_operations=("click", "navigate"),
    restricted_operations=("download",),
    required_authentication=(),
    human_steps=(),
    limitations=("test only",),
    review_status="reviewed",
    reviewed_at=REVIEWED_AT,
    policy_reference="policy-1",
    reviewed_by=ADMIN,
)

DECISION = {
    "providerRef": "cims:shop",
    "origin": ORIGIN,
    "automation": "allowed",
    "allowedOperations": ["click", "navigate"],
    "restrictedOperations": ["download"],
    "requiredAuthentication": [],
    "route": "browser",
    "humanSteps": [],
    "limitations": ["test only"],
    "reviewStatus": "reviewed",
    "policyReference": "policy-1",
    "reviewedAt": REVIEWED_AT.isoformat(),
}


class Store:
    def __init__(self, records=(), error=None, delay=0.0):
        self.records, self.error, self.delay = list(records), error, delay
        self.asked: list[str] = []

    async def reviews_for_origin(self, origin):
        self.asked.append(origin)
        if self.delay:
            await asyncio.sleep(self.delay)
        if self.error is not None:
            raise self.error
        return self.records


class CapabilityHandler(unittest.IsolatedAsyncioTestCase):
    async def ask(self, store, origin=ORIGIN, operation="click", **options):
        options.setdefault("clock", lambda: NOW)
        return await ReviewedCapabilityHandler(store, **options)(origin, operation)

    async def test_reviewed_record_gives_the_camel_case_decision(self):
        self.assertEqual(await self.ask(Store([RECORD])), DECISION)

    async def test_decision_passes_the_bridge_validator(self):
        decision = await self.ask(Store([RECORD]))
        snake = {
            "origin": decision["origin"],
            "review_status": decision["reviewStatus"],
            "automation": decision["automation"],
            "route": decision["route"],
            "allowed_operations": decision["allowedOperations"],
            "restricted_operations": decision["restrictedOperations"],
            "human_steps": decision["humanSteps"],
        }
        validate_cims_decision(snake, origin=ORIGIN, operation="click")

    async def test_manual_only_record_is_returned_but_the_validator_denies_it(self):
        decision = await self.ask(Store([replace(RECORD, automation="manual_only")]))
        self.assertEqual(decision["automation"], "manual_only")
        with self.assertRaises(NEIASecurityError) as caught:
            validate_cims_decision(
                {
                    "origin": ORIGIN,
                    "review_status": "reviewed",
                    "automation": decision["automation"],
                    "route": "browser",
                    "allowed_operations": ["click"],
                },
                origin=ORIGIN,
                operation="click",
            )
        self.assertEqual(caught.exception.code, "CIMS_MANUAL_REQUIRED")

    async def test_origin_is_normalized_before_the_store_is_asked(self):
        store = Store([RECORD])
        self.assertEqual(await self.ask(store, "HTTPS://Shop.Test:443/cart?x=1"), DECISION)
        self.assertEqual(store.asked, [ORIGIN])

    async def test_unknown_origin_is_denied(self):
        self.assertIsNone(await self.ask(Store([])))

    async def test_bad_origin_never_reaches_the_store(self):
        store = Store([RECORD])
        for origin in ("", "   ", "javascript:alert(1)", "ftp://shop.test", "shop.test", None, 7):
            self.assertIsNone(await self.ask(store, origin), origin)
        self.assertEqual(store.asked, [])

    async def test_unknown_blank_or_restricted_operation_is_denied(self):
        store = Store([RECORD])
        for operation in ("type", "", "  ", "download", "CLICK", None):
            self.assertIsNone(await self.ask(store, operation=operation), operation)

    async def test_unreviewed_records_are_denied(self):
        for status in ("pending", "expired", "revoked", "Reviewed", ""):
            record = replace(RECORD, review_status=status)
            self.assertIsNone(await self.ask(Store([record])), status)

    async def test_two_reviewed_records_for_one_origin_are_denied(self):
        other = replace(RECORD, provider_ref="cims:other")
        self.assertIsNone(await self.ask(Store([RECORD, other])))

    async def test_a_pending_record_beside_a_reviewed_one_does_not_change_the_answer(self):
        pending = replace(RECORD, provider_ref="cims:next", review_status="pending")
        self.assertEqual(await self.ask(Store([pending, RECORD])), DECISION)

    async def test_store_returning_another_origin_is_denied(self):
        self.assertIsNone(await self.ask(Store([replace(RECORD, origin="https://evil.test")])))

    async def test_malformed_records_are_denied(self):
        for changes in (
            {"allowed_operations": "click"},
            {"allowed_operations": ("click", 1)},
            {"human_steps": None},
            {"provider_ref": ""},
            {"automation": None},
            {"reviewed_at": datetime(2026, 12, 1)},  # naive
            {"reviewed_at": "2026-12-01"},
            {"policy_reference": ""},
        ):
            record = replace(RECORD, **changes)
            self.assertIsNone(await self.ask(Store([record])), changes)

    async def test_store_error_is_denied_and_its_text_is_not_logged(self):
        store = Store(error=RuntimeError("password=hunter2"))
        with self.assertLogs("app.neia.capabilities", level="WARNING") as logs:
            self.assertIsNone(await self.ask(store))
        self.assertNotIn("hunter2", "\n".join(logs.output))

    async def test_store_timeout_is_denied(self):
        self.assertIsNone(await self.ask(Store([RECORD], delay=1.0), timeout=0.05))

    async def test_returned_decision_cannot_change_the_record(self):
        decision = await self.ask(Store([RECORD]))
        decision["allowedOperations"].append("type")
        self.assertEqual(RECORD.allowed_operations, ("click", "navigate"))


    async def test_review_younger_than_90_days_is_accepted(self):
        record = replace(RECORD, reviewed_at=NOW - timedelta(days=89, hours=23))
        self.assertIsNotNone(await self.ask(Store([record])))

    async def test_review_of_90_days_or_more_is_denied_even_if_status_says_reviewed(self):
        # The lookup checks the age itself, so a delayed expiry job cannot let it through.
        for age in (timedelta(days=90), timedelta(days=91), timedelta(days=400)):
            record = replace(RECORD, reviewed_at=NOW - age)
            self.assertIsNone(await self.ask(Store([record])), age)

    async def test_review_without_reviewer_or_time_is_denied(self):
        for changes in (
            {"reviewed_by": None},
            {"reviewed_by": ""},
            {"reviewed_by": "  "},
            {"reviewed_by": 7},
            {"reviewed_at": None},
        ):
            self.assertIsNone(await self.ask(Store([replace(RECORD, **changes)])), changes)

    async def test_review_dated_in_the_future_is_denied(self):
        record = replace(RECORD, reviewed_at=NOW + timedelta(minutes=1))
        self.assertIsNone(await self.ask(Store([record])))

    async def test_max_age_cannot_be_raised_above_90_days(self):
        with self.assertRaises(ValueError):
            ReviewedCapabilityHandler(Store([RECORD]), max_age=timedelta(days=91))
        with self.assertRaises(ValueError):
            ReviewedCapabilityHandler(Store([RECORD]), max_age=timedelta(0))

    async def test_decision_never_carries_the_reviewer_id(self):
        decision = await self.ask(Store([RECORD]))
        self.assertNotIn(ADMIN, repr(decision))


if __name__ == "__main__":
    unittest.main()
