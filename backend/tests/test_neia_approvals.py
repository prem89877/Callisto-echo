"""aasf_handler: pending/denied/expired never run, one receipt works once, nothing self-approves."""

import asyncio
import unittest
import uuid
from datetime import UTC, datetime

from app.aasf.signing import sign
from app.neia.approvals import POLICY_VERSION, NEIAApprovalHandler
from app.neia.security import NEIASecurityError, validate_aasf_receipt

KEY = "k" * 40
USER = str(uuid.uuid4())
RUN = "neia:5b0c8c1e-0d54-4c1b-9d7e-3f6a1b2c4d01"
ORIGIN = "https://shop.test"
FP = "f" * 64
REQUEST = {
    "requestId": "r1",
    "action": "click",
    "origin": ORIGIN,
    "risk": "high",
    "targetFingerprint": FP,
    "summary": "Pay now",
}


class MemoryBackend:
    """In-memory stand-in for the per-user AASF approval store."""

    def __init__(self, user_id=USER, error=None, delay=0.0):
        self.user_id, self.error, self.delay = user_id, error, delay
        self.rows: dict[str, dict] = {}
        self.created = 0
        self.consumed: list[str] = []

    async def _gate(self):
        if self.delay:
            await asyncio.sleep(self.delay)
        if self.error is not None:
            raise self.error

    def _mine(self, row):
        return row if row is not None and row["user_id"] == self.user_id else None

    async def find(self, run_id, step_id):
        await self._gate()
        for row in self.rows.values():
            if self._mine(row) and row["run_id"] == run_id and row["step_id"] == step_id:
                return dict(row)
        return None

    async def get(self, approval_id):
        await self._gate()
        row = self._mine(self.rows.get(approval_id))
        return None if row is None else dict(row)

    async def create(self, *, run_id, step_id, action, target, parameters, ttl_seconds):
        from app.aasf.approvals import parameter_fingerprint

        await self._gate()
        now = int(datetime.now(UTC).timestamp())
        row = {
            "id": str(uuid.uuid4()),
            "user_id": self.user_id,
            "run_id": run_id,
            "step_id": step_id,
            "action": action,
            "target": target,
            "parameters": parameters,
            "parameter_fingerprint": parameter_fingerprint(action, target, parameters),
            "nonce": "n" * 64,
            "issued_at": now,
            "expires_at": now + ttl_seconds,
            "status": "PENDING",
            "signature": None,
        }
        self.rows[row["id"]] = row
        self.created += 1
        return dict(row)

    async def consume(self, approval_id):
        await self._gate()
        row = self._mine(self.rows.get(approval_id))
        if row is None or row["status"] != "APPROVED":
            return False
        row["status"] = "CONSUMED"
        self.consumed.append(approval_id)
        return True

    # What the web app's POST /aasf/approvals/{id}/{decision} does; not part of the handler.
    def decide(self, approval_id, status):
        row = self.rows[approval_id]
        row["status"] = status
        if status == "APPROVED":
            row["signature"] = sign(row, KEY)


def handler(backend, **options):
    options.setdefault("signing_key", KEY)
    return NEIAApprovalHandler(backend, user_id=USER, run_id=RUN, **options)


def run(coro):
    return asyncio.run(coro)


def approved_receipt(backend, h):
    receipt = run(h.request_approval(REQUEST))
    backend.decide(receipt["approvalId"], "APPROVED")
    return run(h.request_approval(REQUEST))


class RequestApproval(unittest.TestCase):
    def test_new_request_is_pending_and_asks_the_user(self):
        backend = MemoryBackend()
        receipt = run(handler(backend).request_approval(REQUEST))
        self.assertEqual(receipt["decision"], "pending")
        self.assertEqual(receipt["requestId"], "r1")
        self.assertEqual(receipt["targetFingerprint"], FP)
        self.assertEqual(receipt["policyVersion"], POLICY_VERSION)
        self.assertNotIn("authorizationRef", receipt)
        row = backend.rows[receipt["approvalId"]]
        self.assertEqual((row["action"], row["target"]), ("neia.click", ORIGIN))
        self.assertEqual(row["status"], "PENDING")

    def test_the_same_request_id_reuses_the_pending_approval(self):
        backend = MemoryBackend()
        h = handler(backend)
        first = run(h.request_approval(REQUEST))
        second = run(h.request_approval(REQUEST))
        self.assertEqual(first["approvalId"], second["approvalId"])
        self.assertEqual(backend.created, 1)

    def test_user_approval_gives_an_approved_receipt(self):
        backend = MemoryBackend()
        receipt = approved_receipt(backend, handler(backend))
        self.assertEqual(receipt["decision"], "approved")
        self.assertEqual(receipt["authorizationRef"], f"aasf:approval:{receipt['approvalId']}")
        self.assertNotIn(backend.rows[receipt["approvalId"]]["signature"], str(receipt))

    def test_not_approved_states_never_give_an_approved_receipt(self):
        for status, expected in (
            ("REJECTED", "denied"),
            ("REVOKED", "denied"),
            ("CONSUMED", "denied"),
            ("SUPERSEDED", "denied"),
            ("WHATEVER", "denied"),
        ):
            backend = MemoryBackend()
            h = handler(backend)
            first = run(h.request_approval(REQUEST))
            backend.rows[first["approvalId"]]["status"] = status
            self.assertEqual(run(h.request_approval(REQUEST))["decision"], expected, status)

    def test_expired_pending_and_expired_approved_are_expired(self):
        for status in ("PENDING", "APPROVED"):
            backend = MemoryBackend()
            h = handler(backend)
            first = run(h.request_approval(REQUEST))
            row = backend.rows[first["approvalId"]]
            row["expires_at"] = row["issued_at"] - 1
            row["status"] = status
            row["signature"] = sign(row, KEY) if status == "APPROVED" else None
            self.assertEqual(run(h.request_approval(REQUEST))["decision"], "expired", status)

    def test_approved_row_with_a_bad_signature_is_denied(self):
        backend = MemoryBackend()
        h = handler(backend)
        first = run(h.request_approval(REQUEST))
        row = backend.rows[first["approvalId"]]
        row["status"], row["signature"] = "APPROVED", "0" * 64
        self.assertEqual(run(h.request_approval(REQUEST))["decision"], "denied")

    def test_same_request_id_with_other_content_is_a_mismatch(self):
        backend = MemoryBackend()
        h = handler(backend)
        run(h.request_approval(REQUEST))
        for changes in (
            {"summary": "Pay 10x"},
            {"targetFingerprint": "0" * 64},
            {"origin": "https://evil.test"},
            {"action": "type"},
            {"risk": "low"},
        ):
            with self.assertRaises(NEIASecurityError) as caught:
                run(h.request_approval({**REQUEST, **changes}))
            self.assertEqual(caught.exception.code, "AASF_RECEIPT_MISMATCH", changes)
        self.assertEqual(backend.created, 1)

    def test_missing_or_short_signing_key_never_creates_a_request(self):
        for key in (None, "", "short"):
            backend = MemoryBackend()
            with self.assertRaises(NEIASecurityError) as caught:
                run(handler(backend, signing_key=key).request_approval(REQUEST))
            self.assertEqual(caught.exception.code, "AASF_SIGNING_KEY_MISSING")
            self.assertEqual(backend.created, 0)

    def test_malformed_requests_are_refused(self):
        h = handler(MemoryBackend())
        for changes in (
            {"requestId": ""},
            {"requestId": None},
            {"action": " "},
            {"action": "x" * 200},
            {"origin": "javascript:alert(1)"},
            {"origin": None},
            {"risk": ""},
            {"targetFingerprint": ""},
            {"summary": 5},
        ):
            with self.assertRaises(NEIASecurityError, msg=str(changes)):
                run(h.request_approval({**REQUEST, **changes}))

    def test_summary_is_redacted_and_capped_before_it_is_stored(self):
        backend = MemoryBackend()
        request = {**REQUEST, "summary": "login password=hunter2 " + "x" * 500}
        run(handler(backend).request_approval(request))
        stored = next(iter(backend.rows.values()))["parameters"]["summary"]
        self.assertNotIn("hunter2", stored)
        self.assertLessEqual(len(stored), 200)

    def test_backend_error_and_timeout_deny(self):
        with self.assertRaises(RuntimeError):
            run(handler(MemoryBackend(error=RuntimeError("db down"))).request_approval(REQUEST))
        with self.assertRaises(TimeoutError):
            run(handler(MemoryBackend(delay=1.0), timeout=0.05).request_approval(REQUEST))

    def test_the_handler_has_no_way_to_approve(self):
        for name in ("approve", "decide", "sign", "transition"):
            self.assertFalse(hasattr(NEIAApprovalHandler, name), name)
            self.assertFalse(hasattr(MemoryBackend(), "approve"), name)


class VerifyReceipt(unittest.TestCase):
    def setUp(self):
        self.backend = MemoryBackend()
        self.h = handler(self.backend)
        self.receipt = approved_receipt(self.backend, self.h)

    def verify(self, receipt=None, request=None, h=None):
        held = self.receipt if receipt is None else receipt
        return run((h or self.h).verify_receipt(held, request or REQUEST))

    def test_valid_receipt_verifies_once_and_is_consumed(self):
        self.assertTrue(self.verify())
        self.assertEqual(self.backend.consumed, [self.receipt["approvalId"]])

    def test_replay_is_denied(self):
        self.assertTrue(self.verify())
        self.assertFalse(self.verify())
        self.assertEqual(len(self.backend.consumed), 1)

    def test_a_consumed_approval_cannot_be_requested_again_under_the_same_id(self):
        self.assertTrue(self.verify())
        self.assertEqual(run(self.h.request_approval(REQUEST))["decision"], "denied")

    def test_receipt_is_bound_to_request_id_target_and_content(self):
        for changes in (
            {"requestId": "r2"},
            {"targetFingerprint": "0" * 64},
            {"origin": "https://evil.test"},
            {"summary": "other"},
            {"action": "type"},
            {"risk": "low"},
        ):
            self.assertFalse(self.verify(request={**REQUEST, **changes}), changes)
        self.assertEqual(self.backend.consumed, [])

    def test_tampered_receipts_are_denied(self):
        for changes in (
            {"decision": "pending"},
            {"decision": "denied"},
            {"requestId": "r2"},
            {"targetFingerprint": "0" * 64},
            {"authorizationRef": "aasf:approval:other"},
            {"authorizationRef": ""},
            {"expiresAt": "2099-01-01T00:00:00Z"},
            {"expiresAt": "garbage"},
            {"expiresAt": "2026-12-15T00:00:00"},
            {"expiresAt": None},
            {"approvalId": str(uuid.uuid4())},
            {"approvalId": "not-a-uuid"},
            {"approvalId": f"standing:{uuid.uuid4()}"},
            {"approvalId": None},
            {"approvalId": self.receipt["approvalId"].upper()},
        ):
            self.assertFalse(self.verify(receipt={**self.receipt, **changes}), changes)
        self.assertEqual(self.backend.consumed, [])

    def test_unapproved_or_badly_signed_rows_are_denied(self):
        row = self.backend.rows[self.receipt["approvalId"]]
        for status, signature in (
            ("PENDING", None),
            ("REJECTED", None),
            ("REVOKED", None),
            ("SUPERSEDED", None),
            ("APPROVED", "0" * 64),
            ("APPROVED", None),
        ):
            row["status"], row["signature"] = status, signature
            self.assertFalse(self.verify(), (status, signature))
        self.assertEqual(self.backend.consumed, [])

    def test_expired_approval_is_denied(self):
        row = self.backend.rows[self.receipt["approvalId"]]
        row["expires_at"] = row["issued_at"] - 1
        row["signature"] = sign(row, KEY)
        receipt = {
            **self.receipt,
            "expiresAt": datetime.fromtimestamp(row["expires_at"], UTC).isoformat(),
        }
        self.assertFalse(self.verify(receipt=receipt))

    def test_a_row_edited_after_signing_is_denied(self):
        row = self.backend.rows[self.receipt["approvalId"]]
        row["target"] = "https://evil.test"
        self.assertFalse(self.verify())

    def test_another_user_cannot_use_the_receipt(self):
        other_user = str(uuid.uuid4())
        other_backend = MemoryBackend(user_id=other_user)
        other_backend.rows = self.backend.rows  # same table; each backend is bound to one user
        other = NEIAApprovalHandler(other_backend, user_id=other_user, run_id=RUN, signing_key=KEY)
        self.assertFalse(self.verify(h=other))
        self.assertEqual(self.backend.consumed, [])

    def test_another_run_cannot_use_the_receipt(self):
        other = NEIAApprovalHandler(
            self.backend,
            user_id=USER,
            run_id="neia:5b0c8c1e-0d54-4c1b-9d7e-3f6a1b2c4d09",
            signing_key=KEY,
        )
        self.assertFalse(self.verify(h=other))

    def test_missing_or_short_key_denies(self):
        for key in (None, "", "short", "j" * 40):
            self.assertFalse(self.verify(h=handler(self.backend, signing_key=key)), key)
        self.assertEqual(self.backend.consumed, [])

    def test_backend_error_and_timeout_deny(self):
        with self.assertRaises(RuntimeError):
            self.verify(h=handler(MemoryBackend(error=RuntimeError("db down"))))
        with self.assertRaises(TimeoutError):
            self.verify(h=handler(MemoryBackend(delay=1.0), timeout=0.05))

    def test_malformed_receipt_or_request_denies(self):
        self.assertFalse(self.verify(receipt={}))
        with self.assertRaises(NEIASecurityError):
            self.verify(request={**REQUEST, "requestId": ""})

    def test_bridge_validator_accepts_only_a_verified_approved_receipt(self):
        snake = {
            "decision": self.receipt["decision"],
            "request_id": self.receipt["requestId"],
            "target_fingerprint": self.receipt["targetFingerprint"],
            "authorization_ref": self.receipt["authorizationRef"],
            "expires_at": self.receipt["expiresAt"],
        }
        request = {"request_id": "r1", "target_fingerprint": FP}
        validate_aasf_receipt(snake, request, verified=self.verify())
        with self.assertRaises(NEIASecurityError):
            validate_aasf_receipt(snake, request, verified=self.verify())  # replay is False


class RunIdRule(unittest.TestCase):
    def test_only_neia_uuid_run_ids_are_accepted(self):
        for bad in ("neia-run-1", "wore:abc", "other", "neia:123"):
            with self.assertRaises(ValueError, msg=bad):
                NEIAApprovalHandler(MemoryBackend(), user_id=USER, run_id=bad, signing_key=KEY)


if __name__ == "__main__":
    unittest.main()
