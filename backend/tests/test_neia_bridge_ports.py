"""CIMS/AASF/audit handlers over the bridge: a fake NEIA process, then the real TS server."""

import asyncio
import json
import shutil
import sys
import unittest
from pathlib import Path

from app.neia.bridge import NEIABridge
from tests.helpers import allow_permit

PEER = Path(__file__).resolve().parents[2] / "neia" / "tests" / "fixtures" / "bridge-peer.ts"
ORIGIN = "https://shop.test"

# Relays: execute() carries the message the "child" sends; the reply is Python's answer.
FAKE = r"""
import json, sys
for line in sys.stdin:
    message = json.loads(line)
    if message.get("method") != "action.execute":
        continue
    send = message["params"]["request"]
    print(json.dumps(send), flush=True)
    reply = {} if "id" not in send else json.loads(sys.stdin.readline())
    print(json.dumps({"id": message["id"], "result": reply}), flush=True)
"""

REQUEST = {
    "requestId": "r1",
    "action": "click",
    "origin": ORIGIN,
    "risk": "high",
    "targetFingerprint": "f" * 64,
    "summary": "Pay",
}


def capability(**changes):
    return {
        "providerRef": "p",
        "origin": ORIGIN,
        "automation": "allowed",
        "allowedOperations": ["click"],
        "restrictedOperations": [],
        "requiredAuthentication": [],
        "route": "browser",
        "humanSteps": [],
        "limitations": [],
        "reviewStatus": "reviewed",
        **changes,
    }


def receipt(**changes):
    return {
        "decision": "approved",
        "approvalId": "a",
        "requestId": "r1",
        "policyVersion": "1",
        "targetFingerprint": "f" * 64,
        "authorizationRef": "ref",
        "expiresAt": "2099-01-01T00:00:00Z",
        **changes,
    }


def returning(value):
    async def handler(*_):
        if isinstance(value, Exception):
            raise value
        return value

    return handler


class Aasf:
    def __init__(self, issued=None, verified=True):
        self.request_approval = returning(receipt() if issued is None else issued)
        self.verify_receipt = returning(verified)


def ask(method, params, **bridge_options):
    async def run():
        async with NEIABridge(
            permit_check=allow_permit, command=[sys.executable, "-c", FAKE], **bridge_options
        ) as bridge:
            message = {"id": "up-1", "method": method, "params": params}
            return json.loads(await bridge.execute(json.dumps(message)))

    return asyncio.run(run())


class CapabilityRequests(unittest.TestCase):
    params = {"origin": ORIGIN, "operation": "click"}

    def code(self, handler):
        return ask("capability.request", self.params, capability_handler=handler)["error"]["code"]

    def test_allowed_decision_is_forwarded_without_extra_fields(self):
        handler = returning(capability(secretNote="x"))
        reply = ask("capability.request", self.params, capability_handler=handler)
        self.assertEqual(reply["result"], capability())

    def test_none_is_forwarded(self):
        reply = ask("capability.request", self.params, capability_handler=returning(None))
        self.assertIsNone(reply["result"])

    def test_denials(self):
        self.assertEqual(self.code(None), "CIMS_ADAPTER_REQUIRED")
        self.assertEqual(self.code(returning(RuntimeError("password=x"))), "CIMS_LOOKUP_FAILED")
        self.assertEqual(self.code(returning("yes")), "CIMS_CAPABILITY_MISSING")
        self.assertEqual(
            self.code(returning(capability(reviewStatus="pending"))), "CIMS_REVIEW_REQUIRED"
        )
        self.assertEqual(self.code(returning(capability(limitations={1}))), "CIMS_LOOKUP_FAILED")

    def decision(self, **changes):
        handler = returning(capability(**changes))
        return ask("capability.request", self.params, capability_handler=handler)

    def test_verifiable_human_steps_are_forwarded_so_the_engine_can_hand_off(self):
        # Before: any humanSteps made Python reply with an error code, so the TypeScript engine
        # never saw the steps and the handoff could not start. The engine still blocks the
        # action until a local handoff verified every step; Python only transports the decision.
        for steps in (["otp"], ["captcha"], ["authentication"], ["authentication", "otp"]):
            reply = self.decision(humanSteps=steps)
            self.assertNotIn("error", reply, steps)
            self.assertEqual(reply["result"]["humanSteps"], steps)

    def test_other_human_steps_still_deny(self):
        for steps in (
            ["manual_review"],
            ["other"],
            ["unknown"],
            [""],
            [1],
            ["otp", "manual_review"],
            ["OTP"],
            "otp",
            None,
        ):
            reply = self.decision(humanSteps=steps)
            self.assertEqual(reply["error"]["code"], "CIMS_HUMAN_STEP_REQUIRED", steps)

    def test_human_steps_never_relax_the_other_checks(self):
        cases = (
            ({"automation": "manual_only"}, "CIMS_MANUAL_REQUIRED"),
            ({"automation": "prohibited"}, "CIMS_MANUAL_REQUIRED"),
            ({"route": "manual"}, "CIMS_MANUAL_REQUIRED"),
            ({"reviewStatus": "pending"}, "CIMS_REVIEW_REQUIRED"),
            ({"reviewStatus": "expired"}, "CIMS_REVIEW_REQUIRED"),
            ({"origin": "https://evil.test"}, "CIMS_REVIEW_REQUIRED"),
            ({"allowedOperations": ["navigate"]}, "CIMS_OPERATION_BLOCKED"),
            ({"restrictedOperations": ["click"]}, "CIMS_OPERATION_BLOCKED"),
        )
        for changes, code in cases:
            reply = self.decision(humanSteps=["otp"], **changes)
            self.assertEqual(reply["error"]["code"], code, changes)

    def test_forwarded_decision_carries_no_secret_field(self):
        reply = self.decision(humanSteps=["otp"], otpValue="123456", password="x")
        self.assertEqual(set(reply["result"]), set(capability(humanSteps=["otp"])))


class AasfRequests(unittest.TestCase):
    def request(self, handler):
        return ask("aasf.request", {"request": REQUEST}, aasf_handler=handler)

    def verify(self, handler, held=None):
        params = {"receipt": held or receipt(), "request": REQUEST}
        return ask("aasf.verify", params, aasf_handler=handler)

    def test_receipt_and_pending_are_forwarded(self):
        self.assertEqual(self.request(Aasf())["result"], receipt())
        pending = receipt(decision="pending")
        self.assertEqual(self.request(Aasf(pending))["result"]["decision"], "pending")

    def test_request_denials(self):
        self.assertEqual(self.request(None)["error"]["code"], "AASF_PORT_REQUIRED")
        self.assertEqual(
            self.request(Aasf(RuntimeError("boom")))["error"]["code"], "AASF_PORT_FAILED"
        )
        self.assertEqual(
            self.request(Aasf({"decision": "sure"}))["error"]["code"], "AASF_RECEIPT_INVALID"
        )

    def test_verification_comes_only_from_the_handler(self):
        self.assertEqual(self.verify(Aasf())["result"], {"valid": True})
        for verified in (False, "true", 1, None):
            reply = self.verify(Aasf(verified=verified))
            self.assertEqual(reply["error"]["code"], "AASF_APPROVAL_DENIED", verified)
        self.assertIn("error", self.verify(Aasf(verified=RuntimeError("boom"))))
        self.assertIn("error", self.verify(None))

    def test_mismatched_or_expired_receipts_fail_even_if_verified(self):
        for held, code in (
            (receipt(targetFingerprint="0" * 64), "AASF_RECEIPT_MISMATCH"),
            (receipt(requestId="r2"), "AASF_RECEIPT_MISMATCH"),
            (receipt(expiresAt="2000-01-01T00:00:00Z"), "AASF_APPROVAL_EXPIRED"),
        ):
            self.assertEqual(self.verify(Aasf(), held)["error"]["code"], code)


class Audit(unittest.TestCase):
    def test_events_reach_the_sink_redacted_and_sink_failure_is_harmless(self):
        seen = []

        async def sink(event):
            seen.append(event)
            raise RuntimeError("sink down")

        async def run():
            async with NEIABridge(
                permit_check=allow_permit, command=[sys.executable, "-c", FAKE], audit_sink=sink
            ) as bridge:
                event = {"reasonCode": "X", "details": {"password": "hunter2"}}
                message = {"method": "audit.event", "params": {"event": event}}
                await bridge.execute(json.dumps(message))

        asyncio.run(run())
        self.assertEqual(seen, [{"reasonCode": "X", "details": {"password": "[REDACTED]"}}])


class Stop(unittest.TestCase):
    def test_stop_session_cancels_a_pending_handler(self):
        cancelled = []

        async def run():
            started = asyncio.Event()

            async def never(*_):
                started.set()
                try:
                    await asyncio.sleep(60)
                except asyncio.CancelledError:
                    cancelled.append(True)
                    raise

            async with NEIABridge(
                permit_check=allow_permit,
                command=[sys.executable, "-c", FAKE],
                capability_handler=never,
                timeout=0.5,
            ) as bridge:
                bridge._spawn(
                    bridge._serve(
                        "up-9", "capability.request", {"origin": ORIGIN, "operation": "click"}
                    )
                )
                await started.wait()
                try:
                    await bridge.stop_session()  # the fake child never answers this
                except Exception:
                    pass
                self.assertEqual(cancelled, [True])  # before __aexit__ cancels leftovers

        asyncio.run(run())
        self.assertEqual(cancelled, [True])


@unittest.skipIf(shutil.which("node") is None, "needs Node 22.6+")
class RealBridgeServer(unittest.TestCase):
    """Python bridge <-> real neia serve() and ports; only the browser session is fake."""

    def run_peer(self, **handlers):
        events = []

        async def sink(event):
            events.append(event)

        async def run():
            command = [
                shutil.which("node"),
                "--no-warnings",
                "--experimental-strip-types",
                str(PEER),
            ]
            async with NEIABridge(
                permit_check=allow_permit, command=command, audit_sink=sink, **handlers
            ) as bridge:
                await bridge.start_session("u", "p")
                outcome = json.loads(
                    await bridge.execute(
                        json.dumps({"id": "1", "targetId": "T", "kind": "press", "key": "Enter"})
                    )
                )
                snapshot = await bridge.capture_and_inspect("T")
                await bridge.stop_session()
                return outcome, snapshot

        outcome, snapshot = asyncio.run(run())
        return outcome, snapshot, events

    def test_round_trip_and_typescript_wire_passes_python_validation(self):
        outcome, snapshot, events = self.run_peer(
            capability_handler=returning(capability()), aasf_handler=Aasf()
        )
        self.assertTrue(outcome["capability"]["ok"], outcome)
        self.assertEqual(outcome["approval"], {"ok": True, "value": "approved"})
        self.assertEqual(events[0]["reasonCode"], "PEER")
        self.assertEqual(snapshot.raw_content, "Peer\nline one\nline two\nopaque label")
        opaque = [p for p in snapshot.provenance if p.frame_id == "F"]
        self.assertTrue(opaque and all("opaque-origin" in p.taint for p in opaque))

    def test_no_handlers_means_denied(self):
        outcome, _, _ = self.run_peer()
        self.assertEqual(outcome["capability"], {"ok": False, "code": "CIMS_ADAPTER_REQUIRED"})
        self.assertEqual(outcome["approval"], {"ok": False, "code": "AASF_PORT_REQUIRED"})

    def test_forged_receipt_is_denied(self):
        outcome, _, _ = self.run_peer(aasf_handler=Aasf(verified=False))
        self.assertEqual(outcome["approval"], {"ok": False, "code": "AASF_APPROVAL_DENIED"})


if __name__ == "__main__":
    unittest.main()
