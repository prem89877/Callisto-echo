"""CIMS human-step handoff gap: the Python validator and the TypeScript gate that pauses.

The documented flow (docs/neia/BRIDGE.md): a reviewed capability lists ``humanSteps``
(captcha / otp / authentication). The decision must reach the TypeScript engine, which refuses
the action with ``human_step_required`` until a local handoff has verified every step. Python
alone must never let a human step through unless it is one of those three, and must not weaken
any other check.
"""

import unittest
from pathlib import Path

from app.neia.security import (
    VERIFIABLE_HUMAN_STEPS,
    NEIASecurityError,
    redact_security_payload,
    validate_cims_decision,
)

ORIGIN = "https://shop.test"
REPO = Path(__file__).resolve().parents[2]


def decision(**changes):
    base = {
        "origin": ORIGIN,
        "review_status": "reviewed",
        "automation": "allowed",
        "route": "browser",
        "allowed_operations": ["click"],
        "restricted_operations": [],
        "human_steps": [],
    }
    return {**base, **changes}


def code(value, **options):
    try:
        validate_cims_decision(value, origin=ORIGIN, operation="click", **options)
    except NEIASecurityError as error:
        return error.code
    return None


class ValidatorDefaultStaysStrict(unittest.TestCase):
    def test_any_human_step_still_denies_by_default(self):
        for steps in (["otp"], ["captcha"], ["authentication"], ["manual_review"]):
            self.assertEqual(code(decision(human_steps=steps)), "CIMS_HUMAN_STEP_REQUIRED")

    def test_empty_steps_pass(self):
        self.assertIsNone(code(decision()))


class ValidatorWithHandoffOptIn(unittest.TestCase):
    def test_only_the_three_verifiable_steps_are_let_through(self):
        self.assertEqual(VERIFIABLE_HUMAN_STEPS, {"captcha", "otp", "authentication"})
        for steps in (["otp"], ["captcha"], ["authentication"], ["otp", "captcha"]):
            self.assertIsNone(code(decision(human_steps=steps), allow_verifiable_human_steps=True))

    def test_every_other_step_still_denies(self):
        for steps in (["manual_review"], ["other"], ["otp", "other"], [None], ["Otp"], "otp"):
            self.assertEqual(
                code(decision(human_steps=steps), allow_verifiable_human_steps=True),
                "CIMS_HUMAN_STEP_REQUIRED",
                steps,
            )

    def test_prohibited_and_manual_operations_stay_blocked_with_human_steps(self):
        steps = ["otp"]
        for changes, expected in (
            ({"automation": "prohibited"}, "CIMS_MANUAL_REQUIRED"),
            ({"automation": "manual_only"}, "CIMS_MANUAL_REQUIRED"),
            ({"automation": "unknown"}, "CIMS_MANUAL_REQUIRED"),
            ({"route": "manual"}, "CIMS_MANUAL_REQUIRED"),
            ({"route": "unsupported"}, "CIMS_MANUAL_REQUIRED"),
            ({"review_status": "pending"}, "CIMS_REVIEW_REQUIRED"),
            ({"review_status": "expired"}, "CIMS_REVIEW_REQUIRED"),
            ({"restricted_operations": ["click"]}, "CIMS_OPERATION_BLOCKED"),
            ({"allowed_operations": []}, "CIMS_OPERATION_BLOCKED"),
        ):
            self.assertEqual(
                code(decision(human_steps=steps, **changes), allow_verifiable_human_steps=True),
                expected,
                changes,
            )


class NoSecretInHandoffNotices(unittest.TestCase):
    def test_otp_password_and_tokens_are_redacted_from_a_notice(self):
        notice = {
            "type": "handoff.begin",
            "step": "otp",
            "otp": "123456",
            "password": "hunter2",
            "cookie": "sid=abc",
            "title": "Your code is OTP: 482913",
        }
        text = repr(redact_security_payload(notice))
        for secret in ("123456", "hunter2", "sid=abc", "482913"):
            self.assertNotIn(secret, text)


class TypeScriptGateIsTheEnforcer(unittest.TestCase):
    """Static guard: the engine pause/resume logic this change relies on is still in place."""

    def test_engine_pauses_until_a_verified_handoff(self):
        engine = (REPO / "neia/src/actions/engine.ts").read_text(encoding="utf-8")
        security = (REPO / "neia/src/security.ts").read_text(encoding="utf-8")
        self.assertIn('throw new SecurityBoundaryError("CIMS_HUMAN_STEP_REQUIRED", [...', security)
        self.assertIn("humanStepsDone !== true", security)
        self.assertIn("gate.verifiedSince(record.after, steps)", engine)
        self.assertIn('"human_step_required"', engine)
        self.assertIn("VERIFIABLE_STEPS", engine)


if __name__ == "__main__":
    unittest.main()
