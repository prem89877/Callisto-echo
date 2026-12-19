"""NEIAPermitAdapter: True only for an AASF PERMIT; everything else fails closed."""

import time
import unittest

from app.aasf.contracts import ApprovalEvidence
from app.neia.bridge import NEIABridge, NEIABridgeError
from app.neia.permit import NEIAPermitAdapter

USER = "11111111-1111-4111-8111-111111111111"
RUN = "neia:22222222-2222-4222-8222-222222222222"
INSTR = "buy the blue shirt"


def req(kind: str = "scroll", **extra: object) -> dict:
    return {"id": "step-1", "targetId": "t1", "kind": kind, **extra}


def adapter(**kw: object) -> NEIAPermitAdapter:
    return NEIAPermitAdapter(
        user_id=USER, run_id=RUN, original_user_instruction=kw.pop("instr", INSTR), **kw
    )  # type: ignore[arg-type]


class PermitTests(unittest.IsolatedAsyncioTestCase):
    async def test_low_risk_action_permitted(self) -> None:
        self.assertTrue(await adapter()(req("scroll")))

    async def test_high_risk_without_approval_denied(self) -> None:
        self.assertFalse(await adapter()(req("click")))

    async def test_high_risk_with_matching_approval_permitted(self) -> None:
        async def evidence(action: str, target: str, fp: str, step: str) -> ApprovalEvidence:
            now = time.time()
            return ApprovalEvidence(
                required=True,
                approved_by_user_id=USER,
                approved_at_epoch=now - 1,
                expires_at_epoch=now + 60,
                parameter_fingerprint=fp,
            )

        self.assertTrue(await adapter(approval_evidence=evidence)(req("click")))

    async def test_approval_for_other_user_or_fingerprint_denied(self) -> None:
        async def other(action: str, target: str, fp: str, step: str) -> ApprovalEvidence:
            now = time.time()
            return ApprovalEvidence(
                approved_by_user_id="someone-else",
                approved_at_epoch=now - 1,
                expires_at_epoch=now + 60,
                parameter_fingerprint=fp,
            )

        async def stale(action: str, target: str, fp: str, step: str) -> ApprovalEvidence:
            now = time.time()
            return ApprovalEvidence(
                approved_by_user_id=USER,
                approved_at_epoch=now - 1,
                expires_at_epoch=now + 60,
                parameter_fingerprint="0" * 64,
            )

        self.assertFalse(await adapter(approval_evidence=other)(req("click")))
        self.assertFalse(await adapter(approval_evidence=stale)(req("click")))

    async def test_malformed_unknown_and_missing_instruction_denied(self) -> None:
        a = adapter()
        self.assertFalse(await a({"id": "s", "kind": "scroll"}))
        self.assertFalse(await a(req("download")))
        self.assertFalse(await a({"id": 5, "targetId": "t", "kind": "scroll"}))
        self.assertFalse(await adapter(instr="  ")(req("scroll")))

    async def test_scope_session_and_errors_fail_closed(self) -> None:
        self.assertFalse(await adapter(authorization_scope=("neia.wait",))(req("scroll")))
        self.assertFalse(await adapter(session_state="EXPIRED")(req("scroll")))

        def boom(_: object) -> object:
            raise RuntimeError("pdp down")

        self.assertFalse(await adapter(authorizer=boom)(req("scroll")))  # type: ignore[arg-type]

    async def test_request_cannot_widen_identity_or_scope(self) -> None:
        extra = req("scroll", user_id="other", authenticated_user_id="other", scope=["x"])
        self.assertTrue(await adapter()(extra))
        self.assertFalse(await adapter(authorization_scope=())(extra))

    async def test_bridge_without_permit_still_denies(self) -> None:
        bridge = NEIABridge(
            capability_handler=object(),  # type: ignore[arg-type]
            aasf_handler=object(),  # type: ignore[arg-type]
            audit_sink=object(),  # type: ignore[arg-type]
        )
        with self.assertRaises(NEIABridgeError):
            await bridge.execute('{"id": "s", "targetId": "t", "kind": "scroll"}')


if __name__ == "__main__":
    unittest.main()
