"""Wiring: three handlers, no approve=, one session per user, shutdown closes the browser."""

import asyncio
import inspect
import json
import sys
import tempfile
import unittest
import uuid
from pathlib import Path

from app.neia.bridge import NEIABridge, NEIABridgeError
from app.neia.security import NEIASecurityError
from app.neia.wiring import (
    NEIAHandlers,
    NEIASessionRegistry,
    NEIAWiringError,
    build_db_handlers,
    construct_bridge,
    neia_user_session,
)
from tests.helpers import allow_permit

USER_A = str(uuid.uuid4())
USER_B = str(uuid.uuid4())
KEY = "k" * 40
FIXED_RUN = "neia:5b0c8c1e-0d54-4c1b-9d7e-3f6a1b2c4d03"

# Fake child: appends every call to LOG, answers {}; session.start can fail; action.execute asks
# for a legacy approval and returns whatever the bridge answered.
FAKE = """
import json, os, sys
log = os.environ["FAKE_LOG"]
for line in sys.stdin:
    message = json.loads(line)
    method = message["method"]
    with open(log, "a") as handle:
        handle.write(json.dumps({"method": method, "params": message.get("params")}) + "\\n")
    if method == "session.start" and os.environ.get("FAKE_FAIL_START") == "1":
        print(json.dumps({"id": message["id"], "error": {"code": "BOOM", "message": "x"}}),
              flush=True)
    elif method == "action.execute":
        ask = {"id": "approval-1", "method": "approval.request", "params": {"summary": "Pay"}}
        print(json.dumps(ask), flush=True)
        reply = json.loads(sys.stdin.readline())
        print(json.dumps({"id": message["id"], "result": reply["result"]}), flush=True)
    else:
        print(json.dumps({"id": message["id"], "result": {}}), flush=True)
"""


async def _cims(origin: str, operation: str) -> None:
    return None


class _Aasf:
    async def request_approval(self, request):
        return {"decision": "pending"}

    async def verify_receipt(self, receipt, request) -> bool:
        return False


async def _audit(event: dict) -> None:
    return None


def _handlers() -> NEIAHandlers:
    return NEIAHandlers(capability=_cims, aasf=_Aasf(), audit=_audit, permit=allow_permit)


class _Store:
    async def reviews_for_origin(self, origin):
        return ()


class _Backend:
    async def find(self, run_id, step_id):
        return None

    async def get(self, approval_id):
        return None

    async def create(self, **_):
        raise AssertionError("not used")

    async def consume(self, approval_id) -> bool:
        return False


class Wiring(unittest.TestCase):
    def setUp(self) -> None:
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.log = Path(self.dir.name) / "calls.jsonl"
        self.command = [sys.executable, "-c", FAKE]
        self.env = {"FAKE_LOG": str(self.log)}

    def calls(self) -> list[dict]:
        if not self.log.exists():
            return []
        return [json.loads(line) for line in self.log.read_text().splitlines()]

    def methods(self) -> list[str]:
        return [call["method"] for call in self.calls()]

    def test_construction_passes_all_three_handlers_and_no_approve(self) -> None:
        handlers = _handlers()
        bridge = construct_bridge(handlers, production=False)
        self.assertIsInstance(bridge, NEIABridge)
        self.assertIs(bridge._capability_handler, handlers.capability)
        self.assertIs(bridge._aasf_handler, handlers.aasf)
        self.assertIs(bridge._audit_sink, handlers.audit)
        self.assertIsNone(bridge._approve)
        self.assertNotIn("approve", inspect.signature(construct_bridge).parameters)
        self.assertNotIn("approve", inspect.signature(neia_user_session).parameters)

    def test_missing_handler_is_refused(self) -> None:
        for missing in ("capability", "aasf", "audit"):
            fields = {"capability": _cims, "aasf": _Aasf(), "audit": _audit}
            fields[missing] = None
            with self.assertRaises(NEIAWiringError) as caught:
                construct_bridge(NEIAHandlers(**fields), production=False)
            self.assertEqual(caught.exception.code, "HANDLER_MISSING")

    def test_bad_ids_fail_before_any_process_starts(self) -> None:
        async def run(user: str, profile: str) -> None:
            async with neia_user_session(
                user_id=user,
                profile_id=profile,
                handlers=_handlers(),
                production=False,
                command=self.command,
                env=self.env,
            ):
                pass

        for user, profile in [
            ("not-a-uuid", "main"),
            ("../etc", "main"),
            (USER_A, "../x"),
            (USER_A, ""),
            (USER_A, "a" * 65),
            (USER_A, "-lead"),
        ]:
            with self.assertRaises(ValueError):
                asyncio.run(run(user, profile))
        self.assertEqual(self.calls(), [])

    def test_session_starts_with_user_and_profile_and_stops_on_exit(self) -> None:
        async def run() -> None:
            async with neia_user_session(
                user_id=USER_A,
                profile_id="main",
                handlers=_handlers(),
                production=False,
                headless=True,
                command=self.command,
                env=self.env,
            ):
                pass

        asyncio.run(run())
        calls = self.calls()
        self.assertEqual([c["method"] for c in calls], ["session.start", "session.stop"])
        self.assertEqual(
            calls[0]["params"], {"userId": USER_A, "profileId": "main", "headless": True}
        )

    def test_session_stops_when_the_block_raises(self) -> None:
        async def run() -> None:
            async with neia_user_session(
                user_id=USER_A,
                profile_id="main",
                handlers=_handlers(),
                production=False,
                command=self.command,
                env=self.env,
            ):
                raise RuntimeError("caller bug")

        with self.assertRaises(RuntimeError):
            asyncio.run(run())
        self.assertEqual(self.methods(), ["session.start", "session.stop"])

    def test_failed_start_raises_and_leaves_nothing_registered(self) -> None:
        async def run() -> NEIASessionRegistry:
            registry = NEIASessionRegistry()
            with self.assertRaises(NEIABridgeError) as caught:
                await registry.open(
                    user_id=USER_A,
                    profile_id="main",
                    handlers=_handlers(),
                    production=False,
                    command=self.command,
                    env={**self.env, "FAKE_FAIL_START": "1"},
                )
            self.assertEqual(caught.exception.code, "BOOM")
            self.assertIsNone(registry.get(USER_A))
            # the user is not locked out: a later start can work
            await registry.open(
                user_id=USER_A,
                profile_id="main",
                handlers=_handlers(),
                production=False,
                command=self.command,
                env=self.env,
            )
            await registry.aclose()
            return registry

        asyncio.run(run())

    def test_registry_keeps_users_apart_and_closes_every_session(self) -> None:
        async def run() -> None:
            async with NEIASessionRegistry() as registry:
                a = await registry.open(
                    user_id=USER_A,
                    profile_id="main",
                    handlers=_handlers(),
                    production=False,
                    command=self.command,
                    env=self.env,
                )
                b = await registry.open(
                    user_id=USER_B,
                    profile_id="main",
                    handlers=_handlers(),
                    production=False,
                    command=self.command,
                    env=self.env,
                )
                self.assertIsNot(a, b)
                self.assertIs(registry.get(USER_A), a)
                self.assertIs(registry.get(USER_B), b)
                with self.assertRaises(NEIAWiringError) as caught:
                    await registry.open(
                        user_id=USER_A,
                        profile_id="other",
                        handlers=_handlers(),
                        production=False,
                        command=self.command,
                        env=self.env,
                    )
                self.assertEqual(caught.exception.code, "SESSION_EXISTS")
            self.assertIsNone(registry.get(USER_A))

        asyncio.run(run())
        starts = [c["params"]["userId"] for c in self.calls() if c["method"] == "session.start"]
        self.assertEqual(sorted(starts), sorted([USER_A, USER_B]))
        self.assertEqual(self.methods().count("session.stop"), 2)

    def test_concurrent_open_for_one_user_starts_one_session(self) -> None:
        async def run() -> list[object]:
            async with NEIASessionRegistry() as registry:
                return await asyncio.gather(
                    *(
                        registry.open(
                            user_id=USER_A,
                            profile_id="main",
                            handlers=_handlers(),
                            production=False,
                            command=self.command,
                            env=self.env,
                        )
                        for _ in range(3)
                    ),
                    return_exceptions=True,
                )

        results = asyncio.run(run())
        self.assertEqual(sum(isinstance(r, NEIABridge) for r in results), 1)
        self.assertEqual(sum(isinstance(r, NEIAWiringError) for r in results), 2)
        self.assertEqual(self.methods().count("session.start"), 1)

    def test_close_allows_the_same_user_again(self) -> None:
        async def run() -> None:
            registry = NEIASessionRegistry()
            for _ in range(2):
                await registry.open(
                    user_id=USER_A,
                    profile_id="main",
                    handlers=_handlers(),
                    production=False,
                    command=self.command,
                    env=self.env,
                )
                await registry.close(USER_A)
            await registry.aclose()

        asyncio.run(run())
        self.assertEqual(self.methods().count("session.stop"), 2)

    def test_no_legacy_approval_without_approve(self) -> None:
        async def run() -> str:
            async with neia_user_session(
                user_id=USER_A,
                profile_id="main",
                handlers=_handlers(),
                production=False,
                command=self.command,
                env=self.env,
            ) as bridge:
                return json.loads(await bridge.execute("{}"))["decision"]

        self.assertEqual(asyncio.run(run()), "denied")


class DbHandlers(unittest.TestCase):
    def build(self, user: str = USER_A, key: str | None = KEY, run_id: str | None = None):
        return build_db_handlers(
            session_factory=object(),
            user_id=user,
            review_store=_Store(),
            signing_key=key,
            run_id=run_id,
            approval_backend=_Backend(),
        )

    def test_every_handler_is_bound_to_the_same_user(self) -> None:
        handlers = self.build()
        self.assertEqual(str(handlers.audit._user_id), USER_A)
        self.assertEqual(handlers.aasf._user_id, USER_A)
        self.assertTrue(handlers.aasf._run_id.startswith("neia:"))
        self.assertIsNone(asyncio.run(handlers.capability("https://shop.test", "click")))

    def test_run_id_must_be_a_neia_uuid_and_the_audit_sink_shares_it(self) -> None:
        for bad in ("neia-fixed", "wore:123", "", "neia:x"):
            with self.assertRaises(ValueError, msg=bad):
                self.build(run_id=bad)
        handlers = self.build(run_id=FIXED_RUN)
        self.assertEqual(handlers.audit._run_id, FIXED_RUN)

    def test_each_build_gets_its_own_run_id(self) -> None:
        self.assertNotEqual(self.build().aasf._run_id, self.build().aasf._run_id)
        self.assertEqual(self.build(run_id=FIXED_RUN).aasf._run_id, FIXED_RUN)

    def test_bad_user_id_is_refused(self) -> None:
        with self.assertRaises(ValueError):
            self.build(user="someone-else")

    def test_missing_signing_key_denies_approvals(self) -> None:
        handlers = self.build(key=None)
        request = {
            "requestId": "r1",
            "action": "click",
            "origin": "https://shop.test",
            "risk": "high",
            "targetFingerprint": "f" * 64,
            "summary": "Pay",
        }
        with self.assertRaises(NEIASecurityError) as caught:
            asyncio.run(handlers.aasf.request_approval(request))
        self.assertEqual(caught.exception.code, "AASF_SIGNING_KEY_MISSING")
        receipt = {"decision": "approved", "approvalId": str(uuid.uuid4())}
        self.assertFalse(asyncio.run(handlers.aasf.verify_receipt(receipt, request)))


if __name__ == "__main__":
    unittest.main()
