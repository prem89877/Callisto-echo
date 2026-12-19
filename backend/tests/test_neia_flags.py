"""Dev flags: production refuses them from os.environ and from env=, names only in errors."""

import asyncio
import os
import sys
import tempfile
import unittest
import uuid
from pathlib import Path
from unittest import mock

from app.neia.flags import NEIAUnsafeFlagsError, assert_safe_neia_flags, unsafe_flags
from app.neia.wiring import (
    NEIAHandlers,
    NEIASessionRegistry,
    construct_bridge,
    neia_user_session,
)
from tests.helpers import allow_permit

UNSAFE = {
    "NEIA_REQUIRE_CAPABILITIES": "0",
    "NEIA_ALLOW_LEGACY_APPROVALS": "1",
    "NEIA_NO_SANDBOX": "1",
    "NEIA_ALLOW_PRIVATE_HOSTS": "1",
}
USER = str(uuid.uuid4())
FAKE = """
import json, os, sys
for line in sys.stdin:
    message = json.loads(line)
    with open(os.environ["FAKE_LOG"], "a") as handle:
        handle.write(message["method"] + "\\n")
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


class Flags(unittest.TestCase):
    def test_each_flag_is_refused_in_production_from_either_source(self) -> None:
        for name, value in UNSAFE.items():
            with self.subTest(source="process_env", flag=name):
                with self.assertRaises(NEIAUnsafeFlagsError) as caught:
                    assert_safe_neia_flags(production=True, process_env={name: value})
                self.assertEqual(caught.exception.flags, (name,))
            with self.subTest(source="env", flag=name):
                with self.assertRaises(NEIAUnsafeFlagsError) as caught:
                    assert_safe_neia_flags(production=True, process_env={}, env={name: value})
                self.assertEqual(caught.exception.flags, (name,))

    def test_real_os_environ_is_checked_by_default(self) -> None:
        with mock.patch.dict(os.environ, {"NEIA_NO_SANDBOX": "1"}):
            with self.assertRaises(NEIAUnsafeFlagsError):
                assert_safe_neia_flags(production=True)

    def test_env_cannot_hide_a_flag_set_in_os_environ(self) -> None:
        with self.assertRaises(NEIAUnsafeFlagsError):
            assert_safe_neia_flags(
                production=True,
                process_env={"NEIA_ALLOW_LEGACY_APPROVALS": "1"},
                env={"NEIA_ALLOW_LEGACY_APPROVALS": "0"},
            )

    def test_all_flags_are_listed_by_name_without_values(self) -> None:
        with self.assertRaises(NEIAUnsafeFlagsError) as caught:
            assert_safe_neia_flags(production=True, process_env=UNSAFE)
        self.assertEqual(caught.exception.flags, tuple(sorted(UNSAFE)))
        self.assertNotIn("=", str(caught.exception))

    def test_spelling_variants_are_still_unsafe(self) -> None:
        for name, value in [
            ("NEIA_REQUIRE_CAPABILITIES", " 0 "),
            ("NEIA_REQUIRE_CAPABILITIES", "FALSE"),
            ("NEIA_ALLOW_LEGACY_APPROVALS", "true"),
            ("NEIA_NO_SANDBOX", " 1"),
        ]:
            self.assertEqual(unsafe_flags({name: value}), (name,))

    def test_safe_values_pass_in_production(self) -> None:
        for source in (
            {},
            {"NEIA_REQUIRE_CAPABILITIES": "1"},
            {"NEIA_ALLOW_LEGACY_APPROVALS": "0", "NEIA_NO_SANDBOX": "0"},
            {"NEIA_ALLOW_PRIVATE_HOSTS": ""},
            {"NEIA_CHROME_PATH": "/usr/bin/google-chrome"},
        ):
            assert_safe_neia_flags(production=True, process_env=source, env=source)

    def test_non_production_allows_flags_with_a_warning(self) -> None:
        with self.assertLogs("app.neia.flags", level="WARNING") as logs:
            assert_safe_neia_flags(production=False, process_env=UNSAFE)
        self.assertIn("NEIA_NO_SANDBOX", logs.output[0])


class WiringRefusesFlags(unittest.TestCase):
    def setUp(self) -> None:
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.log = Path(self.dir.name) / "calls.log"
        self.command = [sys.executable, "-c", FAKE]
        self.env = {"FAKE_LOG": str(self.log)}

    def test_construct_bridge_refuses_in_production(self) -> None:
        for name, value in UNSAFE.items():
            with self.assertRaises(NEIAUnsafeFlagsError):
                construct_bridge(_handlers(), production=True, env={name: value})
            with mock.patch.dict(os.environ, {name: value}):
                with self.assertRaises(NEIAUnsafeFlagsError):
                    construct_bridge(_handlers(), production=True)

    def test_session_and_registry_refuse_before_any_process_starts(self) -> None:
        bad_env = {**self.env, "NEIA_ALLOW_LEGACY_APPROVALS": "1"}

        async def run() -> None:
            with self.assertRaises(NEIAUnsafeFlagsError):
                async with neia_user_session(
                    user_id=USER,
                    profile_id="main",
                    handlers=_handlers(),
                    production=True,
                    command=self.command,
                    env=bad_env,
                ):
                    pass
            registry = NEIASessionRegistry()
            with self.assertRaises(NEIAUnsafeFlagsError):
                await registry.open(
                    user_id=USER,
                    profile_id="main",
                    handlers=_handlers(),
                    production=True,
                    command=self.command,
                    env=bad_env,
                )
            self.assertIsNone(registry.get(USER))
            # not locked out: a clean environment can still start
            await registry.open(
                user_id=USER,
                profile_id="main",
                handlers=_handlers(),
                production=True,
                command=self.command,
                env=self.env,
            )
            await registry.aclose()

        asyncio.run(run())
        self.assertEqual(self.log.read_text().split(), ["session.start", "session.stop"])

    def test_production_without_flags_works(self) -> None:
        async def run() -> None:
            async with neia_user_session(
                user_id=USER,
                profile_id="main",
                handlers=_handlers(),
                production=True,
                command=self.command,
                env=self.env,
            ):
                pass

        asyncio.run(run())
        self.assertEqual(self.log.read_text().split(), ["session.start", "session.stop"])


if __name__ == "__main__":
    unittest.main()
