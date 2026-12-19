"""Handoff calls and notices over the bridge, against a fake NEIA process."""

import asyncio
import sys
import unittest

from app.neia.bridge import NEIABridge
from tests.helpers import allow_permit

FAKE = r"""
import json, sys
for line in sys.stdin:
    message = json.loads(line)
    notice = {"type": message["method"], "params": message["params"]}
    print(json.dumps({"method": "handoff.notice", "params": {"notice": notice}}), flush=True)
    print(json.dumps({"id": message["id"], "result": {}}), flush=True)
"""


class HandoffBridge(unittest.TestCase):
    def test_calls_carry_no_user_value_and_notices_reach_the_handler(self):
        notices = []

        async def handler(notice):
            notices.append(notice)

        async def run():
            async with NEIABridge(
                permit_check=allow_permit,
                command=[sys.executable, "-c", FAKE],
                handoff_handler=handler,
            ) as bridge:
                await bridge.handoff_begin("otp", "r1")
                await bridge.handoff_complete()
                await asyncio.sleep(0.05)

        asyncio.run(run())
        self.assertEqual(
            [(n["type"], n["params"]) for n in notices],
            [("handoff.begin", {"step": "otp", "requestId": "r1"}), ("handoff.complete", {})],
        )


if __name__ == "__main__":
    unittest.main()
