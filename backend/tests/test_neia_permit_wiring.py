"""build_db_handlers wires the AASF permit adapter; approval evidence comes from the user's row."""

import asyncio
import time
import unittest
import uuid

from app.neia.permit import NEIAPermitAdapter
from app.neia.wiring import build_db_handlers

USER = str(uuid.uuid4())
OTHER = str(uuid.uuid4())
KEY = "k" * 40


class _Backend:
    def __init__(self, row=None) -> None:
        self.row, self.asked = row, []

    async def find(self, run_id: str, step_id: str):
        self.asked.append((run_id, step_id))
        return self.row


def _row(**kw):
    now = time.time()
    base = {
        "id": "ap-1",
        "status": "APPROVED",
        "user_id": USER,
        "issued_at": now - 1,
        "expires_at": now + 60,
    }
    return base | kw


def _build(backend: _Backend, instruction: str | None = "buy the blue shirt"):
    return build_db_handlers(
        session_factory=object(),
        user_id=USER,
        review_store=object(),  # type: ignore[arg-type]
        signing_key=KEY,
        approval_backend=backend,  # type: ignore[arg-type]
        user_instruction=instruction,
    )


def _permit(handlers, kind: str) -> bool:
    assert handlers.permit is not None
    return asyncio.run(handlers.permit({"id": "step-1", "targetId": "t1", "kind": kind}))


class PermitWiring(unittest.TestCase):
    def test_permit_set_only_with_a_user_instruction(self) -> None:
        self.assertIsInstance(_build(_Backend()).permit, NEIAPermitAdapter)
        self.assertIsNone(_build(_Backend(), None).permit)
        self.assertIsNone(_build(_Backend(), "   ").permit)

    def test_low_risk_action_is_permitted_without_approval(self) -> None:
        self.assertTrue(_permit(_build(_Backend()), "scroll"))

    def test_high_risk_denied_without_or_with_bad_approval(self) -> None:
        for row in (
            None,
            _row(status="PENDING"),
            _row(status="DENIED"),
            _row(user_id=OTHER),
            _row(expires_at=time.time() - 5),
        ):
            self.assertFalse(_permit(_build(_Backend(row)), "click"), row)

    def test_high_risk_permitted_with_own_approved_or_consumed_row(self) -> None:
        for status in ("APPROVED", "CONSUMED"):
            backend = _Backend(_row(status=status))
            handlers = _build(backend)
            self.assertTrue(_permit(handlers, "click"), status)
            self.assertEqual(backend.asked[0][0], handlers.aasf._run_id)  # this run, this step
            self.assertEqual(backend.asked[0][1], "step-1")


if __name__ == "__main__":
    unittest.main()
