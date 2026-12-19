"""Fakes for IARE/SRE tests. AISL detection is the real detector, not a fake."""

import asyncio
import json
from datetime import UTC, datetime

from app.aisl.detection import AISLPromptInjectionDetector
from app.aisl.orchestrator import AISLSecurityOrchestrator
from app.aisl.types import AISLInspectionRequest
from app.cctde.booking import BookingLookup, BookingRecord
from app.cctde.engine import CCTDEngine
from app.cctde.ports import RetrievedContext
from app.iare.engine import IAREEngine
from app.iare.security import CCTDEScreen
from app.language.contracts import InputMode, OriginalUtterance

NOW = datetime(2026, 12, 16, tzinfo=UTC)
USER = "user-1"
run = asyncio.run


def say(text, mode=InputMode.TEXT, confidence=None, alternatives=(), uid="u1", owner=USER):
    return OriginalUtterance(uid, owner, text, mode, NOW, confidence, None, tuple(alternatives))


def plan(action="final_cancellation", flow="flight_hotel_train", entities=()):
    step = {
        "key": "s1",
        "description": "do it",
        "flow": flow,
        "action": action,
        "required_inputs": [],
        "produces": [],
        "depends_on": [],
        "condition": None,
        "expected_output": "result",
    }
    return json.dumps(
        {
            "language": "hi-Latn",
            "intent": action,
            "entities": list(entities),
            "unknown_fields": [],
            "subtasks": [step],
            "risk_signals": [],
            "ambiguities": [],
        }
    )


class RealAISL:
    def __init__(self):
        self.orchestrator = AISLSecurityOrchestrator(detector=AISLPromptInjectionDetector())

    async def inspect(self, *, content, source_id, source_kind, owner):
        return await self.orchestrator.inspect(
            AISLInspectionRequest(content=content, content_ref=source_id, source_kind=source_kind)
        )


class Deps:
    def __init__(self, raw):
        self.raw, self.commands, self.events, self.traces, self.tasks = raw, [], [], [], {}
        self.submitted = []

    async def retrieve(self, **_):
        return RetrievedContext()

    async def complete_plan(self, *, command, **_):
        self.commands.append(command)
        return self.raw

    async def lookup(self, **_):
        return BookingLookup(True, (BookingRecord("BKG98765", "flight", "active", USER, NOW),))

    async def append(self, trace):
        self.traces.append(trace)

    async def record(self, event):
        self.events.append(event)

    async def get(self, *, owner_user_id, task_id):
        task = self.tasks.get(task_id)
        return task if task and task.owner_user_id == owner_user_id else None

    async def latest_open(self, *, owner_user_id, conversation_ref):
        found = [
            t
            for t in self.tasks.values()
            if t.owner_user_id == owner_user_id
            and t.conversation_ref == conversation_ref
            and t.status.value in ("needs_clarification", "awaiting_confirmation")
        ]
        return found[-1] if found else None

    async def by_suggestion(self, *, owner_user_id, suggestion_id):
        return next(
            (
                t
                for t in self.tasks.values()
                if t.owner_user_id == owner_user_id and t.suggestion_id == suggestion_id
            ),
            None,
        )

    async def save(self, task):
        self.tasks[task.task_id] = task

    async def submit(self, requirements):
        self.submitted.append(requirements)
        return "run-1"

    async def verify(self, request):
        raise RuntimeError("no source configured")


def build(raw=None):
    deps, aisl = Deps(raw or plan()), RealAISL()
    planner = CCTDEngine(
        screen=CCTDEScreen(aisl), context=deps, llm=deps, bookings=deps, clock=lambda: NOW
    )
    engine = IAREEngine(
        planner=planner,
        aisl=aisl,
        tasks=deps,
        transcripts=deps,
        events=deps,
        verifier=deps,
        clock=lambda: NOW,
    )
    return engine, deps
