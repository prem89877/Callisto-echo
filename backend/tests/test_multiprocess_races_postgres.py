"""Multi-process PostgreSQL races: 4 separate Python processes, each with its own connection pool.

Skipped unless TEST_POSTGRES_URL points at a THROW-AWAY PostgreSQL database (the public schema is
dropped and migrated). Every scenario runs 3 rounds and must have exactly one winner among the 4
processes: standing approval ``max_uses=1``, duplicate ``webhook_events`` delivery, one OTP
challenge verified with the right code, and action-ledger cancel (INTENDED->FAILED) against send
(INTENDED->SENT). Local PostgreSQL only; sessions run as ``authenticated`` under RLS where the
production code does (webhook insert runs as the table owner). Workers are this module run with
``python -m tests.test_multiprocess_races_postgres <spec.json> <worker-index>``.
"""

import asyncio
import json
import os
import subprocess
import sys
import time
import uuid
from pathlib import Path

import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.aasf.approval_store import DatabaseApprovalProvider, create_standing
from app.aasf.verification import create_challenge, verify_code
from app.cims.webhook_events import record_webhook_event
from app.db.rls import attach_user_context
from tests.test_aasf_standing_postgres import SCOPE
from tests.test_action_ledger_cancel_postgres import _create, _try_move
from tests.test_rls_postgres import STUBS, URL, USER_A

WORKERS = 4
ROUNDS = 3
OTP_SECRET = "test-otp-secret-not-a-real-secret"
SESSION_ID = uuid.UUID("33333333-3333-4333-8333-333333333333")
pytestmark = pytest.mark.skipif(not URL, reason="TEST_POSTGRES_URL not set (needs real PostgreSQL)")


def _maker(url: str) -> async_sessionmaker[AsyncSession]:
    return async_sessionmaker(create_async_engine(url, pool_size=2), expire_on_commit=False)


def _as_user(maker: async_sessionmaker[AsyncSession]) -> AsyncSession:
    session = maker()
    assert attach_user_context(session, USER_A)
    return session


async def _run_task(maker: async_sessionmaker[AsyncSession], task: dict, worker: int):
    kind = task["kind"]
    if kind == "standing":
        async with _as_user(maker) as session:
            provider = DatabaseApprovalProvider(session, None)
            return await provider.consume(
                user_id=str(USER_A), approval_id=f"standing:{task['rule_id']}"
            )
    if kind == "webhook":
        async with maker() as session:
            won = await record_webhook_event(
                session, provider="razorpay", event_id=task["event_id"], event_type="payment.test"
            )
            await session.commit()
            return won
    if kind == "otp":
        async with _as_user(maker) as session:
            await session.execute(text("SELECT set_config('app.callisto_internal','true',true)"))
            record = await verify_code(
                session,
                user_id=USER_A,
                session_id=SESSION_ID,
                challenge_id=uuid.UUID(task["challenge_id"]),
                code=task["code"],
                secret=OTP_SECRET,
            )
            await session.commit()
            return record is not None
    if kind == "ledger":
        new = "SENT" if worker < WORKERS // 2 else "FAILED"
        return await _try_move(maker, USER_A, task["action_id"], "INTENDED", new)
    raise ValueError(kind)


async def _worker(spec_path: str, worker: int) -> None:
    spec = json.loads(Path(spec_path).read_text())
    maker = _maker(spec["url"])
    async with maker() as warm:  # open the pool connection before the start gun
        await warm.execute(text("SELECT 1"))
    out: list[dict] = []
    for task in spec["tasks"]:
        await asyncio.sleep(max(0.0, task["start_at"] - time.time()))
        late = time.time() - task["start_at"]
        try:
            result = await _run_task(maker, task, worker)
        except Exception as exc:  # reported to the parent, never swallowed
            result = f"error:{type(exc).__name__}:{str(exc)[:100]}"
        out.append({"kind": task["kind"], "result": result, "late": round(late, 3)})
    print("RESULT" + json.dumps(out), flush=True)


@pytest.fixture(scope="module")
def migrated_url(tmp_path_factory) -> str:
    from alembic import command

    from app.core import config as config_module
    from tests.test_migrations import make_config

    assert URL is not None
    os.environ["APP_ENV"], os.environ["DATABASE_URL"] = "test", URL
    old_base = config_module.BASE_DIR
    config_module.BASE_DIR = tmp_path_factory.mktemp("base")

    async def prepare() -> None:
        engine = create_async_engine(URL)
        async with engine.begin() as conn:
            for statement in STUBS:
                await conn.execute(text(statement))
        await engine.dispose()

    asyncio.run(prepare())
    command.upgrade(make_config(), "head")
    yield URL
    config_module.BASE_DIR = old_base


def test_four_processes_race_with_exactly_one_winner_each(migrated_url: str, tmp_path) -> None:
    async def seed() -> list[dict]:
        maker = _maker(migrated_url)
        tasks: list[dict] = []
        for i in range(ROUNDS):
            async with _as_user(maker) as session:
                rule = await create_standing(
                    session, user_id=USER_A, ttl_seconds=3600, **{**SCOPE, "max_uses": 1}
                )
                await session.commit()
                tasks.append({"kind": "standing", "rule_id": str(rule.id)})
            tasks.append({"kind": "webhook", "event_id": f"evt_race_{uuid.uuid4().hex}"})
            async with _as_user(maker) as session:
                await session.execute(
                    text("SELECT set_config('app.callisto_internal','true',true)")
                )
                row, code = await create_challenge(
                    session, user_id=USER_A, session_id=SESSION_ID, secret=OTP_SECRET
                )
                await session.commit()
                tasks.append({"kind": "otp", "challenge_id": str(row.id), "code": code})
            action_id = await _create(maker, USER_A, f"mp-{i}-{uuid.uuid4().hex[:6]}")
            tasks.append({"kind": "ledger", "action_id": action_id})
        return tasks

    tasks = asyncio.run(seed())
    base = time.time() + 30  # workers import the app first; every task has a shared start time
    for index, task in enumerate(tasks):
        task["start_at"] = base + index * 1.5
    spec = tmp_path / "spec.json"
    spec.write_text(json.dumps({"url": migrated_url, "tasks": tasks}))
    backend = Path(__file__).resolve().parents[1]
    procs = [
        subprocess.Popen(
            [sys.executable, "-m", "tests.test_multiprocess_races_postgres", str(spec), str(i)],
            cwd=backend,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env={**os.environ, "APP_ENV": "test"},
        )
        for i in range(WORKERS)
    ]
    outputs = [p.communicate(timeout=150) for p in procs]
    results = []
    for proc, (stdout, stderr) in zip(procs, outputs, strict=True):
        assert proc.returncode == 0, stderr[-500:]
        line = next(ln for ln in stdout.splitlines() if ln.startswith("RESULT"))
        results.append(json.loads(line[len("RESULT") :]))
    for index, task in enumerate(tasks):
        outcomes = [r[index]["result"] for r in results]
        assert all(isinstance(o, bool) for o in outcomes), (task["kind"], outcomes)
        assert sum(outcomes) == 1, (task["kind"], index, outcomes)
        lates = [r[index]["late"] for r in results]
        assert max(lates) < 1.0, (task["kind"], index, lates)  # all 4 really started together

    async def verify() -> None:
        maker = _maker(migrated_url)
        async with maker() as session:
            dupes = (
                await session.execute(
                    text("SELECT count(*) FROM webhook_events WHERE event_id LIKE 'evt_race_%'")
                )
            ).scalar()
            assert dupes == ROUNDS  # one row per delivered event id
            used = (
                await session.execute(
                    text("SELECT count(*) FROM aasf_standing_approvals WHERE used_count = 1")
                )
            ).scalar()
            assert used == ROUNDS
            verified = (
                await session.execute(
                    text(
                        "SELECT count(*) FROM sensitive_verifications "
                        "WHERE verification_method='email_otp'"
                    )
                )
            ).scalar()
            assert verified == ROUNDS  # one verification record per challenge

    asyncio.run(verify())


if __name__ == "__main__":
    asyncio.run(_worker(sys.argv[1], int(sys.argv[2])))
