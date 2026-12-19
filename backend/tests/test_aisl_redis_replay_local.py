"""Redis-backed replay protection for AISL agent messages, against a throw-away local redis-server.

Starts ``redis-server`` on 127.0.0.1:6390 with persistence off in a temp dir and shuts it down at
the end (skipped when ``redis-server`` or redis-py is missing). Covers: the same nonce twice is
rejected; once the Redis key has expired the store would accept it again, but the guard's own
expiry policy still rejects the old message; two worker processes racing on one nonce give
exactly one winner. Local only: no Supabase, no real provider.
"""

import multiprocessing
import shutil
import subprocess
import time

import pytest

redis = pytest.importorskip("redis")

from app.aisl.agent_security import (  # noqa: E402
    AgentIdentity,
    AgentMessage,
    AgentMessageGuard,
    AgentSecurityError,
    RedisReplayStore,
    create_agent_message,
)

pytestmark = pytest.mark.skipif(
    shutil.which("redis-server") is None, reason="redis-server not installed"
)

PORT = 6390
A = AgentIdentity("agent-a", b"a" * 32, frozenset({"agent-b"}))
B = AgentIdentity("agent-b", b"b" * 32)


def _guard(client) -> AgentMessageGuard:
    return AgentMessageGuard(
        {"agent-a": A, "agent-b": B},
        RedisReplayStore(client, prefix="test:aisl:replay"),
        capability_verifier=lambda *_: True,
    )


def _msg(task_id: str, ttl: int = 60) -> AgentMessage:
    return create_agent_message(
        sender=A,
        receiver_id="agent-b",
        task_id=task_id,
        correlation_id="trace-1",
        payload={"result": "safe result"},
        authorization_context={
            "delegation_evidence": "aasf-signed-grant",
            "tenant_id": "tenant-1",
            "principal_id": "user-1",
        },
        provenance=("user_request", "agent-a"),
        taint=("untrusted_agent_output",),
        user_intent="summarize user request",
        tenant_id="tenant-1",
        principal_id="user-1",
        ttl_seconds=ttl,
    )


@pytest.fixture(scope="module")
def client(tmp_path_factory):
    workdir = tmp_path_factory.mktemp("redis")
    proc = subprocess.Popen(
        [
            "redis-server",
            "--port",
            str(PORT),
            "--bind",
            "127.0.0.1",
            "--save",
            "",
            "--appendonly",
            "no",
            "--dir",
            str(workdir),
        ],  # fmt: skip
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    conn = redis.Redis(host="127.0.0.1", port=PORT, decode_responses=True)
    try:
        for _ in range(50):
            try:
                if conn.ping():
                    break
            except redis.ConnectionError:
                time.sleep(0.1)
        else:
            pytest.fail("throw-away redis-server did not start on port 6390")
        assert conn.config_get("save")["save"] == ""
        yield conn
    finally:
        try:
            conn.shutdown(nosave=True)
        except Exception:
            pass
        proc.terminate()
        proc.wait(timeout=10)


def test_same_nonce_twice_is_rejected(client) -> None:
    guard, msg = _guard(client), _msg("task-dup")
    assert guard.validate(msg, mtls_peer_agent_id="agent-a") == msg
    with pytest.raises(AgentSecurityError, match="replayed message"):
        guard.validate(msg, mtls_peer_agent_id="agent-a")
    other = _guard(redis.Redis(host="127.0.0.1", port=PORT))  # second client, same store
    with pytest.raises(AgentSecurityError, match="replayed message"):
        other.validate(msg, mtls_peer_agent_id="agent-a")


def test_after_the_ttl_the_key_is_gone_but_the_old_message_is_still_rejected(client) -> None:
    guard, msg = _guard(client), _msg("task-ttl", ttl=2)
    guard.validate(msg, mtls_peer_agent_id="agent-a")
    key = f"test:aisl:replay:{msg.sender_id}:{msg.nonce}"
    assert 0 < client.ttl(key) <= 2
    time.sleep(3.2)
    assert client.exists(key) == 0  # TTL passed: the store alone would accept this nonce again
    with pytest.raises(AgentSecurityError, match="expired"):  # policy: expiry still rejects it
        guard.validate(msg, mtls_peer_agent_id="agent-a")
    assert client.exists(key) == 0  # rejected before the nonce was consumed again


def _worker(msgs: list[AgentMessage], barrier, out) -> None:
    client = redis.Redis(host="127.0.0.1", port=PORT, decode_responses=True)  # own pool
    guard = _guard(client)
    barrier.wait(timeout=20)
    wins = []
    for msg in msgs:
        try:
            guard.validate(msg, mtls_peer_agent_id="agent-a")
            wins.append(True)
        except AgentSecurityError as exc:
            wins.append(False if "replayed" in str(exc) else str(exc))
    out.put(wins)


def test_two_worker_processes_racing_on_one_nonce_give_exactly_one_winner(client) -> None:
    msgs = [_msg(f"task-race-{i}") for i in range(30)]
    ctx = multiprocessing.get_context("spawn")
    barrier, out = ctx.Barrier(2), ctx.Queue()
    procs = [ctx.Process(target=_worker, args=(msgs, barrier, out)) for _ in range(2)]
    for p in procs:
        p.start()
    results = [out.get(timeout=60) for _ in procs]
    for p in procs:
        p.join(timeout=20)
        assert p.exitcode == 0
    for i in range(len(msgs)):
        outcomes = [r[i] for r in results]
        assert sorted(map(str, outcomes)) == ["False", "True"], (i, outcomes)
    assert sum(r.count(True) for r in results) == len(msgs)
