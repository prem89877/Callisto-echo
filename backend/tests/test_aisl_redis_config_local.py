"""Replay store against a throw-away redis-server with requirepass + appendonly (local only).

This is NOT a production Redis check (no TLS, no ACLs, no replication, no managed persistence).
It shows that the replay store works with an authenticated Redis, that an unauthenticated client
is refused, and that a consumed nonce survives a Redis restart when AOF is on.
"""

import shutil
import subprocess
import time
from pathlib import Path

import pytest

redis = pytest.importorskip("redis")

from app.aisl.agent_security import (  # noqa: E402
    AgentIdentity,
    AgentMessageGuard,
    AgentSecurityError,
    RedisReplayStore,
    create_agent_message,
)

pytestmark = pytest.mark.skipif(
    shutil.which("redis-server") is None, reason="redis-server not installed"
)

PORT = 6391
PASSWORD = "local-test-redis-password-" + "x" * 16
A = AgentIdentity("agent-a", b"a" * 32, frozenset({"agent-b"}))
B = AgentIdentity("agent-b", b"b" * 32)


def _start(workdir: Path) -> subprocess.Popen:
    proc = subprocess.Popen(
        [
            "redis-server",
            "--port",
            str(PORT),
            "--bind",
            "127.0.0.1",
            "--requirepass",
            PASSWORD,
            "--appendonly",
            "yes",
            "--appendfsync",
            "always",
            "--save",
            "",
            "--dir",
            str(workdir),
        ],  # fmt: skip
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    conn = redis.Redis(host="127.0.0.1", port=PORT, password=PASSWORD)
    for _ in range(80):
        try:
            if conn.ping():
                return proc
        except redis.ConnectionError:
            time.sleep(0.1)
    proc.kill()
    pytest.fail("throw-away redis-server (requirepass) did not start")


def _stop(proc: subprocess.Popen) -> None:
    try:
        redis.Redis(host="127.0.0.1", port=PORT, password=PASSWORD).shutdown()
    except Exception:
        pass
    proc.terminate()
    proc.wait(timeout=10)


def _guard(conn) -> AgentMessageGuard:
    return AgentMessageGuard(
        {"agent-a": A, "agent-b": B},
        RedisReplayStore(conn, prefix="test:aisl:cfg"),
        capability_verifier=lambda *_: True,
    )


def _msg(task_id: str):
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
        ttl_seconds=60,
    )


def test_auth_required_aof_on_and_nonce_survives_restart(tmp_path) -> None:
    proc = _start(tmp_path)
    try:
        anon = redis.Redis(host="127.0.0.1", port=PORT)
        with pytest.raises(redis.AuthenticationError):
            anon.ping()
        wrong = redis.Redis(host="127.0.0.1", port=PORT, password="wrong-password")
        with pytest.raises(redis.AuthenticationError):
            wrong.ping()
        conn = redis.Redis(host="127.0.0.1", port=PORT, password=PASSWORD, decode_responses=True)
        assert conn.config_get("appendonly")["appendonly"] == "yes"
        assert conn.config_get("appendfsync")["appendfsync"] == "always"
        msg = _msg("task-persist")
        guard = _guard(conn)
        assert guard.validate(msg, mtls_peer_agent_id="agent-a") == msg
        with pytest.raises(AgentSecurityError, match="replayed message"):
            guard.validate(msg, mtls_peer_agent_id="agent-a")
    finally:
        _stop(proc)
    proc = _start(tmp_path)  # same dir: the append-only file is reloaded
    try:
        conn = redis.Redis(host="127.0.0.1", port=PORT, password=PASSWORD, decode_responses=True)
        with pytest.raises(AgentSecurityError, match="replayed message"):
            _guard(conn).validate(msg, mtls_peer_agent_id="agent-a")
    finally:
        _stop(proc)
