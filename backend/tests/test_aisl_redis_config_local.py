"""Replay store against a throw-away redis-server with requirepass + appendonly (local only).

This is NOT a production Redis check (no TLS, no ACLs, no replication, no managed persistence).
It shows that the replay store works with an authenticated Redis, that an unauthenticated client
is refused, and that a consumed nonce survives a Redis restart when AOF is on.
"""

import os
import shutil
import socket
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

PASSWORD = "local-test-redis-password-" + "x" * 16
A = AgentIdentity("agent-a", b"a" * 32, frozenset({"agent-b"}))
B = AgentIdentity("agent-b", b"b" * 32)


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def _client(port: int, password: str | None = PASSWORD, **kw):
    return redis.Redis(host="127.0.0.1", port=port, password=password, **kw)


def _start(workdir: Path, port: int) -> subprocess.Popen:
    proc = subprocess.Popen(
        [
            "redis-server",
            "--port",
            str(port),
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
    conn = _client(port, decode_responses=True)
    for _ in range(80):
        if proc.poll() is not None:
            pytest.fail(f"throw-away redis-server exited early (port {port} busy?)")
        try:
            pid = conn.info("server")["process_id"]
            server_dir = conn.config_get("dir")["dir"]
        except redis.ConnectionError:
            time.sleep(0.1)
            continue
        # never trust whatever answers on the port: it must be the process started here
        if pid == proc.pid and os.path.samefile(server_dir, workdir):
            return proc
        _stop(proc)
        pytest.fail(f"port {port} is served by another redis-server")
    _stop(proc)
    pytest.fail("throw-away redis-server (requirepass) did not start")


def _stop(proc: subprocess.Popen) -> None:
    # signal only our own process; SIGTERM makes redis flush the AOF and exit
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
    port = _free_port()
    proc = _start(tmp_path, port)
    try:
        anon = _client(port, None)
        with pytest.raises(redis.AuthenticationError):
            anon.ping()
        wrong = _client(port, "wrong-password")
        with pytest.raises(redis.AuthenticationError):
            wrong.ping()
        conn = _client(port, decode_responses=True)
        assert conn.config_get("appendonly")["appendonly"] == "yes"
        assert conn.config_get("appendfsync")["appendfsync"] == "always"
        msg = _msg("task-persist")
        guard = _guard(conn)
        assert guard.validate(msg, mtls_peer_agent_id="agent-a") == msg
        with pytest.raises(AgentSecurityError, match="replayed message"):
            guard.validate(msg, mtls_peer_agent_id="agent-a")
    finally:
        _stop(proc)
    proc = _start(tmp_path, port)  # same dir: the append-only file is reloaded
    try:
        conn = _client(port, decode_responses=True)
        with pytest.raises(AgentSecurityError, match="replayed message"):
            _guard(conn).validate(msg, mtls_peer_agent_id="agent-a")
    finally:
        _stop(proc)


def test_start_refuses_a_redis_it_did_not_start(tmp_path) -> None:
    (tmp_path / "other").mkdir()
    (tmp_path / "ours").mkdir()
    port = _free_port()
    other = _start(tmp_path / "other", port)
    try:
        with pytest.raises(pytest.fail.Exception):
            _start(tmp_path / "ours", port)
        assert other.poll() is None  # the foreign server is left running
    finally:
        _stop(other)
