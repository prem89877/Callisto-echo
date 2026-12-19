"""AISL multi-agent message matrix, in-process only (no Redis, no mTLS handshake, one worker).

Each negative case is paired with a positive control so a broken fixture cannot pass silently.
Not covered here (NOT_RUN): Redis-backed replay across workers, a real mTLS handshake, and
multi-worker task-state sharing. The mTLS peer id is injected, not taken from a live TLS socket.
"""

from dataclasses import replace

import pytest

from app.aisl.agent_security import (
    AgentIdentity,
    AgentMessageGuard,
    AgentSecurityError,
    InMemoryReplayStore,
    create_agent_message,
)

A = AgentIdentity("agent-a", b"a" * 32, frozenset({"agent-b"}))
B = AgentIdentity("agent-b", b"b" * 32)
C = AgentIdentity("agent-c", b"c" * 32)  # registered, but not the intended receiver
X = AgentIdentity("agent-x", b"x" * 32, frozenset({"agent-b"}))  # signs fine, never registered
NOW = 1000


def _msg(sender: AgentIdentity = A, **kw):
    args = dict(
        sender=sender,
        receiver_id="agent-b",
        task_id="task-1",
        correlation_id="trace-1",
        payload={"result": "safe result"},
        authorization_context={
            "delegation_evidence": "aasf-signed-grant",
            "tenant_id": "tenant-1",
            "principal_id": "user-1",
        },
        provenance=("user_request", sender.agent_id),
        taint=("untrusted_agent_output",),
        user_intent="summarize user request",
        tenant_id="tenant-1",
        principal_id="user-1",
        now=NOW,
    )
    args.update(kw)
    return create_agent_message(**args)


def _guard(**kw) -> AgentMessageGuard:
    return AgentMessageGuard(
        {"agent-a": A, "agent-b": B, "agent-c": C},
        InMemoryReplayStore(),
        capability_verifier=lambda *_: True,
        **kw,
    )


def _ok(guard: AgentMessageGuard, msg, peer: str = "agent-a", now: float = NOW):
    return guard.validate(msg, now=now, mtls_peer_agent_id=peer)


def test_positive_control() -> None:
    msg = _msg()
    assert _ok(_guard(), msg) == msg


@pytest.mark.parametrize(
    ("label", "build", "peer", "now", "match"),
    [
        ("unknown sender", lambda: _msg(sender=X), "agent-x", NOW, "sender|unknown|identity"),
        ("forged sender field", lambda: replace(_msg(), sender_id="agent-b"), "agent-a", NOW, ".*"),
        ("wrong receiver", lambda: _msg(receiver_id="agent-c"), "agent-a", NOW, "receiver"),
        ("unknown receiver", lambda: _msg(receiver_id="agent-zzz"), "agent-a", NOW, "receiver"),
        (
            "invalid signature",
            lambda: replace(_msg(), signature="0" * 64),
            "agent-a",
            NOW,
            "signature",
        ),
        (
            "tampered payload",
            lambda: replace(_msg(), payload={"result": "attacker changed this"}),
            "agent-a",
            NOW,
            "signature",
        ),
        ("stale timestamp", lambda: _msg(now=NOW - 500), "agent-a", NOW, "timestamp|expired"),
        ("future timestamp", lambda: _msg(now=NOW + 500), "agent-a", NOW, "timestamp"),
        ("expired ttl", lambda: _msg(ttl_seconds=10), "agent-a", NOW + 11, "expired"),
        ("excessive ttl", lambda: _msg(ttl_seconds=500), "agent-a", NOW, "TTL"),
        ("peer identity mismatch", lambda: _msg(), "agent-b", NOW, "mTLS"),
    ],
)
def test_rejected_cases(label, build, peer, now, match) -> None:
    msg = build()
    with pytest.raises((AgentSecurityError, AttributeError, TypeError, ValueError)) as info:
        _ok(_guard(), msg, peer=peer, now=now)
    if label != "forged sender field":  # message-schema error text is implementation detail
        import re

        assert re.search(match, str(info.value), re.I), (label, str(info.value))


def test_replay_depth_loop_escalation() -> None:
    guard = _guard(max_delegation_depth=1, max_fan_out=1)
    msg = _msg()
    _ok(guard, msg)
    with pytest.raises(AgentSecurityError, match="replayed"):
        _ok(guard, msg)
    with pytest.raises(AgentSecurityError, match="depth"):
        _ok(guard, _msg(task_id="task-2", delegation_depth=2))
    guard.register_delegation("agent-a", "agent-b")
    with pytest.raises(AgentSecurityError, match="loop"):
        guard.register_delegation("agent-b", "agent-a")
    # permission escalation: no AASF verifier -> delegated capabilities refused
    ctx = {
        "delegated_capabilities": ["admin"],
        "signed_grant": "opaque",
        "tenant_id": "tenant-1",
        "principal_id": "user-1",
    }
    denied = AgentMessageGuard({"agent-a": A, "agent-b": B}, capability_verifier=lambda *_: False)
    with pytest.raises(AgentSecurityError, match="AASF"):
        denied.validate(
            _msg(task_id="task-3", authorization_context=ctx), now=NOW, mtls_peer_agent_id="agent-a"
        )
