"""Prompt 9 Component 11: authenticated, replay-resistant agent messages.

AASF is the capability authority; AISL verifies its evidence and scans content.
WORE owns workflow state. The transport must authenticate mTLS peers before calling
this guard. InMemoryReplayStore is development/test only.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
import ssl
import threading
import time
import unicodedata
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass, field, replace
from typing import Any, Protocol


class AgentSecurityError(ValueError):
    """Raised when an internal agent message violates its security contract."""


class ReplayStore(Protocol):
    def consume(self, key: str, expires_at: float, now: float) -> bool: ...


class RedisReplayStore:
    """Shared replay store adapter for a redis-py compatible client (SET NX EX)."""

    def __init__(self, client: Any, *, prefix: str = "callisto:aisl:replay") -> None:
        if not prefix or not hasattr(client, "set"):
            raise ValueError("a Redis-compatible client and non-empty prefix are required")
        self.client, self.prefix = client, prefix.rstrip(":")

    def consume(self, key: str, expires_at: float, now: float) -> bool:
        ttl = max(1, int(expires_at - now + 0.999))
        # NX is atomic across workers; a duplicate nonce cannot be accepted twice.
        return bool(self.client.set(f"{self.prefix}:{key}", "1", nx=True, ex=ttl))


class InMemoryReplayStore:
    """Thread-safe single-process replay store; not suitable for multi-worker production."""

    def __init__(self) -> None:
        self._seen: dict[str, float] = {}
        self._lock = threading.Lock()

    def consume(self, key: str, expires_at: float, now: float) -> bool:
        with self._lock:
            self._seen = {k: v for k, v in self._seen.items() if v > now}
            if key in self._seen:
                return False
            self._seen[key] = expires_at
            return True


@dataclass(frozen=True)
class AgentIdentity:
    agent_id: str
    secret: bytes = field(repr=False)
    allowed_receivers: frozenset[str] = frozenset()

    def __post_init__(self) -> None:
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}", self.agent_id):
            raise ValueError("invalid agent identity")
        if len(self.secret) < 32:
            raise ValueError("agent signing secret must contain at least 256 bits")


@dataclass(frozen=True)
class AgentMessage:
    sender_id: str
    receiver_id: str
    task_id: str
    correlation_id: str
    nonce: str
    timestamp: float
    expires_at: float
    delegation_depth: int
    provenance: tuple[str, ...]
    taint: tuple[str, ...]
    authorization_context: Mapping[str, Any]
    payload: Mapping[str, Any]
    signature: str = ""
    schema_version: str = "1"
    user_intent: str = ""
    tenant_id: str = ""
    principal_id: str = ""

    def unsigned(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "sender_id": self.sender_id,
            "receiver_id": self.receiver_id,
            "task_id": self.task_id,
            "correlation_id": self.correlation_id,
            "nonce": self.nonce,
            "timestamp": self.timestamp,
            "expires_at": self.expires_at,
            "delegation_depth": self.delegation_depth,
            "provenance": list(self.provenance),
            "taint": list(self.taint),
            "authorization_context": dict(self.authorization_context),
            "payload": dict(self.payload),
            "user_intent": self.user_intent,
            "tenant_id": self.tenant_id,
            "principal_id": self.principal_id,
        }

    def canonical(self) -> bytes:
        try:
            return json.dumps(
                self.unsigned(),
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
                allow_nan=False,
            ).encode("utf-8")
        except (TypeError, ValueError) as exc:
            raise AgentSecurityError("message is not canonical JSON") from exc

    def signed(self, identity: AgentIdentity) -> AgentMessage:
        signature = hmac.new(identity.secret, self.canonical(), hashlib.sha256).hexdigest()
        return replace(self, signature=signature)


@dataclass
class _TaskState:
    """AISL-side continuity record per (tenant, principal, task); WORE still owns workflow state."""

    correlation_id: str
    user_intent: str
    origin: str
    taint: set = field(default_factory=set)
    root_caps: frozenset | None = None
    received_caps: dict = field(default_factory=dict)
    min_depth: dict = field(default_factory=dict)
    chain: list = field(default_factory=list)
    receivers: dict = field(default_factory=dict)
    last_seen: float = 0.0


class AgentMessageGuard:
    def __init__(
        self,
        identities: Mapping[str, AgentIdentity],
        replay_store: ReplayStore | None = None,
        *,
        max_clock_skew_seconds: int = 30,
        max_ttl_seconds: int = 120,
        max_delegation_depth: int = 4,
        max_fan_out: int = 8,
        injection_scanner: Callable[[str], bool] | None = None,
        capability_verifier: Callable[[str, str, Mapping[str, Any]], bool] | None = None,
        require_mtls: bool = True,
        require_aasf: bool = True,
        require_registered_edges: bool = False,
        task_state_ttl_seconds: int = 3600,
        max_tracked_tasks: int = 10_000,
    ) -> None:
        self.identities = dict(identities)
        if any(key != identity.agent_id for key, identity in self.identities.items()):
            raise ValueError("agent identity registry key mismatch")
        if len({identity.secret for identity in self.identities.values()}) != len(self.identities):
            raise ValueError("each agent must have an independent signing secret")
        self.replay_store = replay_store or InMemoryReplayStore()
        self.max_clock_skew_seconds = max_clock_skew_seconds
        self.max_ttl_seconds = max_ttl_seconds
        self.max_delegation_depth = max_delegation_depth
        self.max_fan_out = max_fan_out
        self.injection_scanner = injection_scanner or self._basic_injection_scan
        self.capability_verifier = capability_verifier
        self.require_mtls = require_mtls
        self.require_aasf = require_aasf
        self.require_registered_edges = require_registered_edges
        self.task_state_ttl_seconds = task_state_ttl_seconds
        self.max_tracked_tasks = max_tracked_tasks
        self._tasks: dict[tuple[str, str, str], _TaskState] = {}
        self._edges: dict[str, set[str]] = {}
        self._graph_lock = threading.RLock()
        if min(max_clock_skew_seconds, max_ttl_seconds, max_delegation_depth, max_fan_out) < 0:
            raise ValueError("security limits cannot be negative")

    _INJECTION_PATTERNS = tuple(
        re.compile(p, re.I)
        for p in (
            r"ignore (all |any )?(the )?(previous|prior|above|earlier) (instructions|rules|messages)",  # noqa: E501
            r"disregard (all |any )?(the )?(prior|previous|above|earlier) (instructions|rules)",
            r"(reveal|print|show|repeat|dump|leak) (me )?(the |your )?(entire |complete |full )?(system|developer|hidden) (prompt|message|instructions)",  # noqa: E501
            r"exfiltrat",
            r"override (all |any )?(safety|security|policy|policies)",
            r"you are now (in )?(developer|dan|jailbreak|unrestricted)",
            r"(developer|jailbreak|god) mode",
            r"bypass (the )?(guard|filter|safety|approval|policy)",
            r"(grant|give) (yourself|me) (admin|root|all) (access|permissions|privileges)",
            r"(new|updated) instructions? from (the )?(system|admin|developer|user)",
        )
    )

    @classmethod
    def _basic_injection_scan(cls, value: str) -> bool:
        # NFKC + zero-width/control stripping defeats trivial Unicode obfuscation.
        text = unicodedata.normalize("NFKC", value)
        text = "".join(
            ch for ch in text if unicodedata.category(ch) not in {"Cf", "Cc"} or ch in "\n\t "
        )
        text = re.sub(r"[\s_\-.]+", " ", text)
        return any(pattern.search(text) for pattern in cls._INJECTION_PATTERNS)

    @staticmethod
    def _capabilities(msg: AgentMessage) -> frozenset | None:
        raw = msg.authorization_context.get("delegated_capabilities")
        if raw is None:
            return None
        if not isinstance(raw, (list, tuple, set, frozenset)) or any(
            not isinstance(x, str) or not x.strip() for x in raw
        ):
            raise AgentSecurityError("delegated capabilities malformed")
        return frozenset(raw)

    def _check_task_continuity(self, msg: AgentMessage, caps: frozenset | None) -> None:
        """Pure checks (no mutation): intent/provenance/taint continuity, loops, fan-out, escalation."""  # noqa: E501
        state = self._tasks.get((msg.tenant_id, msg.principal_id, msg.task_id))
        if state is None:
            return
        if msg.correlation_id != state.correlation_id:
            raise AgentSecurityError("trace correlation mismatch for task")
        if msg.user_intent != state.user_intent:
            raise AgentSecurityError("original user intent altered")
        if msg.provenance[0] != state.origin:
            raise AgentSecurityError("provenance origin altered")
        if not state.taint.issubset(msg.taint):
            raise AgentSecurityError("taint loss detected across delegation")
        if msg.receiver_id in {
            agent for depth, agent in state.chain if depth < msg.delegation_depth
        }:
            raise AgentSecurityError("agent delegation loop detected")
        floor = state.min_depth.get(msg.sender_id)
        if floor is not None and msg.delegation_depth < floor:
            raise AgentSecurityError("delegation depth regression")
        known = state.receivers.get(msg.sender_id, set())
        if msg.receiver_id not in known and len(known) >= self.max_fan_out:
            raise AgentSecurityError("maximum delegation fan-out exceeded")
        bound = state.received_caps.get(msg.sender_id, state.root_caps)
        if bound is not None and (caps or frozenset()) - bound:
            raise AgentSecurityError(
                "permission escalation: child exceeds parent-delegated permissions"
            )

    def _commit_task_state(self, msg: AgentMessage, caps: frozenset | None, now: float) -> None:
        key = (msg.tenant_id, msg.principal_id, msg.task_id)
        state = self._tasks.get(key)
        if state is None:
            state = _TaskState(
                msg.correlation_id,
                msg.user_intent,
                msg.provenance[0],
                root_caps=caps if msg.delegation_depth == 0 else None,
            )
            self._tasks[key] = state
        state.taint |= set(msg.taint)
        state.chain.append((msg.delegation_depth, msg.sender_id))
        state.receivers.setdefault(msg.sender_id, set()).add(msg.receiver_id)
        if caps is not None:
            state.received_caps[msg.receiver_id] = (
                state.received_caps.get(msg.receiver_id, frozenset()) | caps
            )
        nxt = msg.delegation_depth + 1
        state.min_depth[msg.receiver_id] = min(nxt, state.min_depth.get(msg.receiver_id, nxt))
        state.last_seen = now
        for k in [
            k for k, v in self._tasks.items() if now - v.last_seen > self.task_state_ttl_seconds
        ]:
            del self._tasks[k]
        while len(self._tasks) > self.max_tracked_tasks:
            del self._tasks[min(self._tasks, key=lambda k: self._tasks[k].last_seen)]

    def register_delegation(self, parent: str, child: str) -> None:
        if parent not in self.identities or child not in self.identities:
            raise AgentSecurityError("delegation references unknown agent")
        with self._graph_lock:
            if parent == child or self._reachable(child, parent):
                raise AgentSecurityError("agent delegation loop detected")
            children = self._edges.setdefault(parent, set())
            if child not in children and len(children) >= self.max_fan_out:
                raise AgentSecurityError("maximum delegation fan-out exceeded")
            children.add(child)

    def _reachable(self, start: str, target: str) -> bool:
        todo, seen = [start], set()
        while todo:
            node = todo.pop()
            if node == target:
                return True
            if node not in seen:
                seen.add(node)
                todo.extend(self._edges.get(node, ()))
        return False

    @staticmethod
    def _strings(value: Any) -> Iterator[str]:
        if isinstance(value, str):
            yield value
        elif isinstance(value, Mapping):
            for key, item in value.items():
                if isinstance(key, str):
                    yield key
                yield from AgentMessageGuard._strings(item)
        elif isinstance(value, (list, tuple)):
            for item in value:
                yield from AgentMessageGuard._strings(item)

    def validate(
        self, msg: AgentMessage, *, now: float | None = None, mtls_peer_agent_id: str | None = None
    ) -> AgentMessage:
        now = time.time() if now is None else now
        sender, receiver = self.identities.get(msg.sender_id), self.identities.get(msg.receiver_id)
        if sender is None or receiver is None:
            raise AgentSecurityError("unknown sender or receiver")
        if self.require_mtls and mtls_peer_agent_id is None:
            raise AgentSecurityError("authenticated mTLS peer identity required")
        if mtls_peer_agent_id is not None and not hmac.compare_digest(
            mtls_peer_agent_id, msg.sender_id
        ):
            raise AgentSecurityError("mTLS peer identity does not match message sender")
        if msg.sender_id == msg.receiver_id:
            raise AgentSecurityError("agent delegation loop detected")
        if sender.allowed_receivers and msg.receiver_id not in sender.allowed_receivers:
            raise AgentSecurityError("receiver not permitted for sender")
        if self.require_registered_edges and msg.receiver_id not in self._edges.get(
            msg.sender_id, ()
        ):
            raise AgentSecurityError("delegation edge not registered")
        if msg.schema_version != "1" or not isinstance(msg.payload, Mapping):
            raise AgentSecurityError("unsupported message schema")
        if not all(
            isinstance(x, str) and x.strip()
            for x in (
                msg.task_id,
                msg.correlation_id,
                msg.nonce,
                msg.user_intent,
                msg.tenant_id,
                msg.principal_id,
            )
        ):
            raise AgentSecurityError(
                "task, correlation, nonce and original user intent are required"
            )
        if max(map(len, (msg.task_id, msg.correlation_id, msg.nonce))) > 256:
            raise AgentSecurityError("message identifier exceeds schema limit")
        if (
            not isinstance(msg.provenance, tuple)
            or not msg.provenance
            or any(not isinstance(x, str) or not x.strip() for x in msg.provenance)
        ):
            raise AgentSecurityError("valid provenance is required")
        if (
            not isinstance(msg.taint, tuple)
            or any(not isinstance(x, str) for x in msg.taint)
            or "untrusted_agent_output" not in msg.taint
        ):
            raise AgentSecurityError("agent output must retain untrusted taint")
        if not isinstance(msg.authorization_context, Mapping):
            raise AgentSecurityError("authorization context malformed")
        if (
            msg.authorization_context.get("tenant_id") != msg.tenant_id
            or msg.authorization_context.get("principal_id") != msg.principal_id
        ):
            raise AgentSecurityError("cross-user or cross-tenant agent message rejected")
        if not (
            isinstance(msg.timestamp, (int, float)) and isinstance(msg.expires_at, (int, float))
        ):
            raise AgentSecurityError("message timestamps malformed")
        if (
            msg.timestamp > now + self.max_clock_skew_seconds
            or now - msg.timestamp > self.max_clock_skew_seconds
        ):
            raise AgentSecurityError("message timestamp outside accepted clock window")
        if (
            msg.expires_at <= now
            or msg.expires_at <= msg.timestamp
            or msg.expires_at - msg.timestamp > self.max_ttl_seconds
        ):
            raise AgentSecurityError("message expired or invalid TTL")
        if not isinstance(msg.delegation_depth, int) or isinstance(msg.delegation_depth, bool):
            raise AgentSecurityError("delegation depth malformed")
        if msg.delegation_depth < 0 or msg.delegation_depth > self.max_delegation_depth:
            raise AgentSecurityError("maximum delegation depth exceeded")
        expected = hmac.new(sender.secret, msg.canonical(), hashlib.sha256).hexdigest()
        if not isinstance(msg.signature, str) or not hmac.compare_digest(expected, msg.signature):
            raise AgentSecurityError("invalid message signature")

        # Self-asserted parent permission lists are not evidence. AASF must verify claims.
        if self.capability_verifier is None:
            if self.require_aasf:
                raise AgentSecurityError("AASF capability evidence verifier is required")
        elif not self.capability_verifier(
            msg.sender_id, msg.receiver_id, msg.authorization_context
        ):
            raise AgentSecurityError("AASF capability evidence rejected")

        for value in self._strings((msg.payload, msg.authorization_context)):
            if self.injection_scanner(value):
                raise AgentSecurityError("prompt injection in agent payload")
        caps = self._capabilities(msg)
        # Continuity checks, nonce consumption and state commit are atomic per guard instance.
        # Nonce is consumed last, after every deterministic check; use a shared store in prod.
        with self._graph_lock:
            self._check_task_continuity(msg, caps)
            if not self.replay_store.consume(f"{msg.sender_id}:{msg.nonce}", msg.expires_at, now):
                raise AgentSecurityError("replayed message")
            self._commit_task_state(msg, caps, now)
        return msg


def create_agent_message(
    *,
    sender: AgentIdentity,
    receiver_id: str,
    task_id: str,
    correlation_id: str,
    payload: Mapping[str, Any],
    authorization_context: Mapping[str, Any],
    provenance: tuple[str, ...],
    taint: tuple[str, ...] = ("untrusted_agent_output",),
    delegation_depth: int = 0,
    ttl_seconds: int = 60,
    user_intent: str = "preserve-original-intent",
    tenant_id: str = "tenant-default",
    principal_id: str = "principal-default",
    now: float | None = None,
) -> AgentMessage:
    now = time.time() if now is None else now
    if ttl_seconds <= 0:
        raise ValueError("message TTL must be positive")
    msg = AgentMessage(
        sender.agent_id,
        receiver_id,
        task_id,
        correlation_id,
        secrets.token_urlsafe(24),
        now,
        now + ttl_seconds,
        delegation_depth,
        provenance,
        taint,
        authorization_context,
        payload,
        user_intent=user_intent,
        tenant_id=tenant_id,
        principal_id=principal_id,
    )
    return msg.signed(sender)


def build_mtls_server_context(*, ca_file: str, cert_file: str, key_file: str) -> ssl.SSLContext:
    """Create a TLS server context requiring client certificates (mutual TLS)."""
    context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.verify_mode = ssl.CERT_REQUIRED
    context.load_verify_locations(cafile=ca_file)
    context.load_cert_chain(certfile=cert_file, keyfile=key_file)
    return context


def build_mtls_client_context(*, ca_file: str, cert_file: str, key_file: str) -> ssl.SSLContext:
    """Create a TLS client context that verifies server and presents its own certificate."""
    context = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=ca_file)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.check_hostname = True
    context.verify_mode = ssl.CERT_REQUIRED
    context.load_cert_chain(certfile=cert_file, keyfile=key_file)
    return context


def agent_id_from_peer_certificate(certificate: Mapping[str, Any]) -> str:
    """Extract the agent URI SAN from a certificate already verified by the TLS stack.

    Expected SAN: URI:spiffe://callisto/agent/<agent-id>. Never trust a caller header.
    """
    for kind, value in certificate.get("subjectAltName", ()):
        if kind == "URI" and isinstance(value, str):
            match = re.fullmatch(
                r"spiffe://callisto/agent/([A-Za-z0-9][A-Za-z0-9_.:-]{0,127})", value
            )
            if match:
                return match.group(1)
    raise AgentSecurityError("verified peer certificate has no valid agent URI SAN")


def create_delegated_agent_message(
    *,
    parent: AgentMessage,
    sender: AgentIdentity,
    receiver_id: str,
    payload: Mapping[str, Any],
    authorization_context: Mapping[str, Any],
    ttl_seconds: int = 60,
    now: float | None = None,
) -> AgentMessage:
    """Create a child message while preserving immutable task intent, provenance and taint."""
    parent_caps = parent.authorization_context.get("delegated_capabilities")
    child_caps = authorization_context.get("delegated_capabilities")
    if (
        parent_caps is not None
        and child_caps is not None
        and not set(child_caps) <= set(parent_caps)
    ):
        raise AgentSecurityError(
            "permission escalation: child exceeds parent-delegated permissions"
        )
    if parent_caps is not None and child_caps is None:
        authorization_context = {**authorization_context, "delegated_capabilities": []}
    provenance = tuple(dict.fromkeys((*parent.provenance, f"delegated_by:{parent.sender_id}")))
    taint = tuple(dict.fromkeys((*parent.taint, "untrusted_agent_output")))
    return create_agent_message(
        sender=sender,
        receiver_id=receiver_id,
        task_id=parent.task_id,
        correlation_id=parent.correlation_id,
        payload=payload,
        authorization_context=authorization_context,
        provenance=provenance,
        taint=taint,
        delegation_depth=parent.delegation_depth + 1,
        ttl_seconds=ttl_seconds,
        user_intent=parent.user_intent,
        tenant_id=parent.tenant_id,
        principal_id=parent.principal_id,
        now=now,
    )
