"""Production mTLS agent transport (G6, D-148): stdlib asyncio TLS server + client.

Framing: 4-byte big-endian length + UTF-8 JSON (max 256 KiB, read timeout). The peer's agent id
comes ONLY from the TLS-verified certificate URI SAN (``agent_id_from_peer_certificate``) and is
handed to ``AgentMessageGuard.validate(mtls_peer_agent_id=...)``; nothing in the message or any
header is trusted for identity. Errors and logs are content-free (no payload, no certificate or key
material). Without an injected handler a valid message gets a structured ``no_handler`` error,
never a silent success.
"""

from __future__ import annotations

import asyncio
import dataclasses
import datetime as dt
import inspect
import json
import logging
import ssl
import struct
from collections.abc import Awaitable, Callable, Mapping
from pathlib import Path
from typing import Any

from cryptography import x509

from app.aisl.agent_security import (
    AgentMessage,
    AgentMessageGuard,
    AgentSecurityError,
    agent_id_from_peer_certificate,
    build_mtls_client_context,
    build_mtls_server_context,
)

logger = logging.getLogger("callisto.aisl.agent_transport")

MAX_FRAME_BYTES = 256 * 1024
_HEADER = struct.Struct(">I")
_MESSAGE_FIELDS = frozenset(f.name for f in dataclasses.fields(AgentMessage))
_REQUIRED_FIELDS = frozenset(
    f.name
    for f in dataclasses.fields(AgentMessage)
    if f.default is dataclasses.MISSING and f.default_factory is dataclasses.MISSING
)

AgentHandler = Callable[..., Awaitable[Mapping[str, Any]] | Mapping[str, Any]]


class AgentTransportError(RuntimeError):
    """Client-side transport failure (message never contains payload or certificate data)."""


class AgentTransportConfigError(RuntimeError):
    """Startup configuration problem (missing/unreadable/invalid/expired certificate material)."""


def _error(code: str) -> dict[str, str]:
    return {"status": "error", "code": code}


def encode_frame(obj: Mapping[str, Any], *, max_frame_bytes: int = MAX_FRAME_BYTES) -> bytes:
    body = json.dumps(obj, separators=(",", ":")).encode("utf-8")
    if not 0 < len(body) <= max_frame_bytes:
        raise ValueError("frame size out of range")
    return _HEADER.pack(len(body)) + body


async def read_frame(
    reader: asyncio.StreamReader, *, max_frame_bytes: int, timeout: float
) -> bytes | None:
    """Return one frame body, ``None`` on a clean close; ValueError on a bad length."""
    try:
        header = await asyncio.wait_for(reader.readexactly(_HEADER.size), timeout)
    except asyncio.IncompleteReadError as exc:
        if not exc.partial:
            return None
        raise ValueError("truncated frame") from None
    (length,) = _HEADER.unpack(header)
    if not 0 < length <= max_frame_bytes:
        raise ValueError("frame size out of range")
    return await asyncio.wait_for(reader.readexactly(length), timeout)


def message_from_json(data: Any) -> AgentMessage:
    """Strict reconstruction: unknown/missing keys and wrong container types are rejected."""
    if not isinstance(data, dict):
        raise ValueError("message must be an object")
    keys = set(data)
    if not keys <= _MESSAGE_FIELDS or not _REQUIRED_FIELDS <= keys:
        raise ValueError("unexpected or missing message fields")
    values = dict(data)
    for name in ("provenance", "taint"):
        if not isinstance(values[name], list):
            raise ValueError("provenance/taint must be lists")
        values[name] = tuple(values[name])
    if not isinstance(values["payload"], dict) or not isinstance(
        values["authorization_context"], dict
    ):
        raise ValueError("payload/authorization_context must be objects")
    return AgentMessage(**values)


class AgentTransportServer:
    def __init__(
        self,
        guard: AgentMessageGuard,
        handler: AgentHandler | None,
        ssl_context: ssl.SSLContext,
        *,
        host: str = "127.0.0.1",
        port: int = 8443,
        max_frame_bytes: int = MAX_FRAME_BYTES,
        read_timeout: float = 10.0,
        max_connections: int = 64,
    ) -> None:
        if ssl_context.verify_mode != ssl.CERT_REQUIRED:
            raise ValueError("agent transport requires a CERT_REQUIRED (mTLS) server context")
        if not guard.require_mtls:
            raise ValueError("agent transport requires a guard with require_mtls=True")
        self._guard, self._handler, self._ctx = guard, handler, ssl_context
        self._host, self._port = host, port
        self._max_frame, self._timeout = max_frame_bytes, read_timeout
        self._slots = asyncio.Semaphore(max_connections)
        self._server: asyncio.Server | None = None

    @property
    def port(self) -> int:
        if self._server is not None and self._server.sockets:
            return int(self._server.sockets[0].getsockname()[1])
        return self._port

    @property
    def running(self) -> bool:
        return self._server is not None

    async def start(self) -> None:
        self._server = await asyncio.start_server(
            self._on_connect,
            self._host,
            self._port,
            ssl=self._ctx,
            ssl_handshake_timeout=self._timeout,
        )

    async def stop(self) -> None:
        server, self._server = self._server, None
        if server is not None:
            server.close()
            await server.wait_closed()

    async def _on_connect(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            if self._slots.locked():
                return
            async with self._slots:
                await self._serve(reader, writer)
        except Exception:
            logger.warning("agent transport connection closed after an internal error")
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:  # noqa: BLE001  (peer already gone)
                pass

    async def _serve(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        ssl_object = writer.get_extra_info("ssl_object")
        try:
            peer_id = agent_id_from_peer_certificate(ssl_object.getpeercert() or {})
        except (AgentSecurityError, AttributeError):
            logger.warning("agent transport rejected a peer without a valid agent identity")
            return
        while True:
            try:
                body = await read_frame(
                    reader, max_frame_bytes=self._max_frame, timeout=self._timeout
                )
            except (ValueError, TimeoutError, ConnectionError):
                await self._reply(writer, _error("bad_frame"))
                return
            if body is None:
                return
            await self._reply(writer, await self._handle(body, peer_id))

    async def _reply(self, writer: asyncio.StreamWriter, obj: Mapping[str, Any]) -> None:
        try:
            writer.write(encode_frame(obj, max_frame_bytes=self._max_frame))
            await asyncio.wait_for(writer.drain(), self._timeout)
        except (ValueError, TimeoutError, ConnectionError):
            pass

    async def _handle(self, body: bytes, peer_id: str) -> dict[str, Any]:
        try:
            message = message_from_json(json.loads(body))
        except (ValueError, TypeError):  # JSON errors are ValueErrors
            return _error("invalid_message")
        try:
            self._guard.validate(message, mtls_peer_agent_id=peer_id)
        except Exception:  # noqa: BLE001  (any guard failure is a rejection)
            logger.warning("agent message rejected (peer=%s)", peer_id)
            return _error("rejected")
        if self._handler is None:
            return _error("no_handler")
        try:
            result = self._handler(message, peer_agent_id=peer_id)
            if inspect.isawaitable(result):
                result = await result
            reply = {"status": "ok", "result": dict(result)}
            encode_frame(reply, max_frame_bytes=self._max_frame)  # size/JSON check
            return reply
        except Exception:  # noqa: BLE001
            logger.error("agent handler failed (peer=%s)", peer_id)
            return _error("handler_error")


class AgentTransportClient:
    def __init__(
        self,
        ssl_context: ssl.SSLContext,
        host: str,
        port: int,
        *,
        server_hostname: str | None = None,
        timeout: float = 10.0,
        max_frame_bytes: int = MAX_FRAME_BYTES,
    ) -> None:
        self._ctx, self._host, self._port = ssl_context, host, port
        self._server_hostname = server_hostname or host
        self._timeout, self._max_frame = timeout, max_frame_bytes

    async def send(self, message: AgentMessage) -> dict[str, Any]:
        try:
            frame = encode_frame(dataclasses.asdict(message), max_frame_bytes=self._max_frame)
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(
                    self._host,
                    self._port,
                    ssl=self._ctx,
                    server_hostname=self._server_hostname,
                    ssl_handshake_timeout=self._timeout,
                ),
                self._timeout,
            )
        except (ssl.SSLError, OSError, TimeoutError, ValueError):
            raise AgentTransportError("agent transport connection failed") from None
        try:
            writer.write(frame)
            await asyncio.wait_for(writer.drain(), self._timeout)
            body = await read_frame(reader, max_frame_bytes=self._max_frame, timeout=self._timeout)
            if body is None:
                raise AgentTransportError("agent transport closed without a response")
            reply = json.loads(body)
        except AgentTransportError:
            raise
        except (ssl.SSLError, OSError, TimeoutError, ValueError, asyncio.IncompleteReadError):
            raise AgentTransportError("agent transport exchange failed") from None
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:  # noqa: BLE001
                pass
        if not isinstance(reply, dict):
            raise AgentTransportError("agent transport returned an invalid response")
        return reply


# --------------------------------------------------------------------------- startup helpers
def certificate_days_left(path: str, *, now: dt.datetime | None = None) -> float:
    """Smallest remaining validity (days) over the certificates in a PEM file."""
    now = now or dt.datetime.now(dt.UTC)
    certs = x509.load_pem_x509_certificates(Path(path).read_bytes())
    if not certs:
        raise ValueError("no certificate in file")
    return min((c.not_valid_after_utc - now).total_seconds() / 86400 for c in certs)


def _check_material(*, ca_file: str, cert_file: str, key_file: str, warn_days: int) -> None:
    for label, path in (("CA", ca_file), ("certificate", cert_file), ("key", key_file)):
        try:
            with open(path, "rb"):
                pass
        except OSError:
            raise AgentTransportConfigError(
                f"agent mTLS {label} file is missing or unreadable"
            ) from None
    for label, path in (("CA", ca_file), ("certificate", cert_file)):
        try:
            days = certificate_days_left(path)
        except Exception:  # noqa: BLE001
            raise AgentTransportConfigError(
                f"agent mTLS {label} file is not a valid PEM certificate"
            ) from None
        if days <= 0:
            raise AgentTransportConfigError(f"agent mTLS {label} has expired")
        if days < warn_days:
            logger.warning("agent mTLS %s expires soon (days_left=%d)", label, int(days))


def build_agent_transport(
    settings: Any,
    *,
    identities: Mapping[str, Any] | None,
    capability_verifier: Callable[..., bool] | None,
    handler: AgentHandler | None = None,
    replay_store: Any = None,
) -> AgentTransportServer:
    """Validate everything and build the server; every problem is a startup error (fail closed)."""
    ca = settings.aisl_agent_mtls_ca_file
    cert = settings.aisl_agent_mtls_cert_file
    key = settings.aisl_agent_mtls_key_file
    if not (ca and cert and key):
        raise AgentTransportConfigError("agent mTLS CA, certificate and key files are required")
    if not identities:
        raise AgentTransportConfigError("agent identities (secret-manager registry) not injected")
    if capability_verifier is None:
        raise AgentTransportConfigError("AASF capability verifier not injected")
    _check_material(
        ca_file=ca,
        cert_file=cert,
        key_file=key,
        warn_days=settings.aisl_agent_mtls_cert_expiry_warn_days,
    )
    try:
        context = build_mtls_server_context(ca_file=ca, cert_file=cert, key_file=key)
    except (ssl.SSLError, OSError):
        raise AgentTransportConfigError("agent mTLS certificate/key could not be loaded") from None
    from app.aisl.runtime import build_agent_message_guard

    guard = build_agent_message_guard(
        identities=identities,
        replay_store=replay_store,
        capability_verifier=capability_verifier,
        require_mtls=True,
        require_aasf=True,
    )
    return AgentTransportServer(
        guard,
        handler,
        context,
        host=settings.aisl_agent_mtls_host,
        port=settings.aisl_agent_mtls_port,
    )


def build_agent_client_context(*, ca_file: str, cert_file: str, key_file: str) -> ssl.SSLContext:
    return build_mtls_client_context(ca_file=ca_file, cert_file=cert_file, key_file=key_file)
