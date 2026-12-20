"""Production mTLS agent transport (G6, D-148): real localhost TLS, throw-away PKI, no network.

Certificates are generated at runtime in tmp dirs (helpers shared with the handshake tests); no
key or certificate is ever stored in the repo.
"""

import asyncio
import contextlib
import dataclasses
import json
import socket
import ssl
import struct
import uuid
from types import SimpleNamespace

import pytest
from cryptography import x509
from cryptography.x509.oid import ExtendedKeyUsageOID
from fastapi.testclient import TestClient

from app.aisl.agent_security import (
    AgentIdentity,
    AgentMessage,
    AgentMessageGuard,
    InMemoryReplayStore,
    build_mtls_client_context,
    build_mtls_server_context,
    create_agent_message,
)
from app.aisl.agent_transport import (
    AgentTransportClient,
    AgentTransportConfigError,
    AgentTransportError,
    AgentTransportServer,
    build_agent_transport,
    message_from_json,
    read_frame,
)
from app.main import create_app
from tests.helpers import SettingsFactory
from tests.test_aisl_mtls_handshake_local import HOUR, Pki, _issue

A = AgentIdentity("agent-a", b"a" * 32, frozenset({"agent-b"}))
B = AgentIdentity("agent-b", b"b" * 32)
IDS = {"agent-a": A, "agent-b": B}
LOCAL_SAN = [x509.DNSName("localhost")]


@pytest.fixture(scope="module")
def pki(tmp_path_factory) -> Pki:
    return Pki(tmp_path_factory.mktemp("agent-transport"))


@pytest.fixture(scope="module")
def extra(pki, tmp_path_factory):
    tmp, srv = tmp_path_factory.mktemp("agent-extra"), ExtendedKeyUsageOID.SERVER_AUTH
    return SimpleNamespace(
        expired_server=_issue(
            tmp,
            "srv-expired",
            pki.ca,
            san=LOCAL_SAN,
            usage=srv,
            not_before=-3 * HOUR,
            not_after=-2 * HOUR,
        ),  # fmt: skip
        soon_server=_issue(tmp, "srv-soon", pki.ca, san=LOCAL_SAN, usage=srv, not_after=72 * HOUR),
        other_host_server=_issue(
            tmp, "srv-other", pki.ca, san=[x509.DNSName("other.example")], usage=srv
        ),
    )


def _msg(sender: AgentIdentity, receiver: str, payload: dict | None = None) -> AgentMessage:
    return create_agent_message(
        sender=sender,
        receiver_id=receiver,
        task_id=f"task-{uuid.uuid4().hex[:8]}",
        correlation_id="trace-1",
        payload=payload or {"result": "safe result"},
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
    )


def _guard() -> AgentMessageGuard:
    return AgentMessageGuard(dict(IDS), InMemoryReplayStore(), capability_verifier=lambda *_: True)


async def _echo(message: AgentMessage, *, peer_agent_id: str) -> dict:
    return {"peer": peer_agent_id, "task": message.task_id}


@contextlib.asynccontextmanager
async def running(pki: Pki, handler=_echo, *, server_cert=None, **kw):
    cert, key = server_cert or pki.server
    ctx = build_mtls_server_context(ca_file=pki.ca_file, cert_file=cert, key_file=key)
    server = AgentTransportServer(
        _guard(), handler, ctx, host="127.0.0.1", port=0, read_timeout=3.0, **kw
    )
    await server.start()
    try:
        yield server
    finally:
        await server.stop()


def _client(pki: Pki, server, creds, *, ca=None, **kw) -> AgentTransportClient:
    ctx = build_mtls_client_context(
        ca_file=ca or pki.ca_file, cert_file=creds[0], key_file=creds[1]
    )
    return AgentTransportClient(ctx, "127.0.0.1", server.port, timeout=3.0, **kw)


async def _raw(pki: Pki, server, creds):
    ctx = build_mtls_client_context(ca_file=pki.ca_file, cert_file=creds[0], key_file=creds[1])
    return await asyncio.open_connection(
        "127.0.0.1", server.port, ssl=ctx, server_hostname="127.0.0.1"
    )


def _frame(body: bytes) -> bytes:
    return struct.pack(">I", len(body)) + body


async def _read_json(reader) -> dict:
    body = await read_frame(reader, max_frame_bytes=262144, timeout=3.0)
    assert body is not None
    return json.loads(body)


# ------------------------------------------------------------------ happy path / identity
@pytest.mark.asyncio
async def test_valid_agent_message_is_accepted_and_peer_id_comes_from_the_certificate(pki) -> None:
    async with running(pki) as server:
        reply = await _client(pki, server, pki.agent_a).send(_msg(A, "agent-b"))
    assert reply["status"] == "ok" and reply["result"]["peer"] == "agent-a"


@pytest.mark.asyncio
async def test_sender_must_match_the_certificate_identity(pki) -> None:
    async with running(pki) as server:  # agent-b's certificate, message claims sender agent-a
        reply = await _client(pki, server, pki.agent_b).send(_msg(A, "agent-b"))
    assert reply == {"status": "error", "code": "rejected"}


@pytest.mark.asyncio
async def test_header_or_payload_identity_is_never_trusted(pki) -> None:
    spoof = {"mtls_peer_agent_id": "agent-a", "x-agent-id": "agent-a", "peer": "agent-a"}
    async with running(pki) as server:
        ok = await _client(pki, server, pki.agent_b).send(_msg(B, "agent-a", spoof))
        reader, writer = await _raw(pki, server, pki.agent_b)
        data = dataclasses.asdict(_msg(B, "agent-a"))
        data["peer_agent_id"] = "agent-a"  # unknown top-level identity field
        writer.write(_frame(json.dumps(data).encode()))
        unknown = await _read_json(reader)
        writer.close()
    assert ok["status"] == "ok" and ok["result"]["peer"] == "agent-b"
    assert unknown == {"status": "error", "code": "invalid_message"}


# ------------------------------------------------------------------ TLS handshake failures
@pytest.mark.asyncio
async def test_client_without_certificate_is_refused(pki) -> None:
    ctx = ssl.create_default_context(cafile=pki.ca_file)  # no client certificate
    async with running(pki) as server:
        client = AgentTransportClient(ctx, "127.0.0.1", server.port, timeout=3.0)
        with pytest.raises(AgentTransportError):
            await client.send(_msg(A, "agent-b"))


@pytest.mark.asyncio
@pytest.mark.parametrize("creds", ["rogue_a", "expired_a", "no_agent_san"])
async def test_bad_client_certificates_are_refused(pki, creds: str) -> None:
    async with running(pki) as server:
        client = _client(pki, server, getattr(pki, creds))
        with pytest.raises(AgentTransportError):
            await client.send(_msg(A, "agent-b"))


@pytest.mark.asyncio
async def test_tls_1_1_client_is_refused(pki) -> None:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    try:
        ctx.minimum_version = ssl.TLSVersion.TLSv1
        ctx.maximum_version = ssl.TLSVersion.TLSv1_1
        ctx.set_ciphers("ALL:@SECLEVEL=0")
    except (ssl.SSLError, ValueError):
        pytest.skip("this OpenSSL build cannot offer TLS < 1.2 (nothing to attack the server with)")
    ctx.load_verify_locations(cafile=pki.ca_file)
    ctx.load_cert_chain(*pki.agent_a)
    # Control: a deliberately permissive server proves this client really speaks TLS 1.1, so the
    # refusal below is the production server's doing and not a client-side limitation.
    loose = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    loose.minimum_version = ssl.TLSVersion.TLSv1
    loose.set_ciphers("ALL:@SECLEVEL=0")
    loose.verify_mode = ssl.CERT_REQUIRED
    loose.load_verify_locations(cafile=pki.ca_file)
    loose.load_cert_chain(*pki.server)
    control = AgentTransportServer(_guard(), _echo, loose, host="127.0.0.1", port=0)
    await control.start()
    try:
        client = AgentTransportClient(ctx, "127.0.0.1", control.port, timeout=3.0)
        try:
            await client.send(_msg(A, "agent-b"))
        except AgentTransportError:
            pytest.skip("this OpenSSL build cannot complete a TLS 1.1 handshake at all")
    finally:
        await control.stop()
    async with running(pki) as server:
        assert server._ctx.minimum_version == ssl.TLSVersion.TLSv1_2
        client = AgentTransportClient(ctx, "127.0.0.1", server.port, timeout=3.0)
        with pytest.raises(AgentTransportError):
            await client.send(_msg(A, "agent-b"))


@pytest.mark.asyncio
async def test_client_rejects_untrusted_server_and_hostname_mismatch(pki, extra) -> None:
    async with running(pki) as server:  # client trusts only the rogue CA
        client = _client(pki, server, pki.agent_a, ca=pki.rogue_ca_file)
        with pytest.raises(AgentTransportError):
            await client.send(_msg(A, "agent-b"))
    async with running(pki, server_cert=extra.other_host_server) as server:  # SAN mismatch
        with pytest.raises(AgentTransportError):
            await _client(pki, server, pki.agent_a).send(_msg(A, "agent-b"))


# ------------------------------------------------------------------ framing / parsing / replay
@pytest.mark.asyncio
async def test_oversized_frame_is_refused_and_the_connection_closed(pki) -> None:
    async with running(pki) as server:
        reader, writer = await _raw(pki, server, pki.agent_a)
        writer.write(struct.pack(">I", 256 * 1024 + 1))  # header only; body is never read
        assert await _read_json(reader) == {"status": "error", "code": "bad_frame"}
        assert await reader.read() == b""  # server closed the connection
        writer.close()


@pytest.mark.asyncio
async def test_malformed_json_and_unknown_keys_get_structured_errors(pki) -> None:
    async with running(pki) as server:
        reader, writer = await _raw(pki, server, pki.agent_a)
        for body in (b"not json", b"[1, 2]", json.dumps({"sender_id": "agent-a"}).encode()):
            writer.write(_frame(body))
            assert await _read_json(reader) == {"status": "error", "code": "invalid_message"}
        writer.write(_frame(json.dumps(dataclasses.asdict(_msg(A, "agent-b"))).encode()))
        assert (await _read_json(reader))["status"] == "ok"  # connection still usable
        writer.close()


@pytest.mark.asyncio
async def test_replayed_message_is_rejected(pki) -> None:
    message = _msg(A, "agent-b")
    async with running(pki) as server:
        client = _client(pki, server, pki.agent_a)
        assert (await client.send(message))["status"] == "ok"
        assert await client.send(message) == {"status": "error", "code": "rejected"}


@pytest.mark.asyncio
async def test_missing_handler_returns_no_handler_never_success(pki) -> None:
    async with running(pki, handler=None) as server:
        reply = await _client(pki, server, pki.agent_a).send(_msg(A, "agent-b"))
    assert reply == {"status": "error", "code": "no_handler"}


@pytest.mark.asyncio
async def test_handler_exception_is_content_free_and_server_survives(pki, caplog) -> None:
    async def boom(message, *, peer_agent_id):
        raise RuntimeError("SECRET-PAYLOAD-DETAIL")

    caplog.set_level("DEBUG", logger="callisto.aisl.agent_transport")
    async with running(pki, handler=boom) as server:
        reply = await _client(pki, server, pki.agent_a).send(_msg(A, "agent-b"))
        assert reply == {"status": "error", "code": "handler_error"}
        server._handler = _echo
        assert (await _client(pki, server, pki.agent_a).send(_msg(A, "agent-b")))["status"] == "ok"
    assert "SECRET-PAYLOAD-DETAIL" not in caplog.text and "safe result" not in caplog.text


def test_message_from_json_is_strict() -> None:
    good = dataclasses.asdict(_msg(A, "agent-b"))
    assert message_from_json(json.loads(json.dumps(good))).sender_id == "agent-a"
    for bad in (
        {**good, "extra": 1},
        {k: v for k, v in good.items() if k != "nonce"},
        {**good, "payload": "text"},
        {**good, "taint": "untrusted"},
        [],
    ):
        with pytest.raises(ValueError):
            message_from_json(bad)


# ------------------------------------------------------------------ startup validation
def _settings(make_settings: SettingsFactory, pki: Pki, server_cert, **over):
    return make_settings(
        aisl_agent_transport_enabled=True,
        aisl_agent_mtls_ca_file=pki.ca_file,
        aisl_agent_mtls_cert_file=server_cert[0],
        aisl_agent_mtls_key_file=server_cert[1],
        **over,
    )


def _build(settings, **over):
    kwargs = {"identities": dict(IDS), "capability_verifier": lambda *_: True}
    return build_agent_transport(settings, **{**kwargs, **over})


def test_build_agent_transport_fails_closed(
    pki, extra, make_settings: SettingsFactory, tmp_path
) -> None:
    ok = _settings(make_settings, pki, pki.server)
    assert isinstance(_build(ok), AgentTransportServer)
    with pytest.raises(AgentTransportConfigError):
        _build(ok, identities=None)
    with pytest.raises(AgentTransportConfigError):
        _build(ok, capability_verifier=None)
    with pytest.raises(AgentTransportConfigError):
        _build(_settings(make_settings, pki, extra.expired_server))
    missing = (str(tmp_path / "none.crt"), str(tmp_path / "none.key"))
    with pytest.raises(AgentTransportConfigError):
        _build(_settings(make_settings, pki, missing))
    junk = tmp_path / "junk.pem"
    junk.write_text("not a certificate")
    with pytest.raises(AgentTransportConfigError):
        _build(_settings(make_settings, pki, (str(junk), pki.server[1])))
    with pytest.raises(AgentTransportConfigError):  # cert and key from different pairs
        _build(_settings(make_settings, pki, (pki.server[0], pki.agent_a[1])))


def test_settings_require_cert_files_when_enabled(make_settings: SettingsFactory) -> None:
    with pytest.raises(ValueError):
        make_settings(aisl_agent_transport_enabled=True)
    assert make_settings().aisl_agent_transport_enabled is False  # disabled by default


def test_expiry_warning_is_content_free(pki, extra, make_settings: SettingsFactory, caplog) -> None:
    caplog.set_level("WARNING", logger="callisto.aisl.agent_transport")
    _build(
        _settings(make_settings, pki, extra.soon_server, aisl_agent_mtls_cert_expiry_warn_days=30)
    )
    assert "expires soon" in caplog.text
    assert extra.soon_server[0] not in caplog.text and "BEGIN" not in caplog.text


# ------------------------------------------------------------------ lifespan
def _free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return int(probe.getsockname()[1])


def test_lifespan_starts_and_stops_the_listener(pki, make_settings: SettingsFactory) -> None:
    port = _free_port()
    app = create_app(_settings(make_settings, pki, pki.server, aisl_agent_mtls_port=port))
    app.state.aisl_agent_identities = dict(IDS)
    app.state.aisl_agent_capability_verifier = lambda *_: True
    app.state.aisl_agent_handler = _echo

    def send() -> dict:
        ctx = build_mtls_client_context(
            ca_file=pki.ca_file, cert_file=pki.agent_a[0], key_file=pki.agent_a[1]
        )
        client = AgentTransportClient(ctx, "127.0.0.1", port, timeout=3.0)
        return asyncio.run(client.send(_msg(A, "agent-b")))

    with TestClient(app):
        assert app.state.aisl_agent_transport.running
        assert send()["status"] == "ok"
    assert app.state.aisl_agent_transport is None
    with pytest.raises(AgentTransportError):
        send()  # port closed after shutdown


def test_disabled_transport_opens_no_listener(make_settings: SettingsFactory) -> None:
    app = create_app(make_settings())
    with TestClient(app):
        assert app.state.aisl_agent_transport is None


def test_enabled_without_injected_identities_refuses_to_start(
    pki, make_settings: SettingsFactory
) -> None:
    app = create_app(_settings(make_settings, pki, pki.server, aisl_agent_mtls_port=_free_port()))
    with pytest.raises(AgentTransportConfigError), TestClient(app):
        pass


def test_production_with_invalid_certificate_configuration_fails_startup(
    pki, make_settings: SettingsFactory, tmp_path
) -> None:
    from tests.test_aisl_provenance_keyring import PROD

    bad = (str(tmp_path / "none.crt"), str(tmp_path / "none.key"))
    settings = _settings(make_settings, pki, bad, **PROD, aisl_provenance_signing_key="k" * 40)
    app = create_app(settings)
    app.state.aisl_agent_identities = dict(IDS)
    app.state.aisl_agent_capability_verifier = lambda *_: True
    with pytest.raises(AgentTransportConfigError), TestClient(app):
        pass
