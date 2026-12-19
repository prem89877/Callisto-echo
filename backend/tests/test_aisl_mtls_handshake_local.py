"""Real mTLS handshake on localhost wired to the AISL agent-message identity check.

A throw-away CA, a rogue CA, a server cert and agent certs are generated at runtime with
``cryptography`` inside a pytest tmp dir (no key or cert file ever lives in the repo). A threaded
``ssl`` server built with ``build_mtls_server_context`` takes the peer certificate from the live
socket, derives the agent id with ``agent_id_from_peer_certificate`` and passes it to
``AgentMessageGuard.validate(mtls_peer_agent_id=...)``. Local only: no network, no Redis.
"""

import datetime as dt
import ipaddress
import json
import socket
import ssl
import threading
from dataclasses import asdict
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from app.aisl.agent_security import (
    AgentIdentity,
    AgentMessage,
    AgentMessageGuard,
    AgentSecurityError,
    InMemoryReplayStore,
    agent_id_from_peer_certificate,
    build_mtls_client_context,
    build_mtls_server_context,
    create_agent_message,
)

A = AgentIdentity("agent-a", b"a" * 32, frozenset({"agent-b"}))
B = AgentIdentity("agent-b", b"b" * 32)
NOW = 1000
HOUR = dt.timedelta(hours=1)


def _name(cn: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _make_ca(tmp: Path, label: str):
    key = ec.generate_private_key(ec.SECP256R1())
    now = dt.datetime.now(dt.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(_name(f"test-ca-{label}"))
        .issuer_name(_name(f"test-ca-{label}"))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - HOUR)
        .not_valid_after(now + 24 * HOUR)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                key_cert_sign=True,
                crl_sign=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )  # fmt: skip
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .sign(key, hashes.SHA256())
    )
    path = tmp / f"ca-{label}.pem"
    path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return key, cert, path


def _issue(tmp, name, ca, *, san, usage, not_after=24 * HOUR, not_before=-HOUR):
    ca_key, ca_cert, _ = ca
    key = ec.generate_private_key(ec.SECP256R1())
    now = dt.datetime.now(dt.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(_name(name))
        .issuer_name(ca_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now + not_before)
        .not_valid_after(now + not_after)
        .add_extension(x509.ExtendedKeyUsage([usage]), critical=False)
        .add_extension(x509.SubjectAlternativeName(san), critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_cert.public_key()),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )
    cert_path, key_path = tmp / f"{name}.crt", tmp / f"{name}.key"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return str(cert_path), str(key_path)


def _agent_san(agent_id: str) -> list[x509.GeneralName]:
    return [x509.UniformResourceIdentifier(f"spiffe://callisto/agent/{agent_id}")]


class Pki:
    def __init__(self, tmp: Path) -> None:
        self.ca = _make_ca(tmp, "good")
        self.rogue_ca = _make_ca(tmp, "rogue")
        self.ca_file, self.rogue_ca_file = str(self.ca[2]), str(self.rogue_ca[2])
        san = [x509.DNSName("localhost"), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]
        self.server = _issue(tmp, "server", self.ca, san=san, usage=ExtendedKeyUsageOID.SERVER_AUTH)
        cl = ExtendedKeyUsageOID.CLIENT_AUTH
        self.agent_a = _issue(tmp, "agent-a", self.ca, san=_agent_san("agent-a"), usage=cl)
        self.agent_b = _issue(tmp, "agent-b", self.ca, san=_agent_san("agent-b"), usage=cl)
        self.expired_a = _issue(
            tmp, "a-expired", self.ca, san=_agent_san("agent-a"), usage=cl,
            not_before=-3 * HOUR, not_after=-2 * HOUR,
        )  # fmt: skip
        self.rogue_a = _issue(tmp, "a-rogue", self.rogue_ca, san=_agent_san("agent-a"), usage=cl)
        self.no_agent_san = _issue(
            tmp, "no-san", self.ca, san=[x509.DNSName("agent-a.example")], usage=cl
        )


@pytest.fixture(scope="module")
def pki(tmp_path_factory) -> Pki:
    return Pki(tmp_path_factory.mktemp("mtls"))


def _msg(sender: AgentIdentity, receiver_id: str, task_id: str) -> AgentMessage:
    return create_agent_message(
        sender=sender,
        receiver_id=receiver_id,
        task_id=task_id,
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


def _wire(msg: AgentMessage) -> bytes:
    return json.dumps(asdict(msg)).encode() + b"\n"


def _unwire(raw: bytes) -> AgentMessage:
    data = json.loads(raw)
    data["provenance"], data["taint"] = tuple(data["provenance"]), tuple(data["taint"])
    return AgentMessage(**data)


class Server:
    """One-shot TLS server: handshake, peer id from the live cert, guard.validate, reply."""

    def __init__(self, pki: Pki) -> None:
        self._context = build_mtls_server_context(
            ca_file=pki.ca_file, cert_file=pki.server[0], key_file=pki.server[1]
        )
        self.guard = AgentMessageGuard(
            {"agent-a": A, "agent-b": B},
            InMemoryReplayStore(),
            capability_verifier=lambda *_: True,
        )
        self.listener = socket.socket()
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(1)
        self.listener.settimeout(10)
        self.port = self.listener.getsockname()[1]
        self.outcome: tuple[str, str] = ("none", "")
        self.peer_id: str | None = None
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def _run(self) -> None:
        try:
            conn, _ = self.listener.accept()
            conn.settimeout(10)
            with self._context.wrap_socket(conn, server_side=True) as tls:
                try:
                    self.peer_id = agent_id_from_peer_certificate(tls.getpeercert())
                    raw = b""
                    while not raw.endswith(b"\n"):
                        chunk = tls.recv(65536)
                        if not chunk:
                            break
                        raw += chunk
                    self.guard.validate(_unwire(raw), now=NOW, mtls_peer_agent_id=self.peer_id)
                    self.outcome = ("accepted", self.peer_id)
                    tls.sendall(b"OK")
                except AgentSecurityError as exc:
                    self.outcome = ("denied", str(exc))
                    tls.sendall(b"DENY")
        except (ssl.SSLError, OSError) as exc:
            self.outcome = ("handshake_failed", f"{type(exc).__name__}: {str(exc)[:120]}")
        finally:
            self.listener.close()

    def join(self) -> None:
        self._thread.join(timeout=15)


def _client(pki: Pki, cert, msg: AgentMessage, *, trust: str | None = None):
    """Returns (server, reply); reply is TLS_ERROR:<type> when the client side fails."""
    context = build_mtls_client_context(
        ca_file=trust or pki.ca_file, cert_file=cert[0], key_file=cert[1]
    )
    server = Server(pki)
    try:
        with socket.create_connection(("127.0.0.1", server.port), timeout=10) as raw:
            with context.wrap_socket(raw, server_hostname="localhost") as tls:
                tls.sendall(_wire(msg))
                return server, tls.recv(16).decode()
    except (ssl.SSLError, OSError) as exc:
        return server, "TLS_ERROR:" + type(exc).__name__
    finally:
        server.join()


def test_valid_certificate_and_matching_sender_is_accepted(pki: Pki) -> None:
    server, reply = _client(pki, pki.agent_a, _msg(A, "agent-b", "t-ok"))
    assert reply == "OK"
    assert server.outcome == ("accepted", "agent-a")


def test_second_agent_identity_is_read_from_its_own_certificate(pki: Pki) -> None:
    server, reply = _client(pki, pki.agent_b, _msg(B, "agent-a", "t-ok-b"))
    assert reply == "OK"
    assert server.outcome == ("accepted", "agent-b")


def test_certificate_from_a_wrong_ca_is_rejected_at_the_handshake(pki: Pki) -> None:
    server, reply = _client(pki, pki.rogue_a, _msg(A, "agent-b", "t-rogue"))
    assert reply != "OK"
    assert server.outcome[0] == "handshake_failed", server.outcome


def test_expired_certificate_is_rejected_at_the_handshake(pki: Pki) -> None:
    server, reply = _client(pki, pki.expired_a, _msg(A, "agent-b", "t-expired"))
    assert reply != "OK"
    assert server.outcome[0] == "handshake_failed", server.outcome
    assert "expired" in server.outcome[1].lower()


def test_client_that_trusts_the_wrong_ca_rejects_the_server(pki: Pki) -> None:
    msg = _msg(A, "agent-b", "t-badsrv")
    server, reply = _client(pki, pki.agent_a, msg, trust=pki.rogue_ca_file)
    assert reply.startswith("TLS_ERROR")
    assert server.outcome[0] != "accepted"


def test_certificate_id_different_from_claimed_sender_is_denied(pki: Pki) -> None:
    # agent-a's valid certificate, but the (correctly signed) message claims sender agent-b.
    server, reply = _client(pki, pki.agent_a, _msg(B, "agent-a", "t-spoof"))
    assert reply == "DENY"
    assert server.peer_id == "agent-a"
    assert server.outcome[0] == "denied"
    assert "does not match" in server.outcome[1]


def test_ca_signed_certificate_without_an_agent_uri_san_gets_no_identity(pki: Pki) -> None:
    server, reply = _client(pki, pki.no_agent_san, _msg(A, "agent-b", "t-nosan"))
    assert reply != "OK"
    assert server.outcome[0] == "denied"
    assert "agent URI SAN" in server.outcome[1]
    assert server.peer_id is None


def test_no_key_or_cert_material_is_inside_the_repo(pki: Pki) -> None:
    repo = Path(__file__).resolve().parents[2]
    for path in (*pki.agent_a, *pki.server, pki.ca_file):
        assert repo not in Path(path).resolve().parents


def test_tls_1_1_client_is_refused_at_the_handshake(pki: Pki) -> None:
    """A legacy TLS 1.1 client (valid cert, SECLEVEL=0 so OpenSSL lets it try) must not connect."""
    import warnings

    context = build_mtls_client_context(
        ca_file=pki.ca_file, cert_file=pki.agent_a[0], key_file=pki.agent_a[1]
    )
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        try:
            context.minimum_version = ssl.TLSVersion.TLSv1
            context.maximum_version = ssl.TLSVersion.TLSv1_1
            context.set_ciphers("ALL:@SECLEVEL=0")
        except (ssl.SSLError, ValueError) as exc:  # this OpenSSL cannot even build such a client
            pytest.skip(f"cannot build a TLS 1.1 client here: {exc}")
    server = Server(pki)
    reply = "none"
    try:
        with socket.create_connection(("127.0.0.1", server.port), timeout=10) as raw:
            with context.wrap_socket(raw, server_hostname="localhost") as tls:
                tls.sendall(_wire(_msg(A, "agent-b", "t-tls11")))
                reply = tls.recv(16).decode()
    except (ssl.SSLError, OSError) as exc:
        reply = "TLS_ERROR:" + type(exc).__name__
    finally:
        server.join()
    assert reply.startswith("TLS_ERROR"), reply
    assert server.outcome[0] == "handshake_failed", server.outcome
    assert server.peer_id is None
