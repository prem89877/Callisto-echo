"""JWKS key provider tests against a real local HTTP server (no FastAPI needed)."""

import json
import socket
import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

import pytest
from jwt.exceptions import PyJWKClientError

from app.auth.exceptions import AuthServiceUnavailableError, InvalidTokenError
from app.auth.verifier import (
    ASYMMETRIC_ALGORITHMS,
    JwksKeyProvider,
    JwtVerifierConfig,
    SupabaseJwtVerifier,
)
from tests.auth_helpers import AUDIENCE, ISSUER, USER_ID, jwks_for, make_token, new_ec_key


class JwksServer:
    def __init__(self, document: dict[str, Any]) -> None:
        self.document = document
        self.requests = 0
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                outer.requests += 1
                body = json.dumps(outer.document).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args: Any) -> None:
                pass

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self._server.server_address[1]}/jwks.json"
        threading.Thread(target=self._server.serve_forever, daemon=True).start()

    def close(self) -> None:
        self._server.shutdown()
        self._server.server_close()


@pytest.fixture(autouse=True)
def _no_proxy(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("http_proxy", "HTTP_PROXY", "https_proxy", "HTTPS_PROXY", "all_proxy"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("no_proxy", "127.0.0.1")


@pytest.fixture
def signing_key() -> Any:
    return new_ec_key()


@pytest.fixture
def server(signing_key: Any) -> Iterator[JwksServer]:
    srv = JwksServer(jwks_for((signing_key, "key-1", "ES256")))
    yield srv
    srv.close()


def verifier_for(url: str, **provider_kwargs: Any) -> SupabaseJwtVerifier:
    return SupabaseJwtVerifier(
        JwtVerifierConfig(ISSUER, AUDIENCE, ASYMMETRIC_ALGORITHMS),
        JwksKeyProvider(url, timeout=2.0, **provider_kwargs),
    )


def test_token_verified_with_key_fetched_from_jwks(server: JwksServer, signing_key: Any) -> None:
    verifier = verifier_for(server.url)

    user = verifier.verify(make_token(signing_key, kid="key-1"))

    assert str(user.id) == USER_ID
    assert server.requests == 1


def test_jwks_is_cached_between_verifications(server: JwksServer, signing_key: Any) -> None:
    verifier = verifier_for(server.url)

    for _ in range(5):
        verifier.verify(make_token(signing_key, kid="key-1"))

    assert server.requests == 1


def test_unknown_kid_is_rejected(server: JwksServer, signing_key: Any) -> None:
    verifier = verifier_for(server.url)

    with pytest.raises(InvalidTokenError) as info:
        verifier.verify(make_token(signing_key, kid="nope"))

    assert info.value.reason == "unknown_signing_key"


def test_token_without_kid_is_rejected(server: JwksServer, signing_key: Any) -> None:
    verifier = verifier_for(server.url)

    with pytest.raises(InvalidTokenError):
        verifier.verify(make_token(signing_key, kid=None))


def test_random_kids_do_not_cause_a_refetch_storm(server: JwksServer, signing_key: Any) -> None:
    verifier = verifier_for(server.url, cooldown_seconds=60)

    for index in range(20):
        with pytest.raises(InvalidTokenError):
            verifier.verify(make_token(signing_key, kid=f"random-{index}"))

    assert server.requests == 1


def test_rotated_key_is_picked_up_after_cooldown(server: JwksServer, signing_key: Any) -> None:
    verifier = verifier_for(server.url, cooldown_seconds=0)
    verifier.verify(make_token(signing_key, kid="key-1"))
    new_key = new_ec_key()
    server.document = jwks_for((signing_key, "key-1", "ES256"), (new_key, "key-2", "ES256"))

    user = verifier.verify(make_token(new_key, kid="key-2"))

    assert str(user.id) == USER_ID


def test_token_signed_with_other_key_but_known_kid_is_rejected(
    server: JwksServer,
) -> None:
    verifier = verifier_for(server.url)

    with pytest.raises(InvalidTokenError) as info:
        verifier.verify(make_token(new_ec_key(), kid="key-1"))

    assert info.value.reason == "invalid_signature"


def test_unreachable_jwks_endpoint_is_service_unavailable_not_invalid_token(
    signing_key: Any,
) -> None:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    verifier = verifier_for(f"http://127.0.0.1:{port}/jwks.json")

    with pytest.raises(AuthServiceUnavailableError):
        verifier.verify(make_token(signing_key, kid="key-1"))


def test_empty_jwks_is_rejected_as_invalid(signing_key: Any) -> None:
    srv = JwksServer({"keys": []})
    try:
        with pytest.raises(InvalidTokenError):
            verifier_for(srv.url).verify(make_token(signing_key, kid="key-1"))
    finally:
        srv.close()


def test_non_http_jwks_url_is_refused() -> None:
    with pytest.raises(PyJWKClientError):
        JwksKeyProvider("file:///etc/passwd")
