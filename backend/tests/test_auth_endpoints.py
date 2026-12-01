"""Protected-route and auth-endpoint tests (FastAPI TestClient, mocked Supabase)."""

import socket
import time
from collections.abc import Callable, Iterator
from typing import Any

import httpx
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.auth.supabase_client import SupabaseAuthClient
from app.auth.verifier import (
    ASYMMETRIC_ALGORITHMS,
    JwksKeyProvider,
    JwtVerifierConfig,
    SupabaseJwtVerifier,
)
from app.main import create_app
from tests.auth_helpers import (
    AUDIENCE,
    HS_SECRET,
    ISSUER,
    PROJECT_URL,
    USER_ID,
    make_hs256_token,
    make_token,
    new_ec_key,
)
from tests.helpers import SettingsFactory
from tests.test_auth_supabase_client import SESSION_BODY, Recorder

ME = "/api/v1/auth/me"
PASSWORD = "correct-horse-battery"


def bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture
def auth_app(make_settings: SettingsFactory) -> FastAPI:
    return create_app(
        make_settings(
            supabase_url=PROJECT_URL,
            supabase_jwt_mode="legacy_secret",
            supabase_jwt_secret=HS_SECRET,
        )
    )


@pytest.fixture
def auth_client(auth_app: FastAPI) -> Iterator[TestClient]:
    with TestClient(auth_app) as test_client:
        yield test_client


def install_supabase(app: FastAPI, handler: Callable[[httpx.Request], httpx.Response]) -> None:
    app.state.supabase_auth = SupabaseAuthClient(
        ISSUER, "anon-key", transport=httpx.MockTransport(handler)
    )


# --- GET /auth/me ---------------------------------------------------------------------------


def test_me_returns_verified_identity(auth_client: TestClient) -> None:
    response = auth_client.get(ME, headers=bearer(make_hs256_token()))

    assert response.status_code == 200
    body = response.json()
    assert body["id"] == USER_ID
    assert body["email"] == "ada@example.com"
    assert body["role"] == "authenticated"
    assert "user_metadata" not in body
    assert response.headers["cache-control"] == "no-store"


def test_me_ignores_frontend_supplied_identity(auth_client: TestClient) -> None:
    response = auth_client.get(
        f"{ME}?user_id=attacker&id=attacker",
        headers={
            **bearer(make_hs256_token()),
            "X-User-Id": "attacker",
            "X-Supabase-User-Id": "attacker",
        },
    )

    assert response.status_code == 200
    assert response.json()["id"] == USER_ID


def test_me_without_token_is_401(auth_client: TestClient) -> None:
    response = auth_client.get(ME)

    assert response.status_code == 401
    assert response.json()["error"]["code"] == "not_authenticated"
    assert response.headers["www-authenticate"] == "Bearer"
    assert response.json()["error"]["request_id"] == response.headers["x-request-id"]


@pytest.mark.parametrize("header", ["Bearer", "Bearer ", "Basic abc123", "abc.def.ghi", "Token x"])
def test_me_with_unusable_authorization_header_is_401(auth_client: TestClient, header: str) -> None:
    response = auth_client.get(ME, headers={"Authorization": header})

    assert response.status_code == 401
    assert response.json()["error"]["code"] == "not_authenticated"


@pytest.mark.parametrize("token", ["garbage", "a.b.c", "x" * 20_000])
def test_me_with_malformed_token_is_401(auth_client: TestClient, token: str) -> None:
    response = auth_client.get(ME, headers=bearer(token))

    assert response.status_code == 401
    assert response.json()["error"]["code"] == "invalid_token"
    assert 'error="invalid_token"' in response.headers["www-authenticate"]


def test_me_with_expired_token_is_401_token_expired(auth_client: TestClient) -> None:
    token = make_hs256_token(exp=int(time.time()) - 3600, iat=int(time.time()) - 7200)

    response = auth_client.get(ME, headers=bearer(token))

    assert response.status_code == 401
    assert response.json()["error"]["code"] == "token_expired"


@pytest.mark.parametrize(
    "overrides",
    [
        {"iss": "https://evil.supabase.co/auth/v1"},
        {"aud": "other"},
        {"role": "service_role"},
        {"sub": "not-a-uuid"},
        {"sub": None},
    ],
)
def test_me_with_bad_claims_is_401_with_identical_message(
    auth_client: TestClient, overrides: dict[str, Any]
) -> None:
    response = auth_client.get(ME, headers=bearer(make_hs256_token(**overrides)))

    assert response.status_code == 401
    assert response.json()["error"]["code"] == "invalid_token"
    assert response.json()["error"]["message"] == "Invalid authentication token."


def test_me_with_wrong_secret_is_401(auth_client: TestClient) -> None:
    response = auth_client.get(ME, headers=bearer(make_hs256_token(secret="y" * 40)))

    assert response.status_code == 401
    assert response.json()["error"]["code"] == "invalid_token"


def test_unconfigured_auth_fails_closed_with_503(client: TestClient) -> None:
    response = client.get(ME, headers=bearer(make_hs256_token()))

    assert response.status_code == 503
    assert response.json()["error"]["code"] == "auth_not_configured"


def test_unconfigured_auth_without_token_is_still_401(client: TestClient) -> None:
    assert client.get(ME).status_code == 401


def test_me_works_with_jwks_mode_and_asymmetric_token(auth_app: FastAPI) -> None:
    key = new_ec_key()

    class StaticKey:
        def get_key(self, token: str) -> Any:
            return key.public_key()

    auth_app.state.token_verifier = SupabaseJwtVerifier(
        JwtVerifierConfig(ISSUER, AUDIENCE, ASYMMETRIC_ALGORITHMS), StaticKey()
    )

    with TestClient(auth_app) as test_client:
        ok = test_client.get(ME, headers=bearer(make_token(key)))
        legacy = test_client.get(ME, headers=bearer(make_hs256_token()))

    assert ok.status_code == 200
    assert legacy.status_code == 401  # HS256 is not accepted in asymmetric mode


def test_unreachable_jwks_endpoint_is_503_not_401(auth_app: FastAPI) -> None:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    auth_app.state.token_verifier = SupabaseJwtVerifier(
        JwtVerifierConfig(ISSUER, AUDIENCE, ASYMMETRIC_ALGORITHMS),
        JwksKeyProvider(f"http://127.0.0.1:{port}/jwks.json", timeout=1.0),
    )

    with TestClient(auth_app) as test_client:
        response = test_client.get(ME, headers=bearer(make_token(new_ec_key())))

    assert response.status_code == 503
    assert response.json()["error"]["code"] == "auth_unavailable"


def test_tokens_are_never_logged(auth_client: TestClient, captured_logs: list[str]) -> None:
    good = make_hs256_token()
    bad = make_hs256_token(secret="z" * 40)

    auth_client.get(ME, headers=bearer(good))
    auth_client.get(ME, headers=bearer(bad))

    text = "\n".join(captured_logs)
    assert good not in text
    assert bad not in text


def test_openapi_documents_protected_route(auth_client: TestClient) -> None:
    schema = auth_client.get("/api/v1/openapi.json").json()

    operation = schema["paths"][ME]["get"]
    assert operation["security"]
    assert "401" in operation["responses"]


# --- optional remote session validation -----------------------------------------------------


def remote_check_app(make_settings: SettingsFactory) -> FastAPI:
    return create_app(
        make_settings(
            supabase_url=PROJECT_URL,
            supabase_jwt_mode="legacy_secret",
            supabase_jwt_secret=HS_SECRET,
            auth_verify_session_remote=True,
        )
    )


@pytest.mark.parametrize(
    ("upstream_status", "expected_status", "expected_code"),
    [
        (200, 200, None),
        (401, 401, "invalid_token"),
        (403, 401, "invalid_token"),
        (503, 503, "auth_unavailable"),
    ],
)
def test_remote_session_check(
    make_settings: SettingsFactory,
    upstream_status: int,
    expected_status: int,
    expected_code: str | None,
) -> None:
    app = remote_check_app(make_settings)
    recorder = Recorder(httpx.Response(upstream_status, json={"id": USER_ID}))
    install_supabase(app, recorder)
    token = make_hs256_token()

    with TestClient(app) as test_client:
        response = test_client.get(ME, headers=bearer(token))

    assert response.status_code == expected_status
    if expected_code:
        assert response.json()["error"]["code"] == expected_code
    assert recorder.requests[0].url.path == "/auth/v1/user"
    assert recorder.requests[0].headers["authorization"] == f"Bearer {token}"


def test_remote_check_without_client_fails_closed(make_settings: SettingsFactory) -> None:
    app = remote_check_app(make_settings)

    with TestClient(app) as test_client:
        response = test_client.get(ME, headers=bearer(make_hs256_token()))

    assert response.status_code == 503
    assert response.json()["error"]["code"] == "auth_not_configured"


# --- POST /auth/signup | /login | /refresh | /logout ---------------------------------------


def test_login_success_returns_session_without_caching(auth_app: FastAPI) -> None:
    recorder = Recorder(httpx.Response(200, json=SESSION_BODY))
    with TestClient(auth_app) as test_client:
        install_supabase(auth_app, recorder)
        response = test_client.post(
            "/api/v1/auth/login", json={"email": "Ada@Example.com", "password": PASSWORD}
        )

    assert response.status_code == 200
    body = response.json()
    assert body["access_token"] == SESSION_BODY["access_token"]
    assert body["user"]["id"] == USER_ID
    assert response.headers["cache-control"] == "no-store"
    assert recorder.requests[0].url.params["grant_type"] == "password"


@pytest.mark.parametrize(
    ("upstream", "status", "code"),
    [
        (
            httpx.Response(400, json={"error_code": "invalid_credentials", "msg": "x"}),
            401,
            "invalid_credentials",
        ),
        (
            httpx.Response(400, json={"error_code": "email_not_confirmed"}),
            403,
            "email_not_confirmed",
        ),
        (httpx.Response(429, json={"error_code": "over_request_rate_limit"}), 429, "rate_limited"),
        (httpx.Response(500), 503, "auth_unavailable"),
        (httpx.ConnectError("down"), 503, "auth_unavailable"),
    ],
)
def test_login_errors_are_mapped_safely(
    auth_app: FastAPI, upstream: httpx.Response | Exception, status: int, code: str
) -> None:
    with TestClient(auth_app) as test_client:
        install_supabase(auth_app, Recorder(upstream))
        response = test_client.post(
            "/api/v1/auth/login", json={"email": "ada@example.com", "password": PASSWORD}
        )

    assert response.status_code == status
    assert response.json()["error"]["code"] == code
    assert PASSWORD not in response.text


def test_login_validation_error_does_not_echo_password(auth_client: TestClient) -> None:
    response = auth_client.post(
        "/api/v1/auth/login", json={"email": "not-an-email", "password": PASSWORD}
    )

    assert response.status_code == 422
    assert PASSWORD not in response.text


def test_login_rejects_client_supplied_user_id(auth_client: TestClient) -> None:
    response = auth_client.post(
        "/api/v1/auth/login",
        json={"email": "ada@example.com", "password": PASSWORD, "user_id": USER_ID},
    )

    assert response.status_code == 422


def test_login_without_auth_api_configured_is_503(auth_client: TestClient) -> None:
    response = auth_client.post(
        "/api/v1/auth/login", json={"email": "ada@example.com", "password": PASSWORD}
    )

    assert response.status_code == 503
    assert response.json()["error"]["code"] == "auth_not_configured"


def test_signup_with_session(auth_app: FastAPI) -> None:
    recorder = Recorder(httpx.Response(200, json=SESSION_BODY))
    with TestClient(auth_app) as test_client:
        install_supabase(auth_app, recorder)
        response = test_client.post(
            "/api/v1/auth/signup", json={"email": "ada@example.com", "password": PASSWORD}
        )

    assert response.status_code == 201
    assert response.json()["email_confirmation_required"] is False
    assert response.json()["session"]["access_token"] == SESSION_BODY["access_token"]


def test_signup_requiring_confirmation_exposes_no_user_id(auth_app: FastAPI) -> None:
    recorder = Recorder(httpx.Response(200, json={"id": USER_ID, "email": "ada@example.com"}))
    with TestClient(auth_app) as test_client:
        install_supabase(auth_app, recorder)
        response = test_client.post(
            "/api/v1/auth/signup", json={"email": "ada@example.com", "password": PASSWORD}
        )

    assert response.status_code == 201
    assert response.json() == {"session": None, "email_confirmation_required": True}


@pytest.mark.parametrize(
    ("upstream", "status", "code"),
    [
        (
            httpx.Response(422, json={"error_code": "weak_password", "msg": "leaky"}),
            422,
            "weak_password",
        ),
        (httpx.Response(422, json={"error_code": "user_already_exists"}), 400, "signup_failed"),
        (httpx.Response(422, json={"error_code": "email_exists"}), 400, "signup_failed"),
        (httpx.Response(403, json={"error_code": "signup_disabled"}), 403, "signup_disabled"),
        (
            httpx.Response(429, json={"error_code": "over_email_send_rate_limit"}),
            429,
            "rate_limited",
        ),
        (httpx.Response(502), 503, "auth_unavailable"),
    ],
)
def test_signup_errors_are_mapped_without_leaking_account_existence(
    auth_app: FastAPI, upstream: httpx.Response, status: int, code: str
) -> None:
    with TestClient(auth_app) as test_client:
        install_supabase(auth_app, Recorder(upstream))
        response = test_client.post(
            "/api/v1/auth/signup", json={"email": "ada@example.com", "password": PASSWORD}
        )

    assert response.status_code == status
    assert response.json()["error"]["code"] == code
    assert "leaky" not in response.text


def test_signup_enforces_minimum_password_length(auth_client: TestClient) -> None:
    response = auth_client.post(
        "/api/v1/auth/signup", json={"email": "ada@example.com", "password": "short"}
    )

    assert response.status_code == 422


def test_refresh_success_and_failure(auth_app: FastAPI) -> None:
    with TestClient(auth_app) as test_client:
        install_supabase(auth_app, Recorder(httpx.Response(200, json=SESSION_BODY)))
        ok = test_client.post("/api/v1/auth/refresh", json={"refresh_token": "r" * 12})
        install_supabase(
            auth_app, Recorder(httpx.Response(400, json={"error_code": "refresh_token_not_found"}))
        )
        bad = test_client.post("/api/v1/auth/refresh", json={"refresh_token": "r" * 12})

    assert ok.status_code == 200
    assert bad.status_code == 401
    assert bad.json()["error"]["code"] == "invalid_token"


def test_logout_requires_a_valid_token(auth_client: TestClient) -> None:
    assert auth_client.post("/api/v1/auth/logout").status_code == 401
    assert auth_client.post("/api/v1/auth/logout", headers=bearer("garbage")).status_code == 401


def test_logout_revokes_session_upstream(auth_app: FastAPI) -> None:
    recorder = Recorder(httpx.Response(204))
    token = make_hs256_token()
    with TestClient(auth_app) as test_client:
        install_supabase(auth_app, recorder)
        response = test_client.post("/api/v1/auth/logout?scope=global", headers=bearer(token))

    assert response.status_code == 204
    request = recorder.requests[0]
    assert request.url.path == "/auth/v1/logout"
    assert request.url.params["scope"] == "global"
    assert request.headers["authorization"] == f"Bearer {token}"


def test_logout_defaults_to_local_scope(auth_app: FastAPI) -> None:
    recorder = Recorder(httpx.Response(204))
    with TestClient(auth_app) as test_client:
        install_supabase(auth_app, recorder)
        test_client.post("/api/v1/auth/logout", headers=bearer(make_hs256_token()))

    assert recorder.requests[0].url.params["scope"] == "local"


def test_logout_rejects_unknown_scope(auth_app: FastAPI) -> None:
    with TestClient(auth_app) as test_client:
        install_supabase(auth_app, Recorder(httpx.Response(204)))
        response = test_client.post(
            "/api/v1/auth/logout?scope=everything", headers=bearer(make_hs256_token())
        )

    assert response.status_code == 422


def test_logout_is_idempotent_when_session_already_gone(auth_app: FastAPI) -> None:
    with TestClient(auth_app) as test_client:
        install_supabase(
            auth_app, Recorder(httpx.Response(401, json={"error_code": "session_not_found"}))
        )
        response = test_client.post("/api/v1/auth/logout", headers=bearer(make_hs256_token()))

    assert response.status_code == 204


def test_logout_reports_503_when_supabase_is_down(auth_app: FastAPI) -> None:
    with TestClient(auth_app) as test_client:
        install_supabase(auth_app, Recorder(httpx.Response(503)))
        response = test_client.post("/api/v1/auth/logout", headers=bearer(make_hs256_token()))

    assert response.status_code == 503


def test_passwords_never_appear_in_logs(auth_app: FastAPI, captured_logs: list[str]) -> None:
    with TestClient(auth_app) as test_client:
        install_supabase(
            auth_app, Recorder(httpx.Response(400, json={"error_code": "invalid_credentials"}))
        )
        test_client.post(
            "/api/v1/auth/login", json={"email": "ada@example.com", "password": PASSWORD}
        )
        test_client.post("/api/v1/auth/login", json={"email": "bad", "password": PASSWORD})

    assert PASSWORD not in "\n".join(captured_logs)
