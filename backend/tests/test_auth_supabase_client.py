"""Supabase Auth REST client, exercised through httpx's MockTransport (no network)."""

import asyncio
import json
from collections.abc import Awaitable, Callable
from typing import Any, TypeVar

import httpx
import pytest

from app.auth.supabase_client import SupabaseAuthClient, SupabaseAuthError
from tests.auth_helpers import ISSUER

T = TypeVar("T")

SESSION_BODY: dict[str, Any] = {
    "access_token": "access-token-value",
    "refresh_token": "refresh-token-value",
    "token_type": "bearer",
    "expires_in": 3600,
    "expires_at": 1_900_000_000,
    "user": {"id": "7c9e6679-7425-40de-944b-e07fc1f90ae7", "email": "ada@example.com"},
}


class Recorder:
    def __init__(self, response: httpx.Response | Exception) -> None:
        self.response = response
        self.requests: list[httpx.Request] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        if isinstance(self.response, Exception):
            raise self.response
        return self.response


def run(recorder: Recorder, action: Callable[[SupabaseAuthClient], Awaitable[T]]) -> T:
    """Run ``action`` against a client whose transport is the recorder (one event loop)."""

    async def main() -> T:
        client = SupabaseAuthClient(ISSUER, "anon-key", transport=httpx.MockTransport(recorder))
        try:
            return await action(client)
        finally:
            await client.aclose()

    return asyncio.run(main())


def ok_session() -> Recorder:
    return Recorder(httpx.Response(200, json=SESSION_BODY))


def test_sign_in_sends_expected_request_and_parses_session() -> None:
    recorder = ok_session()

    session = run(recorder, lambda c: c.sign_in_with_password("ada@example.com", "pw-123456"))

    request = recorder.requests[0]
    assert request.method == "POST"
    assert request.url.path == "/auth/v1/token"
    assert request.url.params["grant_type"] == "password"
    assert request.headers["apikey"] == "anon-key"
    assert "authorization" not in request.headers
    assert json.loads(request.content) == {"email": "ada@example.com", "password": "pw-123456"}
    assert session.access_token == "access-token-value"
    assert session.user_id == "7c9e6679-7425-40de-944b-e07fc1f90ae7"


def test_session_repr_hides_tokens() -> None:
    session = run(ok_session(), lambda c: c.sign_in_with_password("a@example.com", "pw-123456"))

    assert "access-token-value" not in repr(session)
    assert "refresh-token-value" not in repr(session)


def test_sign_up_with_session_when_confirmation_disabled() -> None:
    outcome = run(ok_session(), lambda c: c.sign_up("ada@example.com", "pw-123456"))

    assert outcome.session is not None
    assert outcome.email_confirmation_required is False


def test_sign_up_requires_confirmation_when_no_session_returned() -> None:
    body = {"id": "7c9e6679-7425-40de-944b-e07fc1f90ae7", "email": "ada@example.com"}

    outcome = run(
        Recorder(httpx.Response(200, json=body)),
        lambda c: c.sign_up("ada@example.com", "pw-123456"),
    )

    assert outcome.session is None
    assert outcome.email_confirmation_required is True


def test_refresh_uses_refresh_token_grant() -> None:
    recorder = ok_session()

    run(recorder, lambda c: c.refresh_session("refresh-token-value"))

    request = recorder.requests[0]
    assert request.url.params["grant_type"] == "refresh_token"
    assert json.loads(request.content) == {"refresh_token": "refresh-token-value"}


def test_sign_out_sends_bearer_token_and_scope() -> None:
    recorder = Recorder(httpx.Response(204))

    run(recorder, lambda c: c.sign_out("the-access-token", "global"))

    request = recorder.requests[0]
    assert request.url.path == "/auth/v1/logout"
    assert request.url.params["scope"] == "global"
    assert request.headers["authorization"] == "Bearer the-access-token"


def test_error_carries_status_and_code_but_not_upstream_text() -> None:
    body = {"code": 400, "error_code": "invalid_credentials", "msg": "secret upstream text"}
    recorder = Recorder(httpx.Response(400, json=body))

    with pytest.raises(SupabaseAuthError) as info:
        run(recorder, lambda c: c.sign_in_with_password("ada@example.com", "pw-123456"))

    assert info.value.status_code == 400
    assert info.value.error_code == "invalid_credentials"
    assert "secret upstream text" not in str(info.value)
    assert info.value.is_unavailable is False


def test_network_failure_is_reported_as_unavailable() -> None:
    recorder = Recorder(httpx.ConnectError("boom with details"))

    with pytest.raises(SupabaseAuthError) as info:
        run(recorder, lambda c: c.sign_in_with_password("ada@example.com", "pw-123456"))

    assert info.value.is_unavailable is True
    assert "boom" not in str(info.value)


def test_server_error_is_reported_as_unavailable() -> None:
    recorder = Recorder(httpx.Response(502, text="bad gateway"))

    with pytest.raises(SupabaseAuthError) as info:
        run(recorder, lambda c: c.sign_in_with_password("ada@example.com", "pw-123456"))

    assert info.value.is_unavailable is True


@pytest.mark.parametrize("body", [{"unexpected": True}, [], "text", {"access_token": "x"}])
def test_unexpected_session_shape_is_an_error(body: Any) -> None:
    recorder = Recorder(httpx.Response(200, json=body))

    with pytest.raises(SupabaseAuthError) as info:
        run(recorder, lambda c: c.sign_in_with_password("ada@example.com", "pw-123456"))

    assert info.value.error_code == "bad_upstream_response"


def test_is_session_active_true_false_and_unavailable() -> None:
    active = run(
        Recorder(httpx.Response(200, json={"id": "x"})), lambda c: c.is_session_active("t")
    )
    revoked = run(
        Recorder(httpx.Response(401, json={"error_code": "session_not_found"})),
        lambda c: c.is_session_active("t"),
    )

    assert active is True
    assert revoked is False
    with pytest.raises(SupabaseAuthError):
        run(Recorder(httpx.Response(503)), lambda c: c.is_session_active("t"))


def test_get_session_user_returns_body_none_when_revoked_and_raises_when_unavailable() -> None:
    body = {"id": "x", "email_confirmed_at": "2026-12-01T00:00:00Z"}

    found = run(Recorder(httpx.Response(200, json=body)), lambda c: c.get_session_user("t"))
    gone = run(
        Recorder(httpx.Response(401, json={"error_code": "session_not_found"})),
        lambda c: c.get_session_user("t"),
    )

    assert found == body
    assert gone is None
    with pytest.raises(SupabaseAuthError):
        run(Recorder(httpx.Response(503)), lambda c: c.get_session_user("t"))


def test_redirects_are_not_followed() -> None:
    recorder = Recorder(httpx.Response(302, headers={"Location": "https://evil.example.com"}))

    with pytest.raises(SupabaseAuthError):
        run(recorder, lambda c: c.sign_in_with_password("ada@example.com", "pw-123456"))

    assert len(recorder.requests) == 1
