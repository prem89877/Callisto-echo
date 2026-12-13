"""Forbidden browser-secret fields, service-role key detection, privileged allow-list."""

import base64
import json

import pytest

from app.security.forbidden_fields import (
    find_forbidden_keys,
    is_forbidden_key,
    strip_forbidden_keys,
)
from app.security.privileged import (
    ALLOWED_PRIVILEGED_OPERATIONS,
    PrivilegedOperationNotAllowedError,
    require_privileged_operation,
)
from app.security.secrets_guard import looks_like_service_role_key


def _jwt(role: str) -> str:
    def part(data: dict[str, str]) -> str:
        return base64.urlsafe_b64encode(json.dumps(data).encode()).rstrip(b"=").decode()

    return f"{part({'alg': 'HS256'})}.{part({'role': role})}.sig"


@pytest.mark.parametrize(
    "key",
    [
        "cookies",
        "Cookie",
        "localStorage",
        "local-storage",
        "session_storage",
        "password",
        "otp",
        "refreshToken",
        "storage_state",
        "user_data_dir",
        "card_number",
        "cvv",
    ],
)
def test_forbidden_keys_detected(key: str) -> None:
    assert is_forbidden_key(key)


@pytest.mark.parametrize("key", ["label", "site_domain", "device_id", "status"])
def test_normal_keys_allowed(key: str) -> None:
    assert not is_forbidden_key(key)


def test_find_and_strip_nested() -> None:
    payload = {"label": "x", "meta": {"cookies": [1], "ok": 1}, "items": [{"password": "p"}]}
    assert sorted(find_forbidden_keys(payload)) == ["items[0].password", "meta.cookies"]
    assert strip_forbidden_keys(payload) == {"label": "x", "meta": {"ok": 1}, "items": [{}]}


def test_service_role_jwt_detected() -> None:
    assert looks_like_service_role_key(_jwt("service_role"))


def test_secret_prefix_detected() -> None:
    assert looks_like_service_role_key("sb_secret_abcdef")


def test_anon_key_not_flagged() -> None:
    assert not looks_like_service_role_key(_jwt("anon"))
    assert not looks_like_service_role_key("sb_publishable_abcdef")
    assert not looks_like_service_role_key("not-a-jwt")


def test_privileged_allow_list_is_empty_and_denies() -> None:
    assert ALLOWED_PRIVILEGED_OPERATIONS == frozenset()
    with pytest.raises(PrivilegedOperationNotAllowedError):
        require_privileged_operation("read_all_users")
