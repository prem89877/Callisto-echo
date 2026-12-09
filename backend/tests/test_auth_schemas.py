"""Request schema tests (pydantic only)."""

import pytest
from pydantic import ValidationError

from app.schemas.auth import LoginRequest, RefreshRequest, SignUpRequest


def test_signup_normalises_email() -> None:
    request = SignUpRequest(email="  Ada@Example.COM ",
                            password="correct horse")  # type: ignore[arg-type]

    assert request.email == "ada@example.com"
    assert request.password.get_secret_value() == "correct horse"


def test_password_is_masked_in_repr() -> None:
    request = SignUpRequest(email="a@example.com",
                            password="super-secret-pw")  # type: ignore[arg-type]

    assert "super-secret-pw" not in repr(request)
    assert "super-secret-pw" not in request.model_dump_json()


@pytest.mark.parametrize("email", ["", "plain", "a@b", "a b@c.com", "@x.com", "a@@x.com"])
def test_invalid_emails_are_rejected(email: str) -> None:
    with pytest.raises(ValidationError):
        SignUpRequest(email=email, password="long-enough-pw")  # type: ignore[arg-type]


@pytest.mark.parametrize("password", ["short", "", "x" * 73, "é" * 40])
def test_invalid_passwords_are_rejected(password: str) -> None:
    with pytest.raises(ValidationError):
        SignUpRequest(email="a@example.com", password=password)  # type: ignore[arg-type]


def test_unknown_fields_such_as_user_id_are_rejected() -> None:
    with pytest.raises(ValidationError):
        SignUpRequest.model_validate(
            {"email": "a@example.com", "password": "long-enough-pw", "user_id": "x"}
        )
    with pytest.raises(ValidationError):
        LoginRequest.model_validate({"email": "a@example.com", "password": "x", "id": "x"})


def test_login_accepts_any_non_empty_password() -> None:
    assert LoginRequest(email="a@example.com",
                        password="x").password.get_secret_value() == "x"  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        LoginRequest(email="a@example.com", password="")  # type: ignore[arg-type]


def test_refresh_token_is_masked() -> None:
    request = RefreshRequest(refresh_token="refresh-secret-value")  # type: ignore[arg-type]

    assert "refresh-secret-value" not in repr(request)
