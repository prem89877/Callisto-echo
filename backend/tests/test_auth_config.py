"""Supabase Auth settings validation."""

import pytest
from pydantic import ValidationError

from app.core.config import Settings
from tests.auth_helpers import HS_SECRET, ISSUER, PROJECT_URL
from tests.helpers import PROD_DB_URL, SettingsFactory


def test_auth_is_unconfigured_by_default() -> None:
    settings = Settings(_env_file=None)

    assert settings.supabase_url is None
    assert settings.auth_configured is False
    assert settings.auth_api_configured is False
    assert settings.jwt_issuer is None
    assert settings.supabase_jwt_audience == "authenticated"
    assert settings.supabase_jwt_mode == "jwks"
    assert settings.auth_verify_session_remote is False


def test_issuer_and_jwks_url_are_derived_from_project_url() -> None:
    settings = Settings(_env_file=None, supabase_url=PROJECT_URL + "/")

    assert settings.supabase_url == PROJECT_URL
    assert settings.jwt_issuer == ISSUER
    assert settings.jwks_url == f"{ISSUER}/.well-known/jwks.json"
    assert settings.auth_configured is True
    assert settings.auth_api_configured is False  # no anon key yet


def test_api_is_configured_with_anon_key() -> None:
    settings = Settings(_env_file=None, supabase_url=PROJECT_URL, supabase_anon_key="  anon  ")

    assert settings.auth_api_configured is True
    assert settings.supabase_anon_key is not None
    assert settings.supabase_anon_key.get_secret_value() == "anon"


def test_explicit_issuer_and_jwks_url_override_defaults() -> None:
    settings = Settings(
        _env_file=None,
        supabase_url=PROJECT_URL,
        supabase_jwt_issuer="https://auth.example.com/v1",
        supabase_jwks_url="https://auth.example.com/keys.json",
    )

    assert settings.jwt_issuer == "https://auth.example.com/v1"
    assert settings.jwks_url == "https://auth.example.com/keys.json"


def test_blank_values_are_treated_as_unset(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SUPABASE_URL", "  ")
    monkeypatch.setenv("SUPABASE_ANON_KEY", "")
    monkeypatch.setenv("SUPABASE_JWT_ISSUER", "")

    settings = Settings(_env_file=None)

    assert settings.supabase_url is None
    assert settings.supabase_anon_key is None
    assert settings.supabase_jwt_issuer is None


def test_reads_environment_variables(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SUPABASE_URL", PROJECT_URL)
    monkeypatch.setenv("SUPABASE_JWT_MODE", "legacy_secret")
    monkeypatch.setenv("SUPABASE_JWT_SECRET", HS_SECRET)
    monkeypatch.setenv("AUTH_JWT_LEEWAY_SECONDS", "5")
    monkeypatch.setenv("AUTH_VERIFY_SESSION_REMOTE", "true")

    settings = Settings(_env_file=None)

    assert settings.supabase_jwt_mode == "legacy_secret"
    assert settings.auth_configured is True
    assert settings.auth_jwt_leeway_seconds == 5
    assert settings.auth_verify_session_remote is True


def test_legacy_mode_requires_a_secret() -> None:
    with pytest.raises(ValidationError):
        Settings(_env_file=None, supabase_url=PROJECT_URL, supabase_jwt_mode="legacy_secret")


def test_legacy_mode_rejects_short_secret() -> None:
    with pytest.raises(ValidationError):
        Settings(
            _env_file=None,
            supabase_url=PROJECT_URL,
            supabase_jwt_mode="legacy_secret",
            supabase_jwt_secret="too-short",
        )


def test_invalid_mode_is_rejected() -> None:
    with pytest.raises(ValidationError):
        Settings(_env_file=None, supabase_jwt_mode="none")


@pytest.mark.parametrize(
    "url",
    ["*", "abc.supabase.co", "ftp://x.supabase.co", "https://x.supabase.co/auth/v1", "<project>"],
)
def test_invalid_supabase_urls_are_rejected(url: str) -> None:
    with pytest.raises(ValidationError):
        Settings(_env_file=None, supabase_url=url)


@pytest.mark.parametrize("url", ["file:///etc/passwd", "ftp://x/y", "not a url"])
def test_invalid_jwks_urls_are_rejected(url: str) -> None:
    with pytest.raises(ValidationError):
        Settings(_env_file=None, supabase_url=PROJECT_URL, supabase_jwks_url=url)


def test_secrets_are_masked_in_repr_and_validation_errors() -> None:
    settings = Settings(
        _env_file=None,
        supabase_url=PROJECT_URL,
        supabase_jwt_mode="legacy_secret",
        supabase_jwt_secret=HS_SECRET,
        supabase_anon_key="anon-key-value",
    )

    assert HS_SECRET not in repr(settings)
    assert "anon-key-value" not in repr(settings)
    with pytest.raises(ValidationError) as info:
        Settings(
            _env_file=None,
            supabase_url=PROJECT_URL,
            supabase_jwt_mode="legacy_secret",
            supabase_jwt_secret="short-secret-value",
        )
    assert "short-secret-value" not in str(info.value)


def test_production_requires_https_supabase_url(make_settings: SettingsFactory) -> None:
    with pytest.raises(ValidationError):
        make_settings(
            app_env="production",
            database_url=PROD_DB_URL,
            frontend_url="https://app.example.com",
            cors_origins=["https://app.example.com"],
            supabase_url="http://abc.supabase.co",
        )


def test_production_accepts_https_supabase_url(make_settings: SettingsFactory) -> None:
    settings = make_settings(
        app_env="production",
        database_url=PROD_DB_URL,
        frontend_url="https://app.example.com",
        cors_origins=["https://app.example.com"],
        supabase_url=PROJECT_URL,
    )

    assert settings.auth_configured is True


def test_local_http_supabase_url_is_allowed_outside_production() -> None:
    settings = Settings(_env_file=None, supabase_url="http://127.0.0.1:54321")

    assert settings.jwt_issuer == "http://127.0.0.1:54321/auth/v1"
