from pathlib import Path

import pytest
from pydantic import ValidationError

from app.core import config as config_module
from app.core.config import Settings, load_settings
from tests.helpers import PROD_DB_URL, SettingsFactory


def test_defaults() -> None:
    settings = Settings(_env_file=None)

    assert settings.app_name == "CALLISTO ECHO"
    assert settings.app_env == "development"
    assert settings.debug is False
    assert settings.api_v1_prefix == "/api/v1"
    assert settings.frontend_url == "http://localhost:3000"
    assert "http://localhost:3000" in settings.cors_origins


def test_reads_environment_variables(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("APP_NAME", "Echo Test")
    monkeypatch.setenv("APP_ENV", "TEST")
    monkeypatch.setenv("DEBUG", "true")
    monkeypatch.setenv("API_V1_PREFIX", "/api/v1")
    monkeypatch.setenv("FRONTEND_URL", "http://localhost:4000/")

    settings = Settings(_env_file=None)

    assert settings.app_name == "Echo Test"
    assert settings.app_env == "test"
    assert settings.debug is True
    assert settings.frontend_url == "http://localhost:4000"


def test_cors_origins_comma_separated(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CORS_ORIGINS", " http://a.test:3000/ ,http://b.test, http://a.test:3000")

    settings = Settings(_env_file=None)

    assert settings.cors_origins == ["http://a.test:3000", "http://b.test"]


def test_cors_origins_json(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CORS_ORIGINS", '["http://a.test", "https://b.test"]')

    assert Settings(_env_file=None).cors_origins == ["http://a.test", "https://b.test"]


def test_allowed_origins_include_frontend_url_once() -> None:
    settings = Settings(
        _env_file=None,
        frontend_url="http://localhost:3000",
        cors_origins=["http://localhost:3000", "http://other.test"],
    )

    assert settings.allowed_origins == ["http://localhost:3000", "http://other.test"]


@pytest.mark.parametrize(
    "origin",
    ["*", "https://*.example.com", "localhost:3000", "http://x.test/path", "ftp://x.test"],
)
def test_invalid_origins_are_rejected(origin: str) -> None:
    with pytest.raises(ValidationError):
        Settings(_env_file=None, cors_origins=[origin])


def test_wildcard_frontend_url_is_rejected() -> None:
    with pytest.raises(ValidationError):
        Settings(_env_file=None, frontend_url="*")


@pytest.mark.parametrize("prefix", ["api/v1", "/api/v1/", "/", "", "/api v1"])
def test_invalid_prefix_is_rejected(prefix: str) -> None:
    with pytest.raises(ValidationError):
        Settings(_env_file=None, api_v1_prefix=prefix)


def test_invalid_environment_is_rejected() -> None:
    with pytest.raises(ValidationError):
        Settings(_env_file=None, app_env="staging-ish")


def test_production_rejects_debug(make_settings: SettingsFactory) -> None:
    with pytest.raises(ValidationError):
        make_settings(
            app_env="production",
            debug=True,
            database_url=PROD_DB_URL,
            frontend_url="https://app.example.com",
            cors_origins=["https://app.example.com"],
        )


def test_production_requires_https_origins(make_settings: SettingsFactory) -> None:
    with pytest.raises(ValidationError):
        make_settings(app_env="production", database_url=PROD_DB_URL)  # http origins


def test_production_accepts_https_origins(make_settings: SettingsFactory) -> None:
    settings = make_settings(
        app_env="production",
        database_url=PROD_DB_URL,
        frontend_url="https://app.example.com",
        cors_origins=["https://app.example.com"],
    )

    assert settings.is_production
    assert settings.docs_url is None


def test_env_specific_file_overrides_base_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / ".env").write_text("APP_NAME=Base\nDEBUG=false\n")
    (tmp_path / ".env.development").write_text("APP_NAME=Overlay\nDEBUG=true\n")
    monkeypatch.setattr(config_module, "BASE_DIR", tmp_path)
    monkeypatch.setenv("APP_ENV", "development")

    settings = load_settings()

    assert settings.app_name == "Overlay"
    assert settings.debug is True


def test_process_environment_beats_env_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / ".env").write_text("APP_NAME=FromFile\n")
    monkeypatch.setattr(config_module, "BASE_DIR", tmp_path)
    monkeypatch.setenv("APP_NAME", "FromProcess")

    assert load_settings().app_name == "FromProcess"
