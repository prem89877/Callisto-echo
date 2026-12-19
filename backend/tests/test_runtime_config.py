from app.core.config import Settings


def test_runtime_defaults_are_container_friendly(make_settings) -> None:
    settings = make_settings()
    assert settings.host == "0.0.0.0"
    assert settings.port == 8000
    assert settings.log_level == "info"
    assert settings.cors_allow_credentials is False


def test_runtime_values_are_configurable(make_settings) -> None:
    settings = make_settings(host="127.0.0.1", port=9010, log_level="warning")
    assert settings.host == "127.0.0.1"
    assert settings.port == 9010
    assert settings.log_level == "warning"


def test_docs_default_by_environment() -> None:
    dev = Settings(_env_file=None, app_env="development")
    prod = Settings(
        _env_file=None,
        app_env="production",
        aisl_provenance_signing_key="p" * 40,
        database_url="postgresql+asyncpg://user:pass@db.example:5432/app?ssl=require",
        frontend_url="https://app.example.com",
        cors_origins=["https://app.example.com"],
    )
    assert dev.docs_enabled is True
    assert prod.docs_enabled is False


def test_docs_can_be_explicitly_enabled_in_production() -> None:
    settings = Settings(
        _env_file=None,
        app_env="production",
        aisl_provenance_signing_key="p" * 40,
        api_docs_enabled=True,
        database_url="postgresql+asyncpg://user:pass@db.example:5432/app?ssl=require",
        frontend_url="https://app.example.com",
        cors_origins=["https://app.example.com"],
    )
    assert settings.docs_enabled is True
