import pytest
from pydantic import ValidationError

from app.core.config import Settings
from tests.helpers import PROD_DB_URL, SECRET, SettingsFactory

PG = "postgresql+asyncpg://user:pw@db.example.com:5432/postgres"


def make_production(make_settings: SettingsFactory, **overrides: object) -> Settings:
    values: dict[str, object] = {
        "app_env": "production",
        "database_url": PROD_DB_URL,
        "frontend_url": "https://app.example.com",
        "cors_origins": ["https://app.example.com"],
    }
    values.update(overrides)
    return make_settings(**values)


def test_database_is_optional_outside_production() -> None:
    settings = Settings(_env_file=None)

    assert settings.database_url is None
    assert settings.database_configured is False
    assert settings.database_url_safe is None


def test_empty_database_url_means_unset(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DATABASE_URL", "")

    assert Settings(_env_file=None).database_url is None


@pytest.mark.parametrize("scheme", ["postgres", "postgresql", "postgresql+asyncpg"])
def test_postgres_schemes_are_normalised_to_asyncpg(scheme: str) -> None:
    settings = Settings(_env_file=None, database_url=f"{scheme}://u:p@h.example.com/db")

    assert settings.database_url_obj is not None
    assert settings.database_url_obj.drivername == "postgresql+asyncpg"


def test_libpq_sslmode_is_translated_to_asyncpg_ssl() -> None:
    settings = Settings(_env_file=None, database_url=f"{PG}?sslmode=require")

    assert settings.database_url_obj is not None
    assert dict(settings.database_url_obj.query) == {"ssl": "require"}


def test_special_characters_in_password_round_trip() -> None:
    settings = Settings(_env_file=None, database_url="postgresql+asyncpg://u:p%40ss@h:5432/db")

    assert settings.database_url_obj is not None
    assert settings.database_url_obj.password == "p@ss"


@pytest.mark.parametrize(
    "url",
    [
        "mysql+aiomysql://u:p@h/db",
        "postgresql+psycopg2://u:p@h/db",
        "not a url",
        "postgresql+asyncpg:///db",
        "postgresql+asyncpg://postgres.<project-ref>:<password>@h.example.com:5432/postgres",
    ],
)
def test_invalid_database_urls_are_rejected(url: str) -> None:
    with pytest.raises(ValidationError):
        Settings(_env_file=None, database_url=url)


def test_sqlite_is_only_allowed_in_test_env() -> None:
    with pytest.raises(ValidationError):
        Settings(_env_file=None, app_env="development", database_url="sqlite+aiosqlite:///x.db")

    settings = Settings(_env_file=None, app_env="test", database_url="sqlite+aiosqlite:///x.db")
    assert settings.database_configured


def test_password_is_masked_in_repr_and_safe_url() -> None:
    settings = Settings(_env_file=None, database_url=f"postgresql+asyncpg://u:{SECRET}@h/db")

    assert SECRET not in repr(settings)
    assert SECRET not in str(settings)
    assert settings.database_url_safe is not None
    assert SECRET not in settings.database_url_safe


def test_validation_errors_do_not_echo_the_url() -> None:
    with pytest.raises(ValidationError) as excinfo:
        Settings(_env_file=None, database_url=f"mysql://u:{SECRET}@h/db")

    assert SECRET not in str(excinfo.value)


def test_database_env_vars_are_read(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DATABASE_URL", PG)
    monkeypatch.setenv("DB_POOL_SIZE", "3")
    monkeypatch.setenv("DB_MAX_OVERFLOW", "4")
    monkeypatch.setenv("DB_POOL_TIMEOUT", "7.5")
    monkeypatch.setenv("DB_CONNECT_TIMEOUT", "2")
    monkeypatch.setenv("DB_ECHO", "true")

    settings = Settings(_env_file=None)

    assert settings.database_configured
    assert (settings.db_pool_size, settings.db_max_overflow) == (3, 4)
    assert settings.db_pool_timeout == 7.5
    assert settings.db_connect_timeout == 2
    assert settings.db_echo is True


def test_pool_defaults() -> None:
    settings = Settings(_env_file=None)

    assert (settings.db_pool_size, settings.db_max_overflow) == (5, 10)
    assert settings.db_echo is False


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("db_pool_size", 0),
        ("db_pool_size", 51),
        ("db_max_overflow", -1),
        ("db_pool_timeout", 0),
        ("db_connect_timeout", 0),
    ],
)
def test_out_of_range_pool_settings_are_rejected(name: str, value: int) -> None:
    with pytest.raises(ValidationError):
        Settings(_env_file=None, **{name: value})


def test_production_requires_database_url(make_settings: SettingsFactory) -> None:
    with pytest.raises(ValidationError):
        make_production(make_settings, database_url=None)


@pytest.mark.parametrize("query", ["", "?ssl=disable", "?ssl=prefer"])
def test_production_requires_secure_ssl(make_settings: SettingsFactory, query: str) -> None:
    with pytest.raises(ValidationError):
        make_production(make_settings, database_url=PG + query)


def test_production_accepts_strict_ssl(make_settings: SettingsFactory) -> None:
    settings = make_production(make_settings, database_url=PG + "?ssl=verify-full")

    assert settings.is_production


def test_production_rejects_db_echo(make_settings: SettingsFactory) -> None:
    with pytest.raises(ValidationError):
        make_production(make_settings, db_echo=True)


def test_production_rejects_sqlite(make_settings: SettingsFactory) -> None:
    with pytest.raises(ValidationError):
        make_production(make_settings, database_url="sqlite+aiosqlite:///x.db")
