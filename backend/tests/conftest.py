import logging
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.core.config import Settings
from app.main import create_app
from tests.helpers import FRONTEND, SettingsFactory, add_test_routes

ENV_VARS = (
    "APP_NAME",
    "APP_ENV",
    "DEBUG",
    "HOST",
    "PORT",
    "LOG_LEVEL",
    "API_DOCS_ENABLED",
    "CORS_ALLOW_CREDENTIALS",
    "API_V1_PREFIX",
    "FRONTEND_URL",
    "CORS_ORIGINS",
    "DATABASE_URL",
    "DB_POOL_SIZE",
    "DB_MAX_OVERFLOW",
    "DB_POOL_TIMEOUT",
    "DB_CONNECT_TIMEOUT",
    "DB_ECHO",
    "SUPABASE_URL",
    "SUPABASE_ANON_KEY",
    "SUPABASE_JWT_MODE",
    "SUPABASE_JWT_SECRET",
    "SUPABASE_JWT_ISSUER",
    "SUPABASE_JWT_AUDIENCE",
    "SUPABASE_JWKS_URL",
    "SUPABASE_JWKS_CACHE_SECONDS",
    "SUPABASE_HTTP_TIMEOUT",
    "AUTH_JWT_LEEWAY_SECONDS",
    "AUTH_VERIFY_SESSION_REMOTE",
)


@pytest.fixture(autouse=True)
def clean_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep the developer's shell environment out of the tests."""
    for name in ENV_VARS:
        monkeypatch.delenv(name, raising=False)


@pytest.fixture
def sqlite_url(tmp_path: Path) -> str:
    """Isolated throw-away SQLite file database (tests only, APP_ENV=test)."""
    return f"sqlite+aiosqlite:///{(tmp_path / 'test.db').as_posix()}"


LOGGER_NAMES = ("db", "errors", "request", "lifecycle", "auth", "auth.supabase")


class _ListHandler(logging.Handler):
    def __init__(self) -> None:
        super().__init__(level=logging.DEBUG)
        self.lines: list[str] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.lines.append(self.format(record))  # includes any traceback text


@pytest.fixture
def captured_logs() -> Iterator[list[str]]:
    """Every record (with tracebacks) from the "callisto" loggers, as text."""
    handler = _ListHandler()
    parent = logging.getLogger("callisto")
    previous_level = parent.level
    parent.setLevel(logging.DEBUG)
    # Attached to children: create_app() re-runs dictConfig, which strips the parent's handlers.
    children = [logging.getLogger(f"callisto.{name}") for name in LOGGER_NAMES]
    for child in children:
        child.addHandler(handler)
    try:
        yield handler.lines
    finally:
        for child in children:
            child.removeHandler(handler)
        parent.setLevel(previous_level)


@pytest.fixture
def make_settings() -> SettingsFactory:
    def factory(**overrides: Any) -> Settings:
        values: dict[str, Any] = {
            "app_env": "test",
            "debug": False,
            "frontend_url": FRONTEND,
            "cors_origins": [FRONTEND],
        }
        values.update(overrides)
        return Settings(_env_file=None, **values)

    return factory


@pytest.fixture
def app(make_settings: SettingsFactory) -> FastAPI:
    application = create_app(make_settings())
    add_test_routes(application)
    return application


@pytest.fixture
def client(app: FastAPI) -> Iterator[TestClient]:
    with TestClient(app) as test_client:
        yield test_client
