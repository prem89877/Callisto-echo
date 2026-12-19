import logging
import logging.config
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.core.config import Settings
from app.main import create_app
from tests.helpers import FRONTEND, SettingsFactory, add_test_routes
from tests.p2_prompt6_evidence import (  # noqa: F401  (registers Prompt 6 evidence hooks)
    pytest_configure,
    pytest_runtest_makereport,
)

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
    "SENSITIVE_VERIFICATION_HMAC_KEY",
    "AISL_PROVENANCE_SIGNING_KEY",
    "AISL_PROVENANCE_SIGNING_KEY_PREVIOUS",
    "RAZORPAY_WEBHOOK_SECRET",
    "AASF_DECISION_TIMEOUT_SECONDS",
    "AISL_INSPECTION_TIMEOUT_SECONDS",
    "UMCS_CHECKPOINT_TIMEOUT_SECONDS",
    "CIMS_MODEL_TIMEOUT_SECONDS",
    "SWIRE_PAGE_TIMEOUT_SECONDS",
    "NEIA_PAGE_TIMEOUT_SECONDS",
    "SOURCE_VERIFICATION_TIMEOUT_SECONDS",
    "BBPS_CALL_TIMEOUT_SECONDS",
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


LOGGER_NAMES = ("db", "errors", "request", "lifecycle", "auth", "auth.supabase", "audit")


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
    children = [logging.getLogger(f"callisto.{name}") for name in LOGGER_NAMES]

    def attach() -> None:
        for child in children:
            if handler not in child.handlers:
                child.addHandler(handler)

    attach()
    # create_app() re-runs dictConfig, which clears handlers on child loggers of every
    # configured logger (Python 3.12+). Re-attach right after each dictConfig call.
    original_dict_config = logging.config.dictConfig

    def dict_config_then_attach(config: dict) -> None:  # type: ignore[type-arg]
        original_dict_config(config)
        parent.setLevel(logging.DEBUG)
        attach()

    logging.config.dictConfig = dict_config_then_attach  # type: ignore[assignment]
    try:
        yield handler.lines
    finally:
        logging.config.dictConfig = original_dict_config  # type: ignore[assignment]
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
        if values["app_env"] == "production":
            # Production requires the AISL provenance key; tests opt out with an explicit None.
            values.setdefault("aisl_provenance_signing_key", "p" * 40)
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
