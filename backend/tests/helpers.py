from collections.abc import Callable
from typing import Any

from fastapi import FastAPI

from app.core.config import Settings
from app.core.exceptions import AppError

FRONTEND = "http://localhost:3000"
PROD_DB_URL = "postgresql+asyncpg://user:pw@db.example.com:5432/postgres?ssl=require"
# Nothing listens on port 1: connections are refused immediately.
UNREACHABLE_DB_URL = "postgresql+asyncpg://dbuser:s3cr3t-pass@127.0.0.1:1/postgres"
SECRET = "s3cr3t-pass"

SettingsFactory = Callable[..., Settings]


def add_test_routes(app: FastAPI) -> None:
    """Routes that exist only in tests, to exercise the error handlers."""

    @app.get("/_test/app-error")
    async def app_error() -> None:
        raise AppError("Nope.", status_code=409, code="conflict")

    @app.get("/_test/validate")
    async def validate(count: int) -> dict[str, int]:
        return {"count": count}

    @app.get("/_test/boom")
    async def boom() -> None:
        raise RuntimeError("super-secret-token-123")


async def allow_permit(request: dict[str, Any]) -> bool:
    """Test-only AASF permit that always allows (bridge tests that exercise transport)."""
    return True
