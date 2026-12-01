"""Async SQLAlchemy engine construction."""

import uuid
from typing import Any, Final

from sqlalchemy.engine import URL
from sqlalchemy.ext.asyncio import AsyncEngine, create_async_engine

from app.core.config import Settings

# Supabase's Supavisor transaction-mode pooler listens on this port. It cannot keep
# server-side prepared statements, which asyncpg uses by default.
SUPABASE_TRANSACTION_POOLER_PORT: Final = 6543
POOL_RECYCLE_SECONDS: Final = 1800


def _is_postgres(url: URL) -> bool:
    return url.get_backend_name() == "postgresql"


def _is_in_memory_sqlite(url: URL) -> bool:
    return url.get_backend_name() == "sqlite" and url.database in (None, "", ":memory:")


def build_connect_args(settings: Settings) -> dict[str, Any]:
    """Driver-level connection arguments derived from settings."""
    args: dict[str, Any] = {"timeout": settings.db_connect_timeout}
    url = settings.database_url_obj
    if url is not None and _is_postgres(url) and url.port == SUPABASE_TRANSACTION_POOLER_PORT:
        args.update(
            statement_cache_size=0,
            prepared_statement_cache_size=0,
            prepared_statement_name_func=lambda: f"__asyncpg_{uuid.uuid4()}__",
        )
    return args


def create_engine(settings: Settings) -> AsyncEngine:
    """Create the async engine. Does not open a connection (connections are lazy)."""
    url = settings.database_url_obj
    if url is None:
        raise RuntimeError("DATABASE_URL is not configured.")

    options: dict[str, Any] = {
        "echo": settings.db_echo,
        # Hide bound parameters in error messages in production.
        "hide_parameters": settings.is_production,
        "pool_pre_ping": True,
        "pool_recycle": POOL_RECYCLE_SECONDS,
        "connect_args": build_connect_args(settings),
    }
    if not _is_in_memory_sqlite(url):
        options.update(
            pool_size=settings.db_pool_size,
            max_overflow=settings.db_max_overflow,
            pool_timeout=settings.db_pool_timeout,
        )
    return create_async_engine(url, **options)
