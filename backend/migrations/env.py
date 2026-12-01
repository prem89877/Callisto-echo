"""Alembic environment: async engine, configuration read from application settings."""

import asyncio
from logging.config import fileConfig

from alembic import context
from sqlalchemy import pool
from sqlalchemy.engine import Connection
from sqlalchemy.ext.asyncio import create_async_engine

from app.core.config import Settings, load_settings
from app.db import models  # noqa: F401  (registers every model on Base.metadata)
from app.db.base import Base
from app.db.engine import build_connect_args

config = context.config
if config.config_file_name is not None and config.attributes.get("configure_logger", True):
    fileConfig(config.config_file_name, disable_existing_loggers=False)

target_metadata = Base.metadata


def _load_settings() -> Settings:
    settings = load_settings()
    if settings.database_url is None:
        raise RuntimeError("DATABASE_URL is not set; cannot run migrations.")
    return settings


def run_migrations_offline() -> None:
    """Emit SQL without connecting (``alembic upgrade head --sql``)."""
    url = _load_settings().database_url_obj
    assert url is not None
    context.configure(
        url=url.render_as_string(hide_password=False),
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
        compare_type=True,
    )
    with context.begin_transaction():
        context.run_migrations()


def _run_migrations(connection: Connection) -> None:
    context.configure(connection=connection, target_metadata=target_metadata, compare_type=True)
    with context.begin_transaction():
        context.run_migrations()


async def run_migrations_online() -> None:
    settings = _load_settings()
    engine = create_async_engine(
        settings.database_url_obj,
        poolclass=pool.NullPool,
        connect_args=build_connect_args(settings),
    )
    try:
        async with engine.begin() as connection:
            await connection.run_sync(_run_migrations)
    finally:
        await engine.dispose()


if context.is_offline_mode():
    run_migrations_offline()
else:
    asyncio.run(run_migrations_online())
