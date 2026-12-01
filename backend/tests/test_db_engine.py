import asyncio

from app.db.engine import build_connect_args, create_engine
from app.db.session import create_session_factory
from tests.helpers import PROD_DB_URL, UNREACHABLE_DB_URL, SettingsFactory

PG_DIRECT = "postgresql+asyncpg://u:p@db.example.com:5432/postgres"
PG_TRANSACTION_POOLER = "postgresql+asyncpg://u:p@pooler.example.com:6543/postgres"


def test_connect_args_for_direct_or_session_connection(make_settings: SettingsFactory) -> None:
    args = build_connect_args(make_settings(database_url=PG_DIRECT, db_connect_timeout=4))

    assert args == {"timeout": 4}


def test_transaction_pooler_disables_prepared_statements(make_settings: SettingsFactory) -> None:
    args = build_connect_args(make_settings(database_url=PG_TRANSACTION_POOLER))

    assert args["statement_cache_size"] == 0
    assert args["prepared_statement_cache_size"] == 0
    assert args["prepared_statement_name_func"]() != args["prepared_statement_name_func"]()


def test_engine_uses_configured_pool(make_settings: SettingsFactory, sqlite_url: str) -> None:
    engine = create_engine(
        make_settings(
            database_url=sqlite_url, db_pool_size=3, db_max_overflow=4, db_pool_timeout=7
        )
    )
    try:
        assert engine.pool.size() == 3  # type: ignore[attr-defined]
        assert engine.pool.timeout() == 7  # type: ignore[attr-defined]
        assert engine.echo is False
    finally:
        asyncio.run(engine.dispose())


def test_creating_a_postgres_engine_does_not_connect(make_settings: SettingsFactory) -> None:
    engine = create_engine(make_settings(database_url=UNREACHABLE_DB_URL))

    asyncio.run(engine.dispose())  # would raise if a connection had been required


def test_production_engine_hides_parameters(make_settings: SettingsFactory) -> None:
    engine = create_engine(
        make_settings(
            app_env="production",
            database_url=PROD_DB_URL,
            frontend_url="https://app.example.com",
            cors_origins=["https://app.example.com"],
        )
    )
    try:
        assert engine.sync_engine.hide_parameters is True
    finally:
        asyncio.run(engine.dispose())


def test_session_factory_does_not_expire_on_commit(
    make_settings: SettingsFactory, sqlite_url: str
) -> None:
    engine = create_engine(make_settings(database_url=sqlite_url))
    try:
        factory = create_session_factory(engine)
        assert factory.kw["expire_on_commit"] is False
    finally:
        asyncio.run(engine.dispose())
