import asyncio
from typing import Any, Self

from app.db.engine import create_engine
from app.db.health import DatabaseCheckResult, check_database
from tests.helpers import SECRET, UNREACHABLE_DB_URL, SettingsFactory


def run_check(make_settings: SettingsFactory, url: str, timeout: float = 5) -> DatabaseCheckResult:
    async def run() -> DatabaseCheckResult:
        engine = create_engine(make_settings(database_url=url))
        try:
            return await check_database(engine, timeout)
        finally:
            await engine.dispose()

    return asyncio.run(run())


def test_reachable_database_is_ok(make_settings: SettingsFactory, sqlite_url: str) -> None:
    result = run_check(make_settings, sqlite_url)

    assert result.status == "ok"
    assert result.latency_ms is not None
    assert result.reason is None


def test_missing_engine_is_not_configured() -> None:
    result = asyncio.run(check_database(None, 1))

    assert result.status == "not_configured"


def test_unreachable_postgres_is_reported_unavailable(
    make_settings: SettingsFactory, captured_logs: list[str]
) -> None:
    result = run_check(make_settings, UNREACHABLE_DB_URL)

    assert result.status == "unavailable"
    assert result.reason == "connection_failed"
    assert any("Database check failed" in line for line in captured_logs)
    assert SECRET not in "\n".join(captured_logs)


def test_unopenable_database_is_not_reported_ok(make_settings: SettingsFactory) -> None:
    result = run_check(make_settings, "sqlite+aiosqlite:////nonexistent-dir-xyz/db.sqlite")

    assert result.status == "unavailable"


def test_hanging_connection_times_out() -> None:
    class HangingEngine:
        def connect(self) -> Self:
            return self

        async def __aenter__(self) -> None:
            await asyncio.sleep(10)

        async def __aexit__(self, *exc_info: Any) -> None:
            return None

    result = asyncio.run(check_database(HangingEngine(), 0.05))  # type: ignore[arg-type]

    assert result.status == "unavailable"
    assert result.reason == "timeout"
