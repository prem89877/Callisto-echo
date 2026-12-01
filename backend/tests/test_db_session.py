from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import exc as sa_exc
from sqlalchemy import text

from app.api.deps import DbSessionDep
from app.main import create_app
from tests.helpers import PROD_DB_URL, SettingsFactory, add_test_routes


def add_db_routes(app: FastAPI) -> None:
    @app.get("/_test/db/ok")
    async def db_ok(session: DbSessionDep) -> dict[str, int]:
        value = (await session.execute(text("SELECT 1"))).scalar_one()
        return {"value": value}

    @app.get("/_test/db/fail")
    async def db_fail(session: DbSessionDep) -> None:
        await session.execute(text("SELECT 1"))
        raise RuntimeError("route failed after using the session")

    @app.get("/_test/db/create-table")
    async def create_table(session: DbSessionDep) -> dict[str, bool]:
        await session.execute(text("CREATE TABLE IF NOT EXISTS probe (x INTEGER)"))
        await session.commit()
        return {"ok": True}

    @app.get("/_test/db/insert-no-commit")
    async def insert_without_commit(session: DbSessionDep) -> dict[str, bool]:
        await session.execute(text("INSERT INTO probe (x) VALUES (1)"))
        return {"ok": True}

    @app.get("/_test/db/count")
    async def count(session: DbSessionDep) -> dict[str, int]:
        value = (await session.execute(text("SELECT COUNT(*) FROM probe"))).scalar_one()
        return {"count": value}

    @app.get("/_test/db/operational-error")
    async def operational_error() -> None:
        raise sa_exc.OperationalError("SELECT secret_column FROM users", {"p": 1}, Exception("x"))

    @app.get("/_test/db/other-error")
    async def other_error() -> None:
        raise sa_exc.SQLAlchemyError("SELECT secret_column FROM users")

    @app.get("/_test/db/pool-timeout")
    async def pool_timeout() -> None:
        raise sa_exc.TimeoutError("QueuePool limit of size 5 overflow 10 reached")


def build_db_app(make_settings: SettingsFactory, sqlite_url: str) -> FastAPI:
    app = create_app(make_settings(database_url=sqlite_url))
    add_test_routes(app)
    add_db_routes(app)
    return app


def test_session_dependency_executes_queries(
    make_settings: SettingsFactory, sqlite_url: str
) -> None:
    with TestClient(build_db_app(make_settings, sqlite_url)) as client:
        response = client.get("/_test/db/ok")

    assert response.status_code == 200
    assert response.json() == {"value": 1}


def test_connection_is_released_after_success(
    make_settings: SettingsFactory, sqlite_url: str
) -> None:
    app = build_db_app(make_settings, sqlite_url)
    with TestClient(app) as client:
        engine = app.state.db_engine
        client.get("/_test/db/ok")

        assert engine.pool.checkedout() == 0
        assert engine.pool.checkedin() >= 1


def test_connection_is_released_after_route_failure(
    make_settings: SettingsFactory, sqlite_url: str
) -> None:
    app = build_db_app(make_settings, sqlite_url)
    with TestClient(app) as client:
        engine = app.state.db_engine
        response = client.get("/_test/db/fail")

        assert response.status_code == 500
        assert engine.pool.checkedout() == 0


def test_session_does_not_autocommit(make_settings: SettingsFactory, sqlite_url: str) -> None:
    with TestClient(build_db_app(make_settings, sqlite_url)) as client:
        client.get("/_test/db/create-table")
        client.get("/_test/db/insert-no-commit")

        assert client.get("/_test/db/count").json() == {"count": 0}


def test_engine_is_disposed_on_shutdown(make_settings: SettingsFactory, sqlite_url: str) -> None:
    app = build_db_app(make_settings, sqlite_url)
    with TestClient(app) as client:
        engine = app.state.db_engine
        client.get("/_test/db/ok")
        assert engine.pool.checkedin() >= 1

    assert engine.pool.checkedin() == 0
    assert app.state.db_engine is None
    assert app.state.db_session_factory is None


def test_session_dependency_without_database_returns_503(app: FastAPI) -> None:
    add_db_routes(app)  # the app fixture has no DATABASE_URL

    with TestClient(app) as unconfigured:
        response = unconfigured.get("/_test/db/ok")

    assert response.status_code == 503
    assert response.json()["error"]["code"] == "database_not_configured"


def test_operational_error_maps_to_safe_503(
    make_settings: SettingsFactory, sqlite_url: str
) -> None:
    with TestClient(build_db_app(make_settings, sqlite_url)) as client:
        response = client.get("/_test/db/operational-error")

    assert response.status_code == 503
    assert response.json()["error"]["code"] == "database_unavailable"
    assert "secret_column" not in response.text
    assert "SELECT" not in response.text


def test_pool_timeout_maps_to_503(make_settings: SettingsFactory, sqlite_url: str) -> None:
    with TestClient(build_db_app(make_settings, sqlite_url)) as client:
        response = client.get("/_test/db/pool-timeout")

    assert response.status_code == 503
    assert "QueuePool" not in response.text


def test_other_database_errors_map_to_safe_500(
    make_settings: SettingsFactory, sqlite_url: str
) -> None:
    with TestClient(build_db_app(make_settings, sqlite_url)) as client:
        response = client.get("/_test/db/other-error")

    assert response.status_code == 500
    assert response.json()["error"]["code"] == "database_error"
    assert "secret_column" not in response.text


def test_production_does_not_log_sql(
    make_settings: SettingsFactory, captured_logs: list[str]
) -> None:
    app = create_app(
        make_settings(
            app_env="production",
            database_url=PROD_DB_URL,
            frontend_url="https://app.example.com",
            cors_origins=["https://app.example.com"],
        )
    )
    add_db_routes(app)

    with TestClient(app) as client:
        response = client.get("/_test/db/other-error")

    assert response.status_code == 500
    assert any("Database error (SQLAlchemyError)" in line for line in captured_logs)
    assert "secret_column" not in "\n".join(captured_logs)
