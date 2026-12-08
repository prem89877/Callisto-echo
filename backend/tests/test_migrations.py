import io
import sqlite3
from contextlib import closing
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from alembic.script import ScriptDirectory

from app.core import config as config_module
from app.db import models  # noqa: F401
from app.db.base import Base

BACKEND_DIR = Path(__file__).resolve().parents[1]


def make_config(sql_output: io.StringIO | None = None) -> Config:
    cfg = Config(str(BACKEND_DIR / "alembic.ini"), output_buffer=sql_output)
    cfg.set_main_option("script_location", str(BACKEND_DIR / "migrations"))
    cfg.attributes["configure_logger"] = False  # keep pytest's logging untouched
    return cfg


@pytest.fixture
def migration_db(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Point Alembic at an isolated SQLite file and ignore any developer .env files."""
    db_path = tmp_path / "migrate.db"
    monkeypatch.setattr(config_module, "BASE_DIR", tmp_path)
    monkeypatch.setenv("APP_ENV", "test")
    monkeypatch.setenv("DATABASE_URL", f"sqlite+aiosqlite:///{db_path.as_posix()}")
    return db_path


def current_versions(db_path: Path) -> list[str]:
    with closing(sqlite3.connect(db_path)) as connection:
        rows = connection.execute("SELECT version_num FROM alembic_version").fetchall()
    return [row[0] for row in rows]


def test_upgrade_then_downgrade(migration_db: Path) -> None:
    command.upgrade(make_config(), "head")
    assert current_versions(migration_db) == ["0009"]

    command.downgrade(make_config(), "base")
    assert current_versions(migration_db) == []


def test_upgrade_is_idempotent(migration_db: Path) -> None:
    command.upgrade(make_config(), "head")
    command.upgrade(make_config(), "head")

    assert current_versions(migration_db) == ["0009"]


def test_migration_history_has_a_single_head() -> None:
    script = ScriptDirectory.from_config(make_config())

    assert script.get_heads() == ["0009"]


def test_offline_mode_emits_sql(migration_db: Path) -> None:
    buffer = io.StringIO()

    command.upgrade(make_config(buffer), "head", sql=True)

    assert "alembic_version" in buffer.getvalue()
    assert not migration_db.exists()  # offline mode must not connect


def test_missing_database_url_fails_clearly(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(config_module, "BASE_DIR", tmp_path)
    monkeypatch.setenv("APP_ENV", "test")

    with pytest.raises(RuntimeError, match="DATABASE_URL is not set"):
        command.upgrade(make_config(), "head")


def test_model_metadata_is_discoverable() -> None:
    assert Base.metadata.naming_convention["pk"] == "pk_%(table_name)s"
