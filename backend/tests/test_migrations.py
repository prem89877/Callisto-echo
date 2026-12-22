import io
import re
import sqlite3
import uuid
from contextlib import closing
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from alembic.script import ScriptDirectory

from app.core import config as config_module
from app.db import models  # noqa: F401
from app.db.base import Base
from app.db.models.user_data import MemoryRecord
from app.umcs.models import (
    ActiveEmbeddingSpace,
    EmbeddingMigration,
    EmbeddingMigrationItem,
    MemoryEmbedding,
)

BACKEND_DIR = Path(__file__).resolve().parents[1]


def make_config(sql_output: io.StringIO | None = None) -> Config:
    cfg = Config(str(BACKEND_DIR / "alembic.ini"), output_buffer=sql_output)
    cfg.set_main_option("script_location", str(BACKEND_DIR / "migrations"))
    cfg.attributes["configure_logger"] = False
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
    assert current_versions(migration_db) == ["0033"]

    command.downgrade(make_config(), "base")
    assert current_versions(migration_db) == []

    command.upgrade(make_config(), "head")
    assert current_versions(migration_db) == ["0033"]


def test_upgrade_is_idempotent(migration_db: Path) -> None:
    command.upgrade(make_config(), "head")
    command.upgrade(make_config(), "head")

    assert current_versions(migration_db) == ["0033"]


def test_migration_history_has_a_single_head() -> None:
    script = ScriptDirectory.from_config(make_config())

    assert script.get_heads() == ["0033"]


def test_offline_mode_emits_postgresql_sql_without_connecting(
    migration_db: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # UMCS uses PostgreSQL-only pgvector and Supabase RLS features. Generate the
    # production-dialect migration scripts without connecting to any database.
    monkeypatch.setenv("DATABASE_URL", "postgresql+asyncpg://offline:offline@localhost/offline")
    upgrade_buf = io.StringIO()
    command.upgrade(make_config(upgrade_buf), "head", sql=True)

    generated = upgrade_buf.getvalue()
    assert "alembic_version" in generated
    assert "umcs_memory_embeddings" in generated
    assert "vector(1536)" in generated
    assert "IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'anon')" in generated
    assert "SET search_path = pg_catalog" in generated
    assert "app.umcs_internal_write" in generated
    assert "CREATE EXTENSION IF NOT EXISTS pgcrypto" not in generated
    # Prompt 6 lifecycle columns/indexes are part of the production-dialect scripts.
    assert "retention_class" in generated
    assert "last_relevant_use_at" in generated
    assert "ck_memory_records_retention_class_valid" in generated
    assert "ix_memory_records_owner_retention" in generated
    assert "ix_umcs_context_expiry_owner" in generated

    # Verify 0018:0019 upgrade SQL reuses Prompt 1 columns without forbidden duplicates.
    upgrade_0019_buf = io.StringIO()
    command.upgrade(make_config(upgrade_0019_buf), "0018:0019", sql=True)
    sql_0019 = upgrade_0019_buf.getvalue()
    assert "memory_id" in sql_0019
    assert "assessed_version" in sql_0019
    assert "resulting_memory_id" in sql_0019
    assert "uq_umcs_memory_conflicts_one_open" in sql_0019
    assert "user_clarification_status" in sql_0019
    for forbidden_col in (
        "sensitivity_classification",
        "source_trust",
        "content_hash",
        "memory_version",
    ):
        # Whole-word match: names such as ix_memory_records_content_hash_owner or
        # umcs_memory_versions are fine; only a column with exactly this name is forbidden.
        assert not re.search(rf"\b{forbidden_col}\b", sql_0019)

    # Verify 0019:0018 downgrade maps OUTDATED -> ARCHIVED and restores id.
    downgrade_0019_buf = io.StringIO()
    command.downgrade(make_config(downgrade_0019_buf), "0019:0018", sql=True)
    downgrade_0019_sql = downgrade_0019_buf.getvalue()
    assert "SET status='ARCHIVED' WHERE status='OUTDATED'" in downgrade_0019_sql
    assert "memory_id" in downgrade_0019_sql

    # Verify 0018:0017 downgrade retains safe drop ordering before DROP FUNCTION umcs_uuidv7().
    downgrade_buf = io.StringIO()
    command.downgrade(make_config(downgrade_buf), "0018:0017", sql=True)
    downgrade_sql = downgrade_buf.getvalue()

    drop_policy_pos = downgrade_sql.index("DROP POLICY IF EXISTS memory_records_umcs_tenant_scope")
    drop_default_pos = downgrade_sql.index(
        "ALTER TABLE memory_records ALTER COLUMN id DROP DEFAULT"
    )
    drop_tenant_col_pos = downgrade_sql.index("DROP COLUMN tenant_id")
    drop_vault_table_pos = downgrade_sql.index("DROP TABLE umcs_sensitive_vault_records")
    drop_func_pos = downgrade_sql.index("DROP FUNCTION IF EXISTS public.umcs_uuidv7()")

    assert drop_policy_pos < drop_tenant_col_pos
    assert drop_default_pos < drop_func_pos
    assert drop_tenant_col_pos < drop_vault_table_pos
    assert drop_vault_table_pos < drop_func_pos
    assert not migration_db.exists()


def test_missing_database_url_fails_clearly(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(config_module, "BASE_DIR", tmp_path)
    monkeypatch.setenv("APP_ENV", "test")

    with pytest.raises(RuntimeError, match="DATABASE_URL is not set"):
        command.upgrade(make_config(), "head")


def test_model_metadata_is_discoverable() -> None:
    assert Base.metadata.naming_convention["pk"] == "pk_%(table_name)s"


def test_offline_0020_postgresql_upgrade_and_downgrade_sql(
    migration_db: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """0020 offline PostgreSQL SQL: finalized origin vocabulary + source_trust, no duplicates."""
    monkeypatch.setenv("DATABASE_URL", "postgresql+asyncpg://offline:offline@localhost/offline")
    up_buf = io.StringIO()
    command.upgrade(make_config(up_buf), "0019:0020", sql=True)
    up = up_buf.getvalue()

    # source_trust: exactly one new column, NOT NULL DEFAULT 'UNVERIFIED', CHECKed.
    assert up.count("ADD COLUMN") == 1
    assert "ADD COLUMN source_trust VARCHAR(16)" in up
    assert "DEFAULT 'UNVERIFIED'" in up and "NOT NULL" in up
    assert "source_trust_valid" in up
    assert "source_trust IN ('VERIFIED','UNVERIFIED','BLOCKED')" in up

    # Legacy values are mapped BEFORE the finalized CHECK is created, for both tables.
    for legacy, final in (
        ("user_input", "USER"),
        ("conversation", "USER"),
        ("document", "WEB"),
        ("external_reference", "WEB"),
        ("system_import", "SYSTEM"),
    ):
        assert f"WHEN '{legacy}' THEN '{final}'" in up
    assert up.count("origin_type IN ('USER','WEB','EMAIL','SYSTEM')") == 2
    assert "UPDATE memory_records SET origin_type" in up
    assert "UPDATE umcs_memory_conflicts SET origin_type" in up
    assert "SET DEFAULT 'USER'" in up
    assert up.index("UPDATE memory_records SET origin_type") < up.index(
        "origin_type IN ('USER','WEB','EMAIL','SYSTEM')"
    )
    assert re.search(r"version_num\s*=\s*'0020'", up)

    # No forbidden duplicate physical columns (content_hash stays an ORM synonym).
    for forbidden in (
        "content_hash",
        "sensitivity_classification",
        "memory_version",
        "ADD COLUMN trust_status",
        "ADD COLUMN origin_type",
    ):
        assert forbidden not in up

    down_buf = io.StringIO()
    command.downgrade(make_config(down_buf), "0020:0019", sql=True)
    down = down_buf.getvalue()
    assert "DROP COLUMN source_trust" in down
    assert "source_trust_valid" in down
    assert "WHEN 'USER' THEN 'user_input'" in down
    assert "WHEN 'USER' THEN 'conversation'" in down
    assert "WHEN 'EMAIL' THEN 'external_reference'" in down
    assert "origin_type IN ('user_input','conversation','document'" in down
    assert "SET DEFAULT 'user_input'" in down
    assert re.search(r"version_num\s*=\s*'0019'", down)
    # Downgrade must not reference columns that do not exist at 0019.
    assert "content_hash" not in down


def test_offline_0022_postgresql_upgrade_and_downgrade_sql(
    migration_db: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """0022 offline PostgreSQL SQL uses physical column names, RLS markers, HNSW and safe downgrade."""  # noqa: E501
    monkeypatch.setenv("DATABASE_URL", "postgresql+asyncpg://offline:offline@localhost/offline")
    up_buf = io.StringIO()
    command.upgrade(make_config(up_buf), "0021:0022", sql=True)
    up = up_buf.getvalue()

    assert "CREATE EXTENSION IF NOT EXISTS vector" in up
    assert "ADD COLUMN embedding_status VARCHAR(16)" in up
    assert "ck_memory_records_embedding_status_valid" in up
    assert "CREATE TABLE umcs_embedding_migrations" in up
    assert "CREATE TABLE umcs_embedding_migration_items" in up
    assert "CREATE TABLE umcs_active_embedding_spaces" in up
    # The 0018 HNSW index is reused: 0022 must not create a duplicate vector index.
    assert "USING hnsw" not in up
    assert "ix_umcs_embeddings_vector_hnsw" not in up
    assert "ALTER COLUMN id SET DEFAULT public.umcs_uuidv7()" in up
    assert "SET embedding_ref = NULL" in up
    assert "uq_umcs_embedding_memory_model_version" in up
    assert "fk_umcs_embedding_memory_version" in up
    assert "source_version_number" in up
    assert "m.content_sha256" in up
    assert "SELECT content_hash" not in up
    assert "ADD COLUMN memory_version" not in up
    assert "IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'anon')" in up
    assert "app.umcs_internal_write" in up
    assert re.search(r"version_num\s*=\s*'0022'", up)

    down_buf = io.StringIO()
    command.downgrade(make_config(down_buf), "0022:0021", sql=True)
    down = down_buf.getvalue()
    assert "ix_umcs_embeddings_vector_hnsw" not in down
    assert "uq_umcs_embedding_model_version" in down
    assert "DROP TABLE umcs_active_embedding_spaces" in down
    assert "DROP TABLE umcs_embedding_migration_items" in down
    assert "DROP TABLE umcs_embedding_migrations" in down
    assert "DROP COLUMN embedding_status" in down
    assert re.search(r"version_num\s*=\s*'0021'", down)


def _insert_row(connection: sqlite3.Connection, table: str, values: dict[str, object]) -> None:
    """Insert a row filling every NOT NULL column without a default (schema-agnostic)."""
    row: dict[str, object] = dict(values)
    for _cid, name, ctype, notnull, default, pk in connection.execute(
        f"PRAGMA table_info({table})"
    ).fetchall():
        if name in row or default is not None or not (notnull or pk):
            continue
        kind = (ctype or "").upper()
        if "CHAR(32)" in kind or "UUID" in kind:
            row[name] = uuid.uuid4().hex
        elif "INT" in kind:
            row[name] = 1
        elif "BOOL" in kind:
            row[name] = 0
        elif "DATE" in kind or "TIME" in kind:
            row[name] = "2026-01-01 00:00:00.000000"
        elif "JSON" in kind:
            row[name] = "{}"
        else:
            row[name] = "x"
    names = ", ".join(row)
    marks = ", ".join("?" for _ in row)
    connection.execute(f"INSERT INTO {table} ({names}) VALUES ({marks})", list(row.values()))


def test_0020_maps_legacy_origin_values_and_round_trips(migration_db: Path) -> None:
    pytest.importorskip("aiosqlite")
    command.upgrade(make_config(), "0019")
    owner = uuid.uuid4().hex
    legacy = ("user_input", "conversation", "document", "external_reference", "system_import")
    with closing(sqlite3.connect(migration_db)) as connection:
        for index, origin in enumerate(legacy):
            _insert_row(
                connection,
                "memory_records",
                {
                    "user_id": owner,
                    "tenant_id": "tenant-x",
                    "kind": "FACT",
                    "content": f"legacy-{index}",
                    "status": "ACTIVE",
                    "origin_type": origin,
                },
            )
        connection.commit()

    command.upgrade(make_config(), "0020")
    expected_up = {
        "legacy-0": "USER",
        "legacy-1": "USER",
        "legacy-2": "WEB",
        "legacy-3": "WEB",
        "legacy-4": "SYSTEM",
    }
    with closing(sqlite3.connect(migration_db)) as connection:
        rows = connection.execute(
            "SELECT content, origin_type, source_trust FROM memory_records"
        ).fetchall()
        assert {content: origin for content, origin, _ in rows} == expected_up
        assert {trust for _, _, trust in rows} == {"UNVERIFIED"}
        # The finalized CHECK now rejects legacy vocabulary and unknown source_trust.
        with pytest.raises(sqlite3.IntegrityError):
            _insert_row(
                connection,
                "memory_records",
                {
                    "user_id": owner,
                    "tenant_id": "tenant-x",
                    "kind": "FACT",
                    "content": "bad-origin",
                    "status": "ACTIVE",
                    "origin_type": "user_input",
                },
            )
        connection.rollback()
        with pytest.raises(sqlite3.IntegrityError):
            _insert_row(
                connection,
                "memory_records",
                {
                    "user_id": owner,
                    "tenant_id": "tenant-x",
                    "kind": "FACT",
                    "content": "bad-trust",
                    "status": "ACTIVE",
                    "origin_type": "USER",
                    "source_trust": "TRUSTED",
                },
            )
        connection.rollback()

    command.downgrade(make_config(), "0019")
    with closing(sqlite3.connect(migration_db)) as connection:
        columns = {row[1] for row in connection.execute("PRAGMA table_info(memory_records)")}
        assert "source_trust" not in columns and "content_hash" not in columns
        origins = dict(connection.execute("SELECT content, origin_type FROM memory_records"))
        assert origins["legacy-0"] == "user_input"
        assert origins["legacy-2"] == "external_reference"
        assert origins["legacy-4"] == "system_import"
    assert current_versions(migration_db) == ["0019"]

    command.upgrade(make_config(), "head")
    assert current_versions(migration_db) == ["0033"]


def test_0022_legacy_backfill_round_trip_and_orm_parity(migration_db: Path) -> None:
    pytest.importorskip("aiosqlite")
    command.upgrade(make_config(), "0021")
    owner = uuid.uuid4().hex
    m_ready = uuid.uuid4().hex
    m_stale = uuid.uuid4().hex
    m_deleted = uuid.uuid4().hex
    emb_ready = uuid.uuid4().hex
    emb_stale = uuid.uuid4().hex
    emb_orphan = uuid.uuid4().hex
    emb_deleted = uuid.uuid4().hex

    with closing(sqlite3.connect(migration_db)) as connection:
        _insert_row(
            connection,
            "memory_records",
            {
                "memory_id": m_ready,
                "user_id": owner,
                "tenant_id": owner,
                "kind": "FACT",
                "content": "active ready",
                "content_sha256": "a" * 64,
                "version_number": 1,
                "status": "ACTIVE",
                "embedding_ref": emb_ready,
                "embedding_model": "m1",
                "embedding_version": "v1",
                "embedding_dimension": 1536,
            },
        )
        _insert_row(
            connection,
            "umcs_memory_versions",
            {
                "memory_id": m_ready,
                "user_id": owner,
                "tenant_id": owner,
                "version_number": 1,
                "content": "active ready",
            },
        )
        _insert_row(
            connection,
            "umcs_memory_embeddings",
            {
                "id": emb_ready,
                "memory_id": m_ready,
                "user_id": owner,
                "tenant_id": owner,
                "embedding_model": "m1",
                "embedding_version": "v1",
                "dimensions": 1536,
                "source_version_number": 1,
                "embedding": "[0.1]",
            },
        )
        _insert_row(
            connection,
            "memory_records",
            {
                "memory_id": m_stale,
                "user_id": owner,
                "tenant_id": owner,
                "kind": "FACT",
                "content": "updated v2",
                "content_sha256": "b" * 64,
                "version_number": 2,
                "status": "ACTIVE",
            },
        )
        _insert_row(
            connection,
            "umcs_memory_versions",
            {
                "memory_id": m_stale,
                "user_id": owner,
                "tenant_id": owner,
                "version_number": 1,
                "content": "old v1",
            },
        )
        _insert_row(
            connection,
            "umcs_memory_embeddings",
            {
                "id": emb_stale,
                "memory_id": m_stale,
                "user_id": owner,
                "tenant_id": owner,
                "embedding_model": "m1",
                "embedding_version": "v1",
                "dimensions": 1536,
                "source_version_number": 1,
                "embedding": "[0.2]",
            },
        )
        _insert_row(
            connection,
            "umcs_memory_embeddings",
            {
                "id": emb_orphan,
                "memory_id": m_stale,
                "user_id": owner,
                "tenant_id": owner,
                "embedding_model": "m1",
                "embedding_version": "v-orphan",
                "dimensions": 1536,
                "source_version_number": 99,
                "embedding": "[0.3]",
            },
        )
        _insert_row(
            connection,
            "memory_records",
            {
                "memory_id": m_deleted,
                "user_id": owner,
                "tenant_id": owner,
                "kind": "FACT",
                "content": "[deleted]",
                "content_sha256": None,
                "version_number": 1,
                "status": "DELETED",
            },
        )
        _insert_row(
            connection,
            "umcs_memory_versions",
            {
                "memory_id": m_deleted,
                "user_id": owner,
                "tenant_id": owner,
                "version_number": 1,
                "content": "[deleted]",
            },
        )
        _insert_row(
            connection,
            "umcs_memory_embeddings",
            {
                "id": emb_deleted,
                "memory_id": m_deleted,
                "user_id": owner,
                "tenant_id": owner,
                "embedding_model": "m1",
                "embedding_version": "v1",
                "dimensions": 1536,
                "source_version_number": 1,
                "embedding": "[0.4]",
            },
        )
        connection.commit()

    command.upgrade(make_config(), "0022")
    with closing(sqlite3.connect(migration_db)) as connection:
        emb_rows = {
            row[0]: row[1:]
            for row in connection.execute(
                "SELECT id, status, embedding_dimension, content_sha256 FROM umcs_memory_embeddings"
            ).fetchall()
        }
        assert set(emb_rows) == {emb_ready, emb_stale}
        assert emb_rows[emb_ready] == ("READY", 1536, "a" * 64)
        assert emb_rows[emb_stale][0] == "STALE"
        assert emb_rows[emb_stale][1] == 1536

        statuses = dict(
            connection.execute("SELECT memory_id, embedding_status FROM memory_records").fetchall()
        )
        assert statuses[m_ready] == "READY"
        assert statuses[m_stale] == "PENDING"
        assert statuses[m_deleted] == "PENDING"

        emb_cols = {
            row[1] for row in connection.execute("PRAGMA table_info(umcs_memory_embeddings)")
        }
        assert {
            "source_version_number",
            "embedding_dimension",
            "status",
            "content_sha256",
            "migration_id",
            "embedded_at",
        } <= emb_cols
        assert "memory_version" not in emb_cols
        assert "memory_version" in MemoryEmbedding.__mapper__.synonyms
        assert "embedding_status" in MemoryRecord.__table__.c
        for tbl in (
            EmbeddingMigration.__tablename__,
            EmbeddingMigrationItem.__tablename__,
            ActiveEmbeddingSpace.__tablename__,
        ):
            assert (
                connection.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' AND name=?", (tbl,)
                ).fetchone()
                is not None
            )

    command.downgrade(make_config(), "0021")
    assert current_versions(migration_db) == ["0021"]
    command.upgrade(make_config(), "0022")
    assert current_versions(migration_db) == ["0022"]


def test_0023_prompt6_retention_backfill_and_round_trip(migration_db: Path) -> None:
    """0023 classifies pre-existing expiring rows TEMPORARY, keeps others LONG_TERM, and reverses."""  # noqa: E501
    command.upgrade(make_config(), "0022")
    owner = uuid.uuid4().hex
    keep, expiring = uuid.uuid4().hex, uuid.uuid4().hex
    with closing(sqlite3.connect(migration_db)) as connection:
        for memory_id, until in ((keep, None), (expiring, "2026-01-01 00:00:00")):
            _insert_row(
                connection,
                "memory_records",
                {
                    "memory_id": memory_id,
                    "user_id": owner,
                    "tenant_id": owner,
                    "kind": "FACT",
                    "content": f"row-{memory_id[:6]}",
                    "content_sha256": memory_id + memory_id[:32],
                    "version_number": 1,
                    "status": "ACTIVE",
                    "retention_until": until,
                },
            )
        connection.commit()

    command.upgrade(make_config(), "0023")
    with closing(sqlite3.connect(migration_db)) as connection:
        classes = dict(
            connection.execute("SELECT memory_id, retention_class FROM memory_records").fetchall()
        )
        assert classes[keep] == "LONG_TERM"
        assert classes[expiring] == "TEMPORARY"
        ctx_cols = {
            row[1] for row in connection.execute("PRAGMA table_info(umcs_conversation_context)")
        }
        assert {"last_relevant_use_at", "source_ref"} <= ctx_cols
        index_names = {row[1] for row in connection.execute("PRAGMA index_list(memory_records)")}
        assert "ix_memory_records_owner_retention" in index_names
    assert current_versions(migration_db) == ["0023"]

    command.downgrade(make_config(), "0022")
    with closing(sqlite3.connect(migration_db)) as connection:
        cols = {row[1] for row in connection.execute("PRAGMA table_info(memory_records)")}
        ctx_cols = {
            row[1] for row in connection.execute("PRAGMA table_info(umcs_conversation_context)")
        }
        assert "retention_class" not in cols
        assert not ({"last_relevant_use_at", "source_ref"} & ctx_cols)
    assert current_versions(migration_db) == ["0022"]

    command.upgrade(make_config(), "head")
    assert current_versions(migration_db) == ["0033"]


def test_0024_retrieval_indexes(migration_db: Path) -> None:
    command.upgrade(make_config(), "0023")
    command.upgrade(make_config(), "0024")
    with closing(sqlite3.connect(migration_db)) as connection:
        index_names = {row[1] for row in connection.execute("PRAGMA index_list(memory_records)")}
        assert "ix_memory_records_owner_status_kind" in index_names
        assert "ix_memory_records_owner_category" in index_names
        assert "ix_memory_records_owner_origin" in index_names
        assert "ix_memory_records_content_exact" not in index_names
    command.downgrade(make_config(), "0023")
    with closing(sqlite3.connect(migration_db)) as connection:
        index_names = {row[1] for row in connection.execute("PRAGMA index_list(memory_records)")}
        assert "ix_memory_records_owner_status_kind" not in index_names


def _insert_review(connection: sqlite3.Connection, **overrides: object) -> None:
    row: dict[str, object] = {
        "id": uuid.uuid4().hex,
        "provider_ref": "cims:shop",
        "origin": "https://shop.test",
        "automation": "allowed",
        "route": "browser",
        "allowed_operations": "[]",
        "restricted_operations": "[]",
        "required_authentication": "[]",
        "human_steps": "[]",
        "limitations": "[]",
        "review_status": "pending",
    }
    row.update(overrides)
    columns = ", ".join(row)
    marks = ", ".join("?" for _ in row)
    connection.execute(
        f"INSERT INTO cims_capability_reviews ({columns}) VALUES ({marks})", list(row.values())
    )


def test_0025_capability_reviews_table_is_empty_and_enforces_review_rules(
    migration_db: Path,
) -> None:
    command.upgrade(make_config(), "0025")
    with closing(sqlite3.connect(migration_db)) as connection:
        count = connection.execute("SELECT COUNT(*) FROM cims_capability_reviews").fetchone()[0]
        assert count == 0  # no seed record, no default trusted provider
        # A reviewed record without reviewer and time is rejected by the database.
        with pytest.raises(sqlite3.IntegrityError):
            _insert_review(connection, review_status="reviewed")
        _insert_review(
            connection,
            review_status="reviewed",
            reviewed_at="2026-12-15 00:00:00",
            reviewed_by=uuid.uuid4().hex,
        )
        # Only one reviewed record per origin ...
        with pytest.raises(sqlite3.IntegrityError):
            _insert_review(
                connection,
                review_status="reviewed",
                reviewed_at="2026-12-15 00:00:00",
                reviewed_by=uuid.uuid4().hex,
            )
        # ... but pending / expired records for the same origin are fine.
        _insert_review(connection, review_status="pending")
        _insert_review(connection, review_status="expired")
        with pytest.raises(sqlite3.IntegrityError):
            _insert_review(connection, review_status="trusted")
        with pytest.raises(sqlite3.IntegrityError):
            _insert_review(connection, automation="maybe")
    command.downgrade(make_config(), "0024")
    with closing(sqlite3.connect(migration_db)) as connection:
        tables = {row[0] for row in connection.execute("SELECT name FROM sqlite_master")}
    assert "cims_capability_reviews" not in tables


def _insert_audit(connection: sqlite3.Connection, outcome: str) -> None:
    connection.execute(
        "INSERT INTO audit_logs (id, user_id, action, resource_type, outcome, details) "
        "VALUES (?, ?, 'a', 'r', ?, '{}')",
        (uuid.uuid4().hex, uuid.uuid4().hex, outcome),
    )


def test_0026_audit_outcome_pending_keeps_old_rows_and_other_values(migration_db: Path) -> None:
    command.upgrade(make_config(), "0025")
    with closing(sqlite3.connect(migration_db)) as connection:
        with pytest.raises(sqlite3.IntegrityError):
            _insert_audit(connection, "pending")  # not allowed before 0026
        _insert_audit(connection, "success")
        _insert_audit(connection, "denied")
        connection.commit()

    command.upgrade(make_config(), "0026")
    with closing(sqlite3.connect(migration_db)) as connection:
        for outcome in ("success", "denied", "error", "pending"):
            _insert_audit(connection, outcome)
        with pytest.raises(sqlite3.IntegrityError):
            _insert_audit(connection, "approved")
        connection.commit()
        kept = connection.execute(
            "SELECT COUNT(*) FROM audit_logs WHERE outcome IN ('success', 'denied')"
        ).fetchone()[0]
        assert kept == 4  # the two historical rows plus the two inserted above

    # Audit history is never rewritten: downgrade refuses while 'pending' rows exist.
    with pytest.raises(RuntimeError, match="pending"):
        command.downgrade(make_config(), "0025")
    with closing(sqlite3.connect(migration_db)) as connection:
        connection.execute("DELETE FROM audit_logs WHERE outcome = 'pending'")
        connection.commit()
    command.downgrade(make_config(), "0025")
    with closing(sqlite3.connect(migration_db)) as connection:
        with pytest.raises(sqlite3.IntegrityError):
            _insert_audit(connection, "pending")


def test_0027_idempotency_claims_upgrade_and_downgrade(migration_db: Path) -> None:
    command.upgrade(make_config(), "0027")
    insert = (
        "INSERT INTO umcs_idempotency_claims (user_id, idempotency_key, action_fingerprint) "
        "VALUES (?, ?, ?)"
    )
    with closing(sqlite3.connect(migration_db)) as connection:
        owner = uuid.uuid4().hex
        connection.execute(insert, (owner, "k", "a" * 64))
        with pytest.raises(sqlite3.IntegrityError):
            connection.execute(insert, (owner, "k", "b" * 64))
        connection.execute(insert, (uuid.uuid4().hex, "k", "a" * 64))
    command.downgrade(make_config(), "0026")
    with closing(sqlite3.connect(migration_db)) as connection:
        tables = {row[0] for row in connection.execute("SELECT name FROM sqlite_master")}
    assert "umcs_idempotency_claims" not in tables


def test_offline_0027_postgresql_sql_has_rls_and_insert_select_only(
    migration_db: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("DATABASE_URL", "postgresql+asyncpg://offline:offline@localhost/offline")
    buffer = io.StringIO()
    command.upgrade(make_config(buffer), "0026:0027", sql=True)
    sql = buffer.getvalue()
    assert "FORCE ROW LEVEL SECURITY" in sql
    assert "GRANT SELECT, INSERT ON TABLE umcs_idempotency_claims TO authenticated" in sql
    assert "FOR UPDATE" not in sql and "FOR DELETE" not in sql
