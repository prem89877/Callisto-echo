"""Migration 0002: schema matches the ORM models; PostgreSQL SQL contains the RLS policies."""

import io
import sqlite3
from contextlib import closing
from pathlib import Path

import pytest
from alembic import command

from app.db import models  # noqa: F401
from app.db.base import Base
from app.db.models.user_data import USER_OWNED_TABLES
from tests.helpers import PROD_DB_URL
from tests.test_migrations import make_config, migration_db  # noqa: F401  (fixture)

AASF_TABLES = {
    "aasf_human_approvals",
    "aasf_authorization_grants",
    "aasf_action_intents",
    "aasf_approval_records",
    "aasf_standing_approvals",
    "action_intent_ledger",
}
SECURITY_TABLES = {
    "email_otp_challenges",
    "sensitive_verifications",
    "high_value_threshold_policies",
    "data_classification_records",
}
PROMPT8_TABLES = {
    "aasf_notification_intents",
    "aasf_notification_delivery_feedback",
    "security_consents",
    "administrative_access_events",
    "aasf_notification_type_registry",
    "security_audit_events",
}
# Service-role only (RLS closes it to signed-in users; webhook_events is backend-only), so these
# are not user-owned tables.
NEIA_TABLES = {"cims_capability_reviews", "webhook_events"}


# Global CIMS registry and its audit (0033), service-role only.
CIMS_TABLES = {
    "cims_providers",
    "cims_provider_operations",
    "cims_operation_routes",
    "cims_provider_status_events",
    "cims_route_decisions",
    "cims_rate_limit_policies",
    "cims_rate_limit_windows",
    "cims_rate_limit_leases",
    "cims_platform_credentials",
    "cims_user_oauth_grants",
    "cims_user_browser_sessions",
    "cims_credential_audit_events",
    "cims_route_compatibility",
    "cims_compatibility_events",
    "cims_webhook_endpoints",
    "cims_webhook_receipts",
    "cims_webhook_outbox",
    "cims_price_configs",
    "cims_usage_events",
    "cims_usage_reconciliations",
    "cims_usage_budgets",
    "cims_budget_alerts",
    "cims_capabilities",
    "cims_llm_models",
    "cims_registry_audit_events",
    "cims_legal_evidence_refs",
    "cims_provider_metadata_events",
}


def _tables(path: Path) -> set[str]:
    with closing(sqlite3.connect(path)) as connection:
        rows = connection.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
    return {row[0] for row in rows} - {"alembic_version"}


def _columns(path: Path, table: str) -> set[str]:
    with closing(sqlite3.connect(path)) as connection:
        return {row[1] for row in connection.execute(f"PRAGMA table_info({table})")}


def test_upgrade_creates_every_user_owned_table(migration_db: Path) -> None:  # noqa: F811
    command.upgrade(make_config(), "head")
    assert _tables(migration_db) == set(
        USER_OWNED_TABLES
    ) | AASF_TABLES | SECURITY_TABLES | PROMPT8_TABLES | NEIA_TABLES | CIMS_TABLES | {
        name for name in Base.metadata.tables if name.startswith(("aisl_", "umcs_", "tome_"))
    }


def test_migration_columns_match_orm_models(migration_db: Path) -> None:  # noqa: F811
    command.upgrade(make_config(), "head")
    for table in USER_OWNED_TABLES:
        assert _columns(migration_db, table) == set(Base.metadata.tables[table].columns.keys())


def test_every_user_owned_table_has_a_user_id(migration_db: Path) -> None:  # noqa: F811
    command.upgrade(make_config(), "head")
    for table in USER_OWNED_TABLES:
        assert "user_id" in _columns(migration_db, table)


def test_downgrade_removes_tables_and_keeps_baseline(migration_db: Path) -> None:  # noqa: F811
    command.upgrade(make_config(), "head")
    command.downgrade(make_config(), "0001")
    assert _tables(migration_db) == set()


def test_postgres_sql_enables_forced_rls_and_owner_policies(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from app.core import config as config_module

    monkeypatch.setattr(config_module, "BASE_DIR", tmp_path)
    monkeypatch.setenv("APP_ENV", "test")
    monkeypatch.setenv("DATABASE_URL", PROD_DB_URL)
    buffer = io.StringIO()

    command.upgrade(make_config(buffer), "0001:0002", sql=True)
    sql = buffer.getvalue()

    for table in USER_OWNED_TABLES:
        assert f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY" in sql
        assert f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY" in sql
        assert "REFERENCES auth.users (id) ON DELETE CASCADE" in sql
        assert f"CREATE POLICY {table}_select_own" in sql
    assert "auth.uid()" in sql
    # Append-only audit log and retained payment history.
    assert "CREATE POLICY audit_logs_update_own" not in sql
    assert "CREATE POLICY audit_logs_delete_own" not in sql
    assert "CREATE POLICY payment_records_delete_own" not in sql
    assert "GRANT SELECT, INSERT ON audit_logs TO authenticated" in sql


def test_prompt7_security_migration_columns_match_orm(migration_db: Path) -> None:  # noqa: F811
    command.upgrade(make_config(), "head")
    for table in SECURITY_TABLES:
        assert _columns(migration_db, table) == set(Base.metadata.tables[table].columns.keys())


def test_prompt8_migration_columns_match_orm(migration_db: Path) -> None:  # noqa: F811
    command.upgrade(make_config(), "head")
    for table in PROMPT8_TABLES:
        assert _columns(migration_db, table) == set(Base.metadata.tables[table].columns.keys())
