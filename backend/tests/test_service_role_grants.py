"""service_role / anon / authenticated privilege audit on a migrated throw-away PostgreSQL.

Skipped unless TEST_POSTGRES_URL points at a THROW-AWAY database (the public schema is dropped).
Local PostgreSQL only: Supabase adds its own default privileges for ``service_role``, so this is
not a Supabase result. The test pins the exact set of tables ``service_role`` may touch, so a new
grant fails here until it is reviewed.
"""

import asyncio
import os
from pathlib import Path

import pytest
from alembic import command
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import create_async_engine

from app.core import config as config_module
from tests.test_migrations import make_config
from tests.test_rls_postgres import STUBS

URL = os.environ.get("TEST_POSTGRES_URL")
pytestmark = pytest.mark.skipif(not URL, reason="TEST_POSTGRES_URL not set (needs real PostgreSQL)")

APPEND_ONLY_MARKERS = ("append", "immutab", "no_update", "deny")
# Tables service_role may reach, with the exact privileges (reviewed 21 Dec 2026, 0033 added).
EXPECTED_SERVICE_ROLE = {
    "aisl_classifier_evaluations": {"SELECT", "INSERT", "UPDATE"},
    "aisl_contract_migration_records": {"SELECT", "INSERT", "UPDATE"},
    "aisl_conversation_risk_turns": {"SELECT", "INSERT"},
    "aisl_event_chain_heads": {"SELECT", "INSERT", "UPDATE"},
    "aisl_forensic_evidence": {"SELECT", "INSERT"},
    "aisl_incident_actions": {"SELECT", "INSERT"},
    "aisl_jailbreak_feedback": {"SELECT", "INSERT"},
    "aisl_jailbreak_signatures": {"SELECT", "INSERT", "UPDATE"},
    "aisl_model_security_registry": {"SELECT", "INSERT", "UPDATE"},
    "aisl_policy_evaluation_audit": {"SELECT", "INSERT"},
    # 0032 (G5): SELECT only; every write goes through the SECURITY DEFINER put function.
    "aisl_provenance_records": {"SELECT"},
    "aisl_quarantine_objects": {"SELECT", "INSERT", "UPDATE", "DELETE"},
    "aisl_security_alerts": {"SELECT", "INSERT", "UPDATE"},
    "aisl_security_events": {"SELECT", "INSERT"},
    "aisl_security_incidents": {"SELECT", "INSERT", "UPDATE"},
    "aisl_security_policies": {"SELECT", "INSERT", "UPDATE"},
    "aisl_security_policy_audit": {"SELECT", "INSERT"},
    "aisl_security_reviews": {"SELECT", "INSERT"},
    "aisl_supply_chain_reviews": {"SELECT", "INSERT", "UPDATE"},
    "cims_capability_reviews": {"SELECT", "INSERT", "UPDATE"},
    # 0033: registry has no DELETE; status and decision audit are SELECT/INSERT only.
    "cims_operation_routes": {"SELECT", "INSERT", "UPDATE"},
    "cims_provider_operations": {"SELECT", "INSERT", "UPDATE"},
    "cims_provider_status_events": {"SELECT", "INSERT"},
    "cims_providers": {"SELECT", "INSERT", "UPDATE"},
    "cims_route_decisions": {"SELECT", "INSERT"},
    # 0034: credential audit is append-only; only limiter windows and leases allow DELETE.
    "cims_platform_credentials": {"SELECT", "INSERT", "UPDATE"},
    "cims_user_oauth_grants": {"SELECT", "INSERT", "UPDATE"},
    "cims_user_browser_sessions": {"SELECT", "INSERT", "UPDATE"},
    "cims_credential_audit_events": {"SELECT", "INSERT"},
    "cims_rate_limit_policies": {"SELECT", "INSERT", "UPDATE"},
    "cims_rate_limit_windows": {"SELECT", "INSERT", "UPDATE", "DELETE"},
    "cims_rate_limit_leases": {"SELECT", "INSERT", "DELETE"},
    # 0035: compatibility events are append-only.
    "cims_route_compatibility": {"SELECT", "INSERT", "UPDATE"},
    "cims_compatibility_events": {"SELECT", "INSERT"},
    # 0036: webhook gateway and append-only usage ledger.
    "cims_webhook_endpoints": {"SELECT", "INSERT", "UPDATE"},
    "cims_webhook_receipts": {"SELECT", "INSERT", "UPDATE", "DELETE"},
    "cims_webhook_outbox": {"SELECT", "INSERT", "UPDATE", "DELETE"},
    "cims_price_configs": {"SELECT", "INSERT"},
    "cims_usage_events": {"SELECT", "INSERT"},
    "cims_usage_reconciliations": {"SELECT", "INSERT"},
    "cims_usage_budgets": {"SELECT", "INSERT", "UPDATE"},
    "cims_budget_alerts": {"SELECT", "INSERT"},
    # 0037: registries; audit history and evidence references are append-only.
    "cims_capabilities": {"SELECT", "INSERT", "UPDATE"},
    "cims_llm_models": {"SELECT", "INSERT", "UPDATE"},
    "cims_registry_audit_events": {"SELECT", "INSERT"},
    "cims_legal_evidence_refs": {"SELECT", "INSERT"},
    # 0038: metadata history is append-only.
    "cims_provider_metadata_events": {"SELECT", "INSERT"},
}


@pytest.fixture
def engine_url(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> str:
    assert URL is not None
    monkeypatch.setattr(config_module, "BASE_DIR", tmp_path)
    monkeypatch.setenv("APP_ENV", "test")
    monkeypatch.setenv("DATABASE_URL", URL)

    async def prepare() -> None:
        engine = create_async_engine(URL)
        async with engine.begin() as connection:
            for statement in STUBS:
                await connection.execute(text(statement))
        await engine.dispose()

    asyncio.run(prepare())
    command.upgrade(make_config(), "head")
    return URL


def _grants(rows: list) -> dict[str, dict[str, set[str]]]:
    out: dict[str, dict[str, set[str]]] = {}
    for grantee, table, privilege in rows:
        out.setdefault(grantee, {}).setdefault(table, set()).add(privilege)
    return out


def test_grant_surface_of_public_anon_authenticated_service_role(engine_url: str) -> None:
    async def body() -> None:
        engine = create_async_engine(engine_url)
        async with engine.connect() as c:
            rows = (
                await c.execute(
                    text(
                        "SELECT grantee, table_name, privilege_type FROM "
                        "information_schema.role_table_grants WHERE table_schema='public' "
                        "AND grantee IN ('PUBLIC','anon','authenticated','service_role')"
                    )
                )
            ).all()
            triggers = (
                await c.execute(
                    text(
                        "SELECT c.relname, t.tgname FROM pg_trigger t "
                        "JOIN pg_class c ON c.oid=t.tgrelid "
                        "JOIN pg_namespace n ON n.oid=c.relnamespace "
                        "WHERE n.nspname='public' AND NOT t.tgisinternal"
                    )
                )
            ).all()
        await engine.dispose()
        append_only = {
            table for table, name in triggers if any(m in name.lower() for m in APPEND_ONLY_MARKERS)
        }
        assert len(append_only) >= 9
        grants = _grants(rows)
        assert "PUBLIC" not in grants, "no table privilege may be granted to PUBLIC"
        assert "anon" not in grants, "anon holds no table privilege"
        service = {t: p for t, p in grants.get("service_role", {}).items()}
        assert service == EXPECTED_SERVICE_ROLE
        for table in append_only:
            for role in ("service_role", "authenticated"):
                bad = grants.get(role, {}).get(table, set()) & {"UPDATE", "DELETE", "TRUNCATE"}
                assert not bad, f"{role} may {bad} on append-only table {table}"
        for role in ("authenticated", "service_role"):
            for table, privs in grants.get(role, {}).items():
                assert not privs & {"TRUNCATE", "REFERENCES", "TRIGGER"}, (role, table, privs)

    asyncio.run(body())


def test_service_role_with_bypassrls_still_needs_grants(engine_url: str) -> None:
    """Supabase gives service_role BYPASSRLS; grants are then the only barrier."""

    async def attempt(engine, statement: str) -> str:
        async with engine.connect() as c:
            await c.execute(text("SET ROLE service_role"))
            try:
                await c.execute(text(statement))
            except DBAPIError as exc:
                await c.rollback()
                return str(exc.orig).split("\n")[0]
            await c.rollback()
            return "ALLOWED"

    async def body() -> None:
        engine = create_async_engine(engine_url)
        async with engine.begin() as c:
            await c.execute(text("ALTER ROLE service_role BYPASSRLS"))
        for table in ("memory_records", "umcs_sensitive_vault_records", "security_audit_events"):
            for stmt in (f"SELECT 1 FROM {table} LIMIT 1", f"DELETE FROM {table}"):
                assert "permission denied" in await attempt(engine, stmt), (table, stmt)
        assert await attempt(engine, "SELECT 1 FROM aisl_security_events LIMIT 1") == "ALLOWED"
        async with engine.connect() as c:
            column = (
                await c.execute(
                    text(
                        "SELECT column_name FROM information_schema.columns WHERE "
                        "table_schema='public' AND table_name='aisl_security_events' "
                        "ORDER BY ordinal_position LIMIT 1"
                    )
                )
            ).scalar_one()
        for stmt in (
            f"UPDATE aisl_security_events SET {column} = {column}",
            "DELETE FROM aisl_security_events",
        ):
            assert "permission denied" in await attempt(engine, stmt), stmt
        await engine.dispose()

    asyncio.run(body())
