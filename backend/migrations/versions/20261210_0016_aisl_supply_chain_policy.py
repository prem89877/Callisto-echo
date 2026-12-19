"""Prompt 13 Components 17/18: model supply-chain and AISL policy management.

Revision ID: 0016
Revises: 0015
"""

import sqlalchemy as sa
from alembic import op

revision = "0016"
down_revision = "0015"
branch_labels = None
depends_on = None


def _is_postgres() -> bool:
    return op.get_context().dialect.name == "postgresql"


def _secure(name: str, *, append_only: bool = False) -> None:
    if not _is_postgres():
        return  # RLS/role grants are PostgreSQL-only (SQLite is used for tests)
    grants = "SELECT, INSERT" if append_only else "SELECT, INSERT, UPDATE"
    op.execute(f"ALTER TABLE {name} ENABLE ROW LEVEL SECURITY")
    op.execute(f"ALTER TABLE {name} FORCE ROW LEVEL SECURITY")
    op.execute(f"REVOKE ALL ON TABLE {name} FROM PUBLIC")
    op.execute(
        "DO $$ BEGIN "
        "IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname='anon') THEN "
        f"REVOKE ALL ON TABLE {name} FROM anon; END IF; "
        "IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname='authenticated') THEN "
        f"REVOKE ALL ON TABLE {name} FROM authenticated; END IF; "
        "IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname='service_role') THEN "
        f"GRANT {grants} ON TABLE {name} TO service_role; END IF; END $$;"
    )


def upgrade() -> None:
    op.create_table(
        "aisl_model_security_registry",
        sa.Column("record_id", sa.String(36), primary_key=True),
        sa.Column("provider_ref", sa.String(160), nullable=False),
        sa.Column("model_id", sa.String(200), nullable=False),
        sa.Column("model_version", sa.String(160), nullable=False),
        sa.Column("hosting_type", sa.String(32), nullable=False),
        sa.Column("capabilities", sa.JSON(), nullable=False),
        sa.Column("deployment_location", sa.String(256), nullable=False),
        sa.Column("data_processing_terms", sa.String(2000), nullable=False),
        sa.Column("security_configuration", sa.JSON(), nullable=False),
        sa.Column("configuration_sha256", sa.String(64), nullable=False),
        sa.Column("context_limit", sa.Integer(), nullable=False),
        sa.Column("supports_tool_calling", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column(
            "validation_status", sa.String(32), nullable=False, server_default="NOT_VALIDATED"
        ),
        sa.Column("approved_use_case_recommendations", sa.JSON(), nullable=False),
        sa.Column("evaluation_results", sa.JSON(), nullable=False),
        sa.Column("artifact_sha256", sa.String(64)),
        sa.Column("dependency_findings", sa.JSON(), nullable=False),
        sa.Column("provider_risk", sa.String(24), nullable=False, server_default="UNKNOWN"),
        sa.Column("last_validation_at", sa.DateTime(timezone=True)),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.Column(
            "updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.UniqueConstraint("provider_ref", "model_id", name="uq_aisl_model_provider_model"),
    )
    op.create_index(
        "ix_aisl_model_security_registry_provider_ref",
        "aisl_model_security_registry",
        ["provider_ref"],
    )
    op.create_index(
        "ix_aisl_model_security_registry_model_id", "aisl_model_security_registry", ["model_id"]
    )
    _secure("aisl_model_security_registry")

    op.create_table(
        "aisl_supply_chain_reviews",
        sa.Column("review_id", sa.String(36), primary_key=True),
        sa.Column("provider_ref", sa.String(160), nullable=False),
        sa.Column("model_id", sa.String(200), nullable=False),
        sa.Column("event", sa.String(48), nullable=False),
        sa.Column("previous_value", sa.String(2000)),
        sa.Column("observed_value", sa.String(2000)),
        sa.Column("severity", sa.String(24), nullable=False),
        sa.Column("status", sa.String(24), nullable=False),
        sa.Column("requires_regression", sa.Boolean(), nullable=False, server_default=sa.true()),
        sa.Column("detected_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index(
        "ix_aisl_supply_chain_reviews_provider_ref", "aisl_supply_chain_reviews", ["provider_ref"]
    )
    op.create_index(
        "ix_aisl_supply_chain_reviews_model_id", "aisl_supply_chain_reviews", ["model_id"]
    )
    _secure("aisl_supply_chain_reviews")

    op.create_table(
        "aisl_classifier_evaluations",
        sa.Column("evaluation_id", sa.String(36), primary_key=True),
        sa.Column("model_id", sa.String(200), nullable=False),
        sa.Column("model_version", sa.String(160), nullable=False),
        sa.Column("licence", sa.String(256), nullable=False),
        sa.Column("evaluation_dataset", sa.String(256), nullable=False),
        sa.Column("accuracy", sa.Float(), nullable=False),
        sa.Column("false_positive_rate", sa.Float(), nullable=False),
        sa.Column("false_negative_rate", sa.Float(), nullable=False),
        sa.Column("latency_ms_p95", sa.Float(), nullable=False),
        sa.Column("resource_usage", sa.JSON(), nullable=False),
        sa.Column("update_history", sa.JSON(), nullable=False),
        sa.Column("evaluated_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index(
        "ix_aisl_classifier_evaluations_model_id", "aisl_classifier_evaluations", ["model_id"]
    )
    _secure("aisl_classifier_evaluations")

    op.create_table(
        "aisl_contract_migration_records",
        sa.Column("migration_id", sa.String(96), primary_key=True),
        sa.Column("source_version", sa.String(32), nullable=False),
        sa.Column("target_version", sa.String(32), nullable=False),
        sa.Column("mapping", sa.JSON(), nullable=False),
        sa.Column("recorded_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint(
            "source_version", "target_version", name="uq_aisl_contract_migration_versions"
        ),
    )
    _secure("aisl_contract_migration_records")

    op.create_table(
        "aisl_security_policies",
        sa.Column("policy_record_id", sa.String(36), primary_key=True),
        sa.Column("policy_id", sa.String(96), nullable=False),
        sa.Column("version", sa.String(32), nullable=False),
        sa.Column("environment", sa.String(32), nullable=False),
        sa.Column("category", sa.String(64), nullable=False),
        sa.Column("state", sa.String(16), nullable=False),
        sa.Column("high_impact", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("content", sa.JSON(), nullable=False),
        sa.Column("checksum_sha256", sa.String(64), nullable=False),
        sa.Column("git_path", sa.String(512)),
        sa.Column("created_by", sa.String(128), nullable=False),
        sa.Column("reviewer_id", sa.String(128)),
        sa.Column("approver_id", sa.String(128)),
        sa.Column("published_at", sa.DateTime(timezone=True)),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.UniqueConstraint(
            "policy_id", "version", "environment", name="uq_aisl_policy_version_env"
        ),
    )
    op.create_index("ix_aisl_security_policies_policy_id", "aisl_security_policies", ["policy_id"])
    op.create_index(
        "ix_aisl_security_policies_environment", "aisl_security_policies", ["environment"]
    )
    _secure("aisl_security_policies")

    op.create_table(
        "aisl_security_policy_audit",
        sa.Column("audit_id", sa.String(36), primary_key=True),
        sa.Column("policy_id", sa.String(96), nullable=False),
        sa.Column("version", sa.String(32), nullable=False),
        sa.Column("environment", sa.String(32), nullable=False),
        sa.Column("action", sa.String(32), nullable=False),
        sa.Column("actor_id", sa.String(128), nullable=False),
        sa.Column("checksum_sha256", sa.String(64), nullable=False),
        sa.Column("detail", sa.Text(), nullable=False, server_default=""),
        sa.Column(
            "occurred_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
    )
    op.create_index(
        "ix_aisl_security_policy_audit_policy_id", "aisl_security_policy_audit", ["policy_id"]
    )
    _secure("aisl_security_policy_audit", append_only=True)
    if not _is_postgres():
        return
    op.execute("""CREATE OR REPLACE FUNCTION aisl_reject_policy_audit_mutation() RETURNS trigger
    LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'AISL policy audit is append-only'; END; $$""")
    op.execute("""CREATE TRIGGER trg_aisl_policy_audit_append_only BEFORE UPDATE OR DELETE
    ON aisl_security_policy_audit FOR EACH ROW EXECUTE FUNCTION aisl_reject_policy_audit_mutation()""")


def downgrade() -> None:
    if _is_postgres():
        op.execute(
            "DROP TRIGGER IF EXISTS trg_aisl_policy_audit_append_only ON aisl_security_policy_audit"
        )
        op.execute("DROP FUNCTION IF EXISTS aisl_reject_policy_audit_mutation()")
    op.drop_index(
        "ix_aisl_security_policy_audit_policy_id", table_name="aisl_security_policy_audit"
    )
    op.drop_table("aisl_security_policy_audit")
    op.drop_table("aisl_contract_migration_records")
    op.drop_index(
        "ix_aisl_classifier_evaluations_model_id", table_name="aisl_classifier_evaluations"
    )
    op.drop_table("aisl_classifier_evaluations")
    op.drop_index("ix_aisl_supply_chain_reviews_model_id", table_name="aisl_supply_chain_reviews")
    op.drop_index(
        "ix_aisl_supply_chain_reviews_provider_ref", table_name="aisl_supply_chain_reviews"
    )
    op.drop_table("aisl_supply_chain_reviews")
    op.drop_index("ix_aisl_security_policies_environment", table_name="aisl_security_policies")
    op.drop_index("ix_aisl_security_policies_policy_id", table_name="aisl_security_policies")
    op.drop_table("aisl_security_policies")
    op.drop_index(
        "ix_aisl_model_security_registry_model_id", table_name="aisl_model_security_registry"
    )
    op.drop_index(
        "ix_aisl_model_security_registry_provider_ref", table_name="aisl_model_security_registry"
    )
    op.drop_table("aisl_model_security_registry")
