"""UMCS Prompt 3: finalized origin vocabulary and source_trust.

Revision ID: 0020
Revises: 0019

* ``origin_type`` (memory_records and umcs_memory_conflicts) moves to ONE vocabulary:
  USER / WEB / EMAIL / SYSTEM. Legacy Prompt 2 values are mapped first, then the CHECK
  constraints are replaced:

      user_input -> USER, conversation -> USER, document -> WEB,
      external_reference -> WEB, system_import -> SYSTEM

* ``memory_records.source_trust`` VARCHAR(16) NOT NULL DEFAULT 'UNVERIFIED' with a
  CHECK (VERIFIED / UNVERIFIED / BLOCKED). It rates the reliability of the SOURCE; the existing
  ``trust_status`` column rates AISL's assessment of the current content version. Existing rows
  stay UNVERIFIED: origin alone never raises trust.

* No ``content_hash`` column is added: ``content_sha256`` stays the only physical column and
  ``content_hash`` is an ORM synonym / public API field.

Only columns that already exist in revision 0019 are referenced. Constraint names follow the
0019 pattern (short names; the metadata naming convention expands them to ``ck_<table>_<name>``).
The downgrade is lossy by design (WEB/EMAIL both return to ``external_reference``).
"""
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0020"
down_revision: str | None = "0019"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_NEW_ORIGIN_CHECK = "origin_type IN ('USER','WEB','EMAIL','SYSTEM')"
_OLD_ORIGIN_CHECK = (
    "origin_type IN ('user_input','conversation','document','system_import','external_reference')"
)
_SOURCE_TRUST_CHECK = "source_trust IN ('VERIFIED','UNVERIFIED','BLOCKED')"

_UPGRADE_MAP = (
    ("user_input", "USER"),
    ("conversation", "USER"),
    ("document", "WEB"),
    ("external_reference", "WEB"),
    ("system_import", "SYSTEM"),
)
_DOWNGRADE_MAP_MEMORIES = (
    ("USER", "user_input"),
    ("WEB", "external_reference"),
    ("EMAIL", "external_reference"),
    ("SYSTEM", "system_import"),
)
# Conflicts defaulted to 'conversation' in Prompt 2, so USER maps back to it.
_DOWNGRADE_MAP_CONFLICTS = (
    ("USER", "conversation"),
    ("WEB", "external_reference"),
    ("EMAIL", "external_reference"),
    ("SYSTEM", "system_import"),
)


def _map_origin(table: str, mapping: tuple[tuple[str, str], ...]) -> None:
    cases = " ".join(f"WHEN '{old}' THEN '{new}'" for old, new in mapping)
    op.execute(f"UPDATE {table} SET origin_type = CASE origin_type {cases} ELSE origin_type END")


def upgrade() -> None:
    # memory_records: drop the legacy CHECK, add source_trust, move the default to 'USER'.
    with op.batch_alter_table("memory_records") as batch:
        batch.drop_constraint("origin_type_valid", type_="check")
        batch.alter_column(
            "origin_type",
            existing_type=sa.String(40),
            existing_nullable=False,
            server_default="USER",
        )
        batch.add_column(
            sa.Column(
                "source_trust", sa.String(16), nullable=False, server_default="UNVERIFIED"
            )
        )
        batch.create_check_constraint("source_trust_valid", _SOURCE_TRUST_CHECK)
    _map_origin("memory_records", _UPGRADE_MAP)
    with op.batch_alter_table("memory_records") as batch:
        batch.create_check_constraint("origin_type_valid", _NEW_ORIGIN_CHECK)

    # umcs_memory_conflicts: same single vocabulary.
    with op.batch_alter_table("umcs_memory_conflicts") as batch:
        batch.drop_constraint("origin_type_valid", type_="check")
        batch.alter_column(
            "origin_type",
            existing_type=sa.String(40),
            existing_nullable=False,
            server_default="USER",
        )
    _map_origin("umcs_memory_conflicts", _UPGRADE_MAP)
    with op.batch_alter_table("umcs_memory_conflicts") as batch:
        batch.create_check_constraint("origin_type_valid", _NEW_ORIGIN_CHECK)


def downgrade() -> None:
    with op.batch_alter_table("umcs_memory_conflicts") as batch:
        batch.drop_constraint("origin_type_valid", type_="check")
        batch.alter_column(
            "origin_type",
            existing_type=sa.String(40),
            existing_nullable=False,
            server_default="conversation",
        )
    _map_origin("umcs_memory_conflicts", _DOWNGRADE_MAP_CONFLICTS)
    with op.batch_alter_table("umcs_memory_conflicts") as batch:
        batch.create_check_constraint("origin_type_valid", _OLD_ORIGIN_CHECK)

    with op.batch_alter_table("memory_records") as batch:
        batch.drop_constraint("source_trust_valid", type_="check")
        batch.drop_constraint("origin_type_valid", type_="check")
        batch.drop_column("source_trust")
        batch.alter_column(
            "origin_type",
            existing_type=sa.String(40),
            existing_nullable=False,
            server_default="user_input",
        )
    _map_origin("memory_records", _DOWNGRADE_MAP_MEMORIES)
    with op.batch_alter_table("memory_records") as batch:
        batch.create_check_constraint("origin_type_valid", _OLD_ORIGIN_CHECK)
