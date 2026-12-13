"""ORM <-> migration 0010 parity. Offline: records DDL, never connects to a database."""

import importlib.util
from pathlib import Path

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql
from sqlalchemy.schema import CreateIndex, CreateTable

import app.db.models  # noqa: F401
from app.db.base import NAMING_CONVENTION, Base
from app.db.models import aisl

MIGRATION = Path(__file__).parents[1] / "migrations/versions/20261209_0010_aisl_prompt3.py"


class _RecordingOp:
    def __init__(self):
        self.metadata = sa.MetaData(naming_convention=NAMING_CONVENTION)

    def create_table(self, name, *items):
        sa.Table(name, self.metadata, *items)

    def create_index(self, name, table, columns):
        sa.Index(name, *(self.metadata.tables[table].c[c] for c in columns))

    def get_context(self):
        return type("Ctx", (), {"dialect": type("D", (), {"name": "offline"})})


def _ddl(table):
    dialect = postgresql.dialect()
    lines = str(CreateTable(table).compile(dialect=dialect)).splitlines()
    body = sorted(line.strip().rstrip(",") for line in lines if line.strip())
    indexes = sorted(str(CreateIndex(i).compile(dialect=dialect)) for i in table.indexes)
    return body, indexes


def test_orm_matches_migration_0010():
    spec = importlib.util.spec_from_file_location("aisl_0010", MIGRATION)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    recorder = _RecordingOp()
    module.op = recorder
    module.upgrade()
    assert len(recorder.metadata.tables) == 3
    for name, expected in recorder.metadata.tables.items():
        assert _ddl(Base.metadata.tables[name]) == _ddl(expected), name


def test_registry_excludes_stale_duplicate_schema():
    assert (
        aisl.AislJailbreakSignatureRecord.__table__
        is Base.metadata.tables["aisl_jailbreak_signatures"]
    )
    assert "aisl_attack_feedback" not in Base.metadata.tables
