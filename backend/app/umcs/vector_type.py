"""Small pgvector adapter that avoids adding a runtime dependency on pgvector-python."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from sqlalchemy.types import JSON, TypeDecorator, UserDefinedType


class _Vector(UserDefinedType[list[float]]):
    cache_ok = True

    def get_col_spec(self, **kw: Any) -> str:
        return "vector(1536)"

    def bind_processor(self, dialect: Any) -> Callable[[list[float] | None], str | None]:
        def process(value: list[float] | None) -> str | None:
            return None if value is None else "[" + ",".join(str(float(x)) for x in value) + "]"

        return process

    def result_processor(self, dialect: Any, coltype: Any) -> Callable[[Any], list[float] | None]:
        def process(value: Any) -> list[float] | None:
            if value is None:
                return None
            if isinstance(value, str):
                return [float(x) for x in value.strip("[]").split(",") if x]
            return list(value)

        return process


class EmbeddingVector(TypeDecorator[list[float]]):
    impl = JSON
    cache_ok = True

    def load_dialect_impl(self, dialect: Any) -> Any:
        return dialect.type_descriptor(_Vector() if dialect.name == "postgresql" else JSON())
