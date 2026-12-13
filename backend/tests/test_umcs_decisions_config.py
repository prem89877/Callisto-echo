import pytest
from pydantic import ValidationError

from app.core.config import Settings


def test_embedding_model_and_dimension_defaults() -> None:
    cfg = Settings(_env_file=None)
    assert cfg.umcs_embedding_model == "text-embedding-3-small"
    assert cfg.umcs_embedding_dimensions == 1536


def test_embedding_dimension_cannot_diverge_from_database_check() -> None:
    with pytest.raises(ValidationError):
        Settings(_env_file=None, umcs_embedding_dimensions=768)
