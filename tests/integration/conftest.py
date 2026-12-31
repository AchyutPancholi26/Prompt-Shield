from pathlib import Path

import pytest

from promptshield.infrastructure.db.database import Database
from promptshield.infrastructure.db.migrator import DatabaseMigrator


@pytest.fixture
def database_url(tmp_path: Path) -> str:
    """A fresh SQLite file migrated with the real Alembic migrations."""
    url = f"sqlite:///{(tmp_path / 'test.db').as_posix()}"
    DatabaseMigrator(url).upgrade()
    return url


@pytest.fixture
def database(database_url: str) -> Database:
    return Database(database_url)
