"""Applies Alembic migrations from code, so ``promptshield db upgrade`` needs no alembic.ini."""

from __future__ import annotations

from pathlib import Path

from alembic import command
from alembic.config import Config
from sqlalchemy.exc import SQLAlchemyError

from promptshield.infrastructure.db.database import storage_error

MIGRATIONS_DIRECTORY = Path(__file__).parent / "migrations"


class DatabaseMigrator:
    def __init__(self, database_url: str) -> None:
        self._database_url = database_url

    def upgrade(self) -> None:
        """Bring the database schema to the latest revision."""
        try:
            command.upgrade(self._config(), "head")
        except SQLAlchemyError as error:
            raise storage_error(error) from error

    def _config(self) -> Config:
        config = Config()
        # Alembic options go through configparser, where a bare "%" starts an interpolation.
        config.set_main_option("script_location", str(MIGRATIONS_DIRECTORY).replace("%", "%%"))
        config.set_main_option("sqlalchemy.url", self._database_url.replace("%", "%%"))
        return config
