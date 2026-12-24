"""The single wrapper around SQLAlchemy's engine and sessions."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

from sqlalchemy import create_engine, event
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import NullPool

from promptshield.domain.errors import StorageError


class Database:
    """Opens transactional sessions; every SQLAlchemy error leaves as ``StorageError``."""

    def __init__(self, url: str) -> None:
        # No pool: each session opens and closes its connection, so none is left for the GC.
        # shortcut: fine for SQLite and a CLI; use a pooled engine for a busy server database.
        self._engine = create_engine(url, poolclass=NullPool)
        if self._engine.dialect.name == "sqlite":
            event.listen(self._engine, "connect", _enable_sqlite_foreign_keys)
        self._sessions = sessionmaker(self._engine, expire_on_commit=False)

    @contextmanager
    def session(self) -> Iterator[Session]:
        """A session that commits on success and rolls back on any error."""
        try:
            with self._sessions.begin() as session:
                yield session
        except SQLAlchemyError as error:
            raise storage_error(error) from error


def storage_error(error: SQLAlchemyError) -> StorageError:
    cause = getattr(error, "orig", None) or error
    return StorageError(
        f"Database operation failed: {cause}. "
        "If the schema is missing or outdated, run 'promptshield db upgrade'."
    )


def _enable_sqlite_foreign_keys(connection: Any, _record: Any) -> None:
    cursor = connection.cursor()
    cursor.execute("PRAGMA foreign_keys=ON")
    cursor.close()
