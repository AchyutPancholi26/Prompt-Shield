"""SQLite store of the canary token issued to each conversation session."""

from __future__ import annotations

from collections.abc import Iterable

from sqlalchemy import select

from promptshield.domain.models import CanaryToken
from promptshield.domain.ports import CanaryRepository
from promptshield.infrastructure.db.database import Database
from promptshield.infrastructure.db.tables import CanaryTokenRow


class SqlCanaryRepository(CanaryRepository):
    def __init__(self, database: Database) -> None:
        self._database = database

    def add(self, session_id: str, token: CanaryToken) -> None:
        with self._database.session() as session:
            session.add(CanaryTokenRow(session_id=session_id, token=token.value))

    def token_for(self, session_id: str) -> CanaryToken | None:
        statement = select(CanaryTokenRow.token).where(CanaryTokenRow.session_id == session_id)
        with self._database.session() as session:
            value = session.scalar(statement)
        return CanaryToken(value) if value is not None else None

    def known(self, candidates: Iterable[str]) -> set[str]:
        unique_candidates = set(candidates)
        if not unique_candidates:
            return set()
        statement = select(CanaryTokenRow.token).where(CanaryTokenRow.token.in_(unique_candidates))
        with self._database.session() as session:
            return set(session.scalars(statement))
