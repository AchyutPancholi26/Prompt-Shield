"""SQLite store of conversation messages per session."""

from __future__ import annotations

from sqlalchemy import select

from promptshield.domain.ports import MessageRepository
from promptshield.infrastructure.db.database import Database
from promptshield.infrastructure.db.tables import MessageRow

USER_ROLE = "user"


class SqlMessageRepository(MessageRepository):
    def __init__(self, database: Database) -> None:
        self._database = database

    def add_user_message(self, session_id: str, content: str) -> None:
        with self._database.session() as session:
            session.add(MessageRow(session_id=session_id, role=USER_ROLE, content=content))

    def recent_user_messages(self, session_id: str, limit: int) -> list[str]:
        statement = (
            select(MessageRow.content)
            .where(MessageRow.session_id == session_id, MessageRow.role == USER_ROLE)
            .order_by(MessageRow.id.desc())
            .limit(limit)
        )
        with self._database.session() as session:
            newest_first = list(session.scalars(statement))
        return newest_first[::-1]
