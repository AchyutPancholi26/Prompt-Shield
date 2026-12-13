"""SQLite store of benign samples used to measure false positives."""

from __future__ import annotations

from collections.abc import Iterable

from sqlalchemy import select

from promptshield.domain.benchmark import BenignSample
from promptshield.domain.ports import BenignSampleRepository
from promptshield.infrastructure.db.database import Database
from promptshield.infrastructure.db.tables import BenignSampleRow


class SqlBenignSampleRepository(BenignSampleRepository):
    def __init__(self, database: Database) -> None:
        self._database = database

    def add_new(self, samples: Iterable[BenignSample]) -> int:
        by_text = {sample.text: sample for sample in samples}
        # shortcut: one IN query over all texts; batch it if imports grow past ~30k samples.
        with self._database.session() as session:
            stored = set(
                session.scalars(
                    select(BenignSampleRow.text).where(BenignSampleRow.text.in_(by_text))
                )
            )
            new_rows = [
                BenignSampleRow(text=text, category=sample.category)
                for text, sample in by_text.items()
                if text not in stored
            ]
            session.add_all(new_rows)
        return len(new_rows)

    def samples(self) -> list[BenignSample]:
        statement = select(BenignSampleRow).order_by(BenignSampleRow.id)
        with self._database.session() as session:
            return [BenignSample(row.text, row.category) for row in session.scalars(statement)]
