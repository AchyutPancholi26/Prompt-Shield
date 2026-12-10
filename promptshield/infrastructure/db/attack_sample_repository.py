"""SQLite library of known attack samples."""

from __future__ import annotations

from collections.abc import Iterable

from sqlalchemy import select

from promptshield.domain.models import AttackSample
from promptshield.domain.ports import AttackSampleRepository
from promptshield.infrastructure.db.database import Database
from promptshield.infrastructure.db.tables import AttackSampleRow


class SqlAttackSampleRepository(AttackSampleRepository):
    def __init__(self, database: Database) -> None:
        self._database = database

    def add_new(self, samples: Iterable[AttackSample]) -> int:
        by_text = {sample.text: sample for sample in samples}
        # shortcut: one IN query over all texts; batch it if imports grow past ~30k samples.
        with self._database.session() as session:
            stored = set(
                session.scalars(
                    select(AttackSampleRow.text).where(AttackSampleRow.text.in_(by_text))
                )
            )
            new_rows = [_row(sample) for text, sample in by_text.items() if text not in stored]
            session.add_all(new_rows)
        return len(new_rows)


def _row(sample: AttackSample) -> AttackSampleRow:
    return AttackSampleRow(text=sample.text, category=sample.category, source=sample.source.value)
