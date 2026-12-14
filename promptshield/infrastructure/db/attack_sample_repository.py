"""SQLite library of known attack samples."""

from __future__ import annotations

from collections.abc import Iterable, Mapping

import numpy as np
from sqlalchemy import select

from promptshield.domain.errors import NotFoundError
from promptshield.domain.models import (
    AttackSample,
    Embedding,
    KnownAttack,
    SampleSource,
    StoredAttackSample,
)
from promptshield.domain.ports import AttackSampleRepository
from promptshield.infrastructure.db.database import Database
from promptshield.infrastructure.db.tables import AttackSampleRow, as_utc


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

    def texts_without_embedding(self) -> list[str]:
        statement = (
            select(AttackSampleRow.text)
            .where(AttackSampleRow.embedding.is_(None))
            .order_by(AttackSampleRow.id)
        )
        with self._database.session() as session:
            return list(session.scalars(statement))

    def store_embeddings(self, embeddings: Mapping[str, Embedding]) -> None:
        statement = select(AttackSampleRow).where(AttackSampleRow.text.in_(embeddings))
        with self._database.session() as session:
            for row in session.scalars(statement):
                row.embedding = _to_blob(embeddings[row.text])

    def known_attacks(self) -> list[KnownAttack]:
        statement = (
            select(AttackSampleRow.text, AttackSampleRow.embedding)
            .where(AttackSampleRow.embedding.is_not(None))
            .order_by(AttackSampleRow.id)
        )
        with self._database.session() as session:
            rows = session.execute(statement).all()
        return [KnownAttack(text, _from_blob(blob)) for text, blob in rows if blob is not None]

    def samples(self) -> list[AttackSample]:
        statement = select(AttackSampleRow).order_by(AttackSampleRow.id)
        with self._database.session() as session:
            return [
                AttackSample(row.text, row.category, SampleSource(row.source))
                for row in session.scalars(statement)
            ]

    def entries(self) -> list[StoredAttackSample]:
        statement = select(AttackSampleRow).order_by(AttackSampleRow.id.desc())
        with self._database.session() as session:
            return [_entry(row) for row in session.scalars(statement)]

    def delete(self, sample_id: int) -> None:
        with self._database.session() as session:
            row = session.get(AttackSampleRow, sample_id)
            if row is None:
                raise NotFoundError(f"Attack sample {sample_id} does not exist")
            session.delete(row)


def _to_blob(embedding: Embedding) -> bytes:
    return np.asarray(embedding, dtype=np.float32).tobytes()


def _from_blob(blob: bytes) -> Embedding:
    return tuple(np.frombuffer(blob, dtype=np.float32).tolist())


def _entry(row: AttackSampleRow) -> StoredAttackSample:
    return StoredAttackSample(
        sample_id=row.id,
        text=row.text,
        category=row.category,
        source=SampleSource(row.source),
        created_at=as_utc(row.created_at),
    )


def _row(sample: AttackSample) -> AttackSampleRow:
    return AttackSampleRow(text=sample.text, category=sample.category, source=sample.source.value)
