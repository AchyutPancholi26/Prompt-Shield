"""Shared query for repositories that store only texts they do not hold yet."""

from __future__ import annotations

from collections.abc import Collection

from sqlalchemy import select
from sqlalchemy.orm import InstrumentedAttribute, Session


def stored_texts(
    session: Session, column: InstrumentedAttribute[str], texts: Collection[str]
) -> set[str]:
    """The subset of ``texts`` already present in ``column``."""
    # shortcut: one IN query over all texts; batch it if imports grow past ~30k samples.
    return set(session.scalars(select(column).where(column.in_(texts))))
