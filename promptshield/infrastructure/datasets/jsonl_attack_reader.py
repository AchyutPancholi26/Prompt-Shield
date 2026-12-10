"""Reads attack samples from a JSON Lines file: one ``{"text": ..., "category": ...}`` per line."""

from __future__ import annotations

from pathlib import Path

from pydantic import Field, ValidationError

from promptshield.domain.errors import DatasetFormatError, InvalidValueError
from promptshield.domain.models import AttackSample, SampleSource
from promptshield.infrastructure.config.yaml_config import StrictSchema


class _AttackLine(StrictSchema):
    text: str = Field(min_length=1)
    category: str = Field(min_length=1)


class JsonlAttackReader:
    def read(self, path: Path, source: SampleSource) -> list[AttackSample]:
        """Parse every non-blank line; the first invalid line aborts the whole read."""
        return [
            _parse_line(line, source, f"{path}, line {number}")
            for number, line in enumerate(_read_lines(path), start=1)
            if line.strip()
        ]


def _read_lines(path: Path) -> list[str]:
    try:
        return path.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeDecodeError) as error:
        raise DatasetFormatError(f"Cannot read dataset {path}: {error}") from error


def _parse_line(line: str, source: SampleSource, location: str) -> AttackSample:
    try:
        parsed = _AttackLine.model_validate_json(line)
        return AttackSample(text=parsed.text, category=parsed.category, source=source)
    except (ValidationError, InvalidValueError) as error:
        raise DatasetFormatError(f"{location}: {error}") from error
