"""Reads datasets from JSON Lines files: one ``{"text": ..., "category": ...}`` per line."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import TypeVar

from pydantic import Field, ValidationError

from promptshield.domain.benchmark import BenignSample
from promptshield.domain.errors import DatasetFormatError, InvalidValueError
from promptshield.domain.models import AttackSample, SampleSource
from promptshield.infrastructure.config.yaml_config import StrictSchema

SampleT = TypeVar("SampleT")


class _SampleLine(StrictSchema):
    text: str = Field(min_length=1)
    category: str = Field(min_length=1)


class JsonlDatasetReader:
    """Parses every non-blank line; the first invalid line aborts the whole read."""

    def read_attacks(self, path: Path, source: SampleSource) -> list[AttackSample]:
        return _read(path, lambda line: AttackSample(line.text, line.category, source))

    def read_benign(self, path: Path) -> list[BenignSample]:
        return _read(path, lambda line: BenignSample(line.text, line.category))


def _read(path: Path, to_sample: Callable[[_SampleLine], SampleT]) -> list[SampleT]:
    return [
        _parse_line(line, to_sample, f"{path}, line {number}")
        for number, line in enumerate(_read_lines(path), start=1)
        if line.strip()
    ]


def _read_lines(path: Path) -> list[str]:
    try:
        return path.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeDecodeError) as error:
        raise DatasetFormatError(f"Cannot read dataset {path}: {error}") from error


def _parse_line(line: str, to_sample: Callable[[_SampleLine], SampleT], location: str) -> SampleT:
    try:
        return to_sample(_SampleLine.model_validate_json(line))
    except (ValidationError, InvalidValueError) as error:
        raise DatasetFormatError(f"{location}: {error}") from error
