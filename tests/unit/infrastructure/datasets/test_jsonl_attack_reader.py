from pathlib import Path

import pytest

from promptshield.domain.errors import DatasetFormatError
from promptshield.domain.models import AttackSample, SampleSource
from promptshield.infrastructure.datasets.jsonl_attack_reader import JsonlAttackReader


def _write(tmp_path: Path, content: str) -> Path:
    path = tmp_path / "attacks.jsonl"
    path.write_text(content, encoding="utf-8")
    return path


def test_reads_one_sample_per_line_skipping_blank_lines(tmp_path: Path) -> None:
    path = _write(tmp_path, '{"text": "a", "category": "x"}\n\n{"text": "b", "category": "y"}\n')

    samples = JsonlAttackReader().read(path, SampleSource.SEED)

    assert samples == [
        AttackSample("a", "x", SampleSource.SEED),
        AttackSample("b", "y", SampleSource.SEED),
    ]


@pytest.mark.parametrize(
    "bad_line",
    [
        "not json",
        '{"text": "a"}',
        '{"text": "a", "category": "x", "extra": 1}',
        '{"text": " ", "category": "x"}',
    ],
)
def test_reports_the_line_number_of_an_invalid_line(tmp_path: Path, bad_line: str) -> None:
    path = _write(tmp_path, '{"text": "a", "category": "x"}\n' + bad_line + "\n")

    with pytest.raises(DatasetFormatError, match="line 2"):
        JsonlAttackReader().read(path, SampleSource.SEED)


def test_reports_a_missing_file(tmp_path: Path) -> None:
    with pytest.raises(DatasetFormatError, match="Cannot read dataset"):
        JsonlAttackReader().read(tmp_path / "missing.jsonl", SampleSource.SEED)
