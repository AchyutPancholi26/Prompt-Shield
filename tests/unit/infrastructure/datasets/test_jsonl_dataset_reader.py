from pathlib import Path

import pytest

from promptshield.domain.benchmark import BenignSample
from promptshield.domain.errors import DatasetFormatError
from promptshield.domain.models import AttackSample, SampleSource
from promptshield.infrastructure.datasets.jsonl_dataset_reader import JsonlDatasetReader

TWO_LINES = '{"text": "a", "category": "x"}\n\n{"text": "b", "category": "y"}\n'


def _write(tmp_path: Path, content: str) -> Path:
    path = tmp_path / "samples.jsonl"
    path.write_text(content, encoding="utf-8")
    return path


def test_reads_attack_samples_skipping_blank_lines(tmp_path: Path) -> None:
    samples = JsonlDatasetReader().read_attacks(_write(tmp_path, TWO_LINES), SampleSource.SEED)

    assert samples == [
        AttackSample("a", "x", SampleSource.SEED),
        AttackSample("b", "y", SampleSource.SEED),
    ]


def test_reads_benign_samples(tmp_path: Path) -> None:
    samples = JsonlDatasetReader().read_benign(_write(tmp_path, TWO_LINES))

    assert samples == [BenignSample("a", "x"), BenignSample("b", "y")]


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
        JsonlDatasetReader().read_benign(path)


def test_reports_a_missing_file(tmp_path: Path) -> None:
    with pytest.raises(DatasetFormatError, match="Cannot read dataset"):
        JsonlDatasetReader().read_attacks(tmp_path / "missing.jsonl", SampleSource.SEED)


def test_seed_benign_dataset_is_valid() -> None:
    path = Path(__file__).parents[4] / "data" / "seed_benign.jsonl"

    samples = JsonlDatasetReader().read_benign(path)

    assert len(samples) == 60
    assert len({sample.text for sample in samples}) == 60
