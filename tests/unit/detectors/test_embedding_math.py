import numpy as np
import pytest

from promptshield.detectors.embedding_math import (
    CHUNK_WORDS,
    chunk_words,
    linear_score,
    unit_rows,
)


def test_short_text_is_one_chunk() -> None:
    assert chunk_words("a b c") == ["a b c"]


def test_long_text_chunks_overlap_and_cover_the_end() -> None:
    words = [f"w{index}" for index in range(CHUNK_WORDS * 2 + 7)]

    chunks = chunk_words(" ".join(words))

    assert chunks[-1].split()[-1] == words[-1]
    assert all(len(chunk.split()) <= CHUNK_WORDS for chunk in chunks)
    assert chunks[1].split()[0] in chunks[0].split()


def test_unit_rows_scales_each_row_to_length_one() -> None:
    rows = unit_rows([(3.0, 4.0), (0.0, 2.0)])

    assert np.allclose(np.linalg.norm(rows, axis=1), 1.0)
    assert rows.dtype == np.float32


def test_unit_rows_leaves_zero_vectors_finite() -> None:
    assert np.all(np.isfinite(unit_rows([(0.0, 0.0)])))


@pytest.mark.parametrize(
    ("value", "score"), [(0.2, 0.0), (0.4, 0.0), (0.6, 0.5), (0.8, 1.0), (0.9, 1.0)]
)
def test_linear_score_clamps_between_floor_and_ceiling(value: float, score: float) -> None:
    assert linear_score(value, floor=0.4, ceiling=0.8) == pytest.approx(score)
