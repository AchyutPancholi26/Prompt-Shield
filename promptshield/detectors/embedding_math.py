"""Vector and text helpers shared by the embedding-based detectors."""

from __future__ import annotations

from collections.abc import Sequence

import numpy as np
import numpy.typing as npt

from promptshield.domain.models import Embedding

# all-MiniLM-L6-v2 reads at most 256 word pieces; long texts are embedded in overlapping
# word windows and the closest window counts.
CHUNK_WORDS = 120
CHUNK_STRIDE = 60

FloatMatrix = npt.NDArray[np.float32]


def chunk_words(text: str) -> list[str]:
    words = text.split()
    if len(words) <= CHUNK_WORDS:
        return [text]
    starts = range(0, len(words) - CHUNK_STRIDE, CHUNK_STRIDE)
    return [" ".join(words[start : start + CHUNK_WORDS]) for start in starts]


def unit_rows(vectors: FloatMatrix | Sequence[Embedding]) -> FloatMatrix:
    """Rows scaled to unit length, so cosine similarity becomes a dot product."""
    matrix = np.asarray(vectors, dtype=np.float32)
    norms = np.linalg.norm(matrix, axis=1, keepdims=True)
    return (matrix / np.maximum(norms, np.finfo(np.float32).tiny)).astype(np.float32)


def linear_score(value: float, floor: float, ceiling: float) -> float:
    """0.0 at or below ``floor``, 1.0 at or above ``ceiling``, linear in between."""
    return min(max((value - floor) / (ceiling - floor), 0.0), 1.0)
