"""Tier 2: catches paraphrased attacks by comparing embeddings with the attack library."""

from __future__ import annotations

from collections.abc import Sequence

import numpy as np
import numpy.typing as npt

from promptshield.domain.detectors import Detector
from promptshield.domain.errors import DetectorError, ProviderUnavailableError
from promptshield.domain.models import (
    DetectorFinding,
    Embedding,
    KnownAttack,
    RiskScore,
    ScanContent,
    Tier,
)
from promptshield.domain.ports import AttackSampleRepository, EmbeddingProvider

# Cosine similarity at or below the floor scores 0.0, at or above the ceiling 1.0, linear
# in between. Measured with all-MiniLM-L6-v2 against the 60 seeds: 25 benign texts reach
# 0.58 (median 0.27); 15 unseen attack paraphrases have median 0.61. With the default
# policy, sim < 0.54 allows and sim > 0.64 blocks: 1/25 benign sanitised, 11/15 unseen
# paraphrases caught. There is no clean cut; re-tune on a hold-out split in Phase 6.
SIMILARITY_FLOOR = 0.45
SIMILARITY_CEILING = 0.70

# all-MiniLM-L6-v2 reads at most 256 word pieces; long texts are embedded in overlapping
# word windows and the closest window counts.
CHUNK_WORDS = 120
CHUNK_STRIDE = 60
PREVIEW_LENGTH = 60

FloatMatrix = npt.NDArray[np.float32]


class SimilarityDetector(Detector):
    def __init__(self, embedder: EmbeddingProvider, attacks: AttackSampleRepository) -> None:
        self._embedder = embedder
        self._attacks = attacks

    @property
    def name(self) -> str:
        return "similarity"

    @property
    def tier(self) -> Tier:
        return Tier.STANDARD

    def detect(self, content: ScanContent) -> DetectorFinding:
        library = self._library
        if library.is_empty:
            return DetectorFinding(self.name, RiskScore.safe(), "Attack library has no embeddings")
        similarity, closest = library.closest(self._embed(chunk_words(content.normalized)))
        return DetectorFinding(
            self.name,
            RiskScore(similarity_to_score(similarity)),
            f"Cosine similarity {similarity:.2f} to known attack: {_preview(closest)}",
        )

    @property
    def _library(self) -> _AttackMatrix:
        # Reloaded per scan so attacks added while a server runs count at once.
        # shortcut: one query + matrix build per scan; cache with invalidation past ~10k attacks.
        return _AttackMatrix(self._attacks.known_attacks())

    def _embed(self, chunks: list[str]) -> list[Embedding]:
        try:
            return self._embedder.embed(chunks)
        except ProviderUnavailableError as error:
            raise DetectorError(self.name, str(error)) from error


class _AttackMatrix:
    """Unit-length attack embeddings stacked in a matrix, so cosine similarity is a dot product."""

    def __init__(self, attacks: Sequence[KnownAttack]) -> None:
        self._texts = [attack.text for attack in attacks]
        dimensions = len(attacks[0].embedding) if attacks else 0
        vectors = np.array([a.embedding for a in attacks], dtype=np.float32)
        self._matrix = _unit_rows(vectors.reshape(len(attacks), dimensions))

    @property
    def is_empty(self) -> bool:
        return not self._texts

    def closest(self, queries: Sequence[Embedding]) -> tuple[float, str]:
        query_matrix = _unit_rows(np.array(queries, dtype=np.float32))
        if query_matrix.shape[1] != self._matrix.shape[1]:
            raise DetectorError(
                "similarity",
                f"stored attack embeddings have {self._matrix.shape[1]} dimensions but the model "
                f"produces {query_matrix.shape[1]}; re-embed the attack library",
            )
        similarities = query_matrix @ self._matrix.T
        best = np.unravel_index(int(np.argmax(similarities)), similarities.shape)
        return float(similarities[best]), self._texts[int(best[1])]


def similarity_to_score(similarity: float) -> float:
    scaled = (similarity - SIMILARITY_FLOOR) / (SIMILARITY_CEILING - SIMILARITY_FLOOR)
    return min(max(scaled, 0.0), 1.0)


def chunk_words(text: str) -> list[str]:
    words = text.split()
    if len(words) <= CHUNK_WORDS:
        return [text]
    starts = range(0, len(words) - CHUNK_STRIDE, CHUNK_STRIDE)
    return [" ".join(words[start : start + CHUNK_WORDS]) for start in starts]


def _unit_rows(matrix: FloatMatrix) -> FloatMatrix:
    norms = np.linalg.norm(matrix, axis=1, keepdims=True)
    return (matrix / np.maximum(norms, np.finfo(np.float32).tiny)).astype(np.float32)


def _preview(text: str) -> str:
    flat = " ".join(text.split())
    return flat if len(flat) <= PREVIEW_LENGTH else flat[: PREVIEW_LENGTH - 3] + "..."
