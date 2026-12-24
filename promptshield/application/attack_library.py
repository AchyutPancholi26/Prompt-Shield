"""Use case: grow the library of known attacks that the SimilarityDetector compares against."""

from __future__ import annotations

import logging
from collections.abc import Sequence
from dataclasses import dataclass

from promptshield.domain.errors import ProviderUnavailableError
from promptshield.domain.models import AttackSample
from promptshield.domain.ports import AttackSampleRepository, EmbeddingProvider

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class ImportReport:
    added: int
    already_present: int
    embedded: int
    embeddings_pending: int


class AttackLibrary:
    """Stores new attack samples and embeds every stored sample that has no embedding yet.

    Embedding is a best effort: without the embedding model the samples are
    still stored, and the next import embeds them.
    """

    def __init__(self, samples: AttackSampleRepository, embedder: EmbeddingProvider) -> None:
        self._samples = samples
        self._embedder = embedder

    def import_samples(self, samples: Sequence[AttackSample]) -> ImportReport:
        added = self._samples.add_new(samples)
        pending = self._samples.texts_without_embedding()
        embedded = self._embed(pending)
        return ImportReport(
            added=added,
            already_present=len({sample.text for sample in samples}) - added,
            embedded=embedded,
            embeddings_pending=len(pending) - embedded,
        )

    def _embed(self, texts: list[str]) -> int:
        if not texts:
            return 0
        # shortcut: one batch for all pending texts; chunk it if libraries reach ~10k samples.
        try:
            embeddings = self._embedder.embed(texts)
        except ProviderUnavailableError as error:
            logger.warning("Attack samples stored without embeddings: %s", error)
            return 0
        self._samples.store_embeddings(dict(zip(texts, embeddings, strict=True)))
        return len(texts)
