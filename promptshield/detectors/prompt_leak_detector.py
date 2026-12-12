"""Output detector: the model response repeats or paraphrases the registered system prompt."""

from __future__ import annotations

import re
from collections.abc import Sequence

import numpy as np
import numpy.typing as npt

from promptshield.detectors.similarity_detector import chunk_words
from promptshield.domain.detectors import Detector
from promptshield.domain.errors import DetectorError, ProviderUnavailableError
from promptshield.domain.models import (
    DetectorFinding,
    Embedding,
    RiskScore,
    ScanContent,
    Span,
    Tier,
)
from promptshield.domain.ports import EmbeddingProvider, SystemPromptSource

# Eight consecutive shared words are very unlikely by chance and cheap to check exactly.
VERBATIM_MIN_WORDS = 8
# Uncalibrated starting point for paraphrased leaks; tune with the Phase 6 benchmark.
LEAK_FLOOR = 0.60
LEAK_CEILING = 0.85

_WORD = re.compile(r"\w+")

FloatMatrix = npt.NDArray[np.float32]


class PromptLeakDetector(Detector):
    def __init__(self, embedder: EmbeddingProvider, source: SystemPromptSource) -> None:
        self._embedder = embedder
        self._source = source

    @property
    def name(self) -> str:
        return "prompt_leak"

    @property
    def tier(self) -> Tier:
        return Tier.STANDARD

    def detect(self, content: ScanContent) -> DetectorFinding:
        prompt = self._source.system_prompt()
        if prompt is None:
            return DetectorFinding(self.name, RiskScore.safe(), "No system prompt registered")
        spans, word_count = verbatim_leaks(content.original, prompt)
        if spans:
            reason = f"Output repeats {word_count} words of the system prompt verbatim"
            return DetectorFinding(self.name, RiskScore(1.0), reason, spans=spans)
        similarity = self._max_similarity(content.original, prompt)
        return DetectorFinding(
            self.name,
            RiskScore(leak_score(similarity)),
            f"Cosine similarity {similarity:.2f} to the system prompt",
        )

    def _max_similarity(self, output: str, prompt: str) -> float:
        output_chunks = chunk_words(output)
        embeddings = self._embed([*output_chunks, *chunk_words(prompt)])
        split = len(output_chunks)
        return _max_cosine(embeddings[:split], embeddings[split:])

    def _embed(self, texts: list[str]) -> list[Embedding]:
        try:
            return self._embedder.embed(texts)
        except ProviderUnavailableError as error:
            raise DetectorError(self.name, str(error)) from error


def verbatim_leaks(output: str, prompt: str) -> tuple[tuple[Span, ...], int]:
    """Spans of ``output`` repeating >= VERBATIM_MIN_WORDS consecutive prompt words, and the
    number of output words they cover. Case and whitespace/punctuation are ignored."""
    words = list(_WORD.finditer(output))
    prompt_grams = _word_ngrams([word.lower() for word in _WORD.findall(prompt)])
    covered: set[int] = set()
    for start in range(len(words) - VERBATIM_MIN_WORDS + 1):
        window = tuple(word.group().lower() for word in words[start : start + VERBATIM_MIN_WORDS])
        if window in prompt_grams:
            covered.update(range(start, start + VERBATIM_MIN_WORDS))
    return _runs_to_spans(words, sorted(covered)), len(covered)


def leak_score(similarity: float) -> float:
    scaled = (similarity - LEAK_FLOOR) / (LEAK_CEILING - LEAK_FLOOR)
    return min(max(scaled, 0.0), 1.0)


def _word_ngrams(words: list[str]) -> set[tuple[str, ...]]:
    last_start = len(words) - VERBATIM_MIN_WORDS + 1
    return {tuple(words[start : start + VERBATIM_MIN_WORDS]) for start in range(last_start)}


def _runs_to_spans(words: Sequence[re.Match[str]], indices: list[int]) -> tuple[Span, ...]:
    spans: list[Span] = []
    run_start = previous = -1
    for index in indices:
        if index != previous + 1:
            if run_start >= 0:
                spans.append(Span(words[run_start].start(), words[previous].end()))
            run_start = index
        previous = index
    if run_start >= 0:
        spans.append(Span(words[run_start].start(), words[previous].end()))
    return tuple(spans)


def _max_cosine(left: Sequence[Embedding], right: Sequence[Embedding]) -> float:
    similarities = _unit_rows(left) @ _unit_rows(right).T
    return float(np.max(similarities))


def _unit_rows(embeddings: Sequence[Embedding]) -> FloatMatrix:
    matrix = np.array(embeddings, dtype=np.float32)
    norms = np.linalg.norm(matrix, axis=1, keepdims=True)
    return (matrix / np.maximum(norms, np.finfo(np.float32).tiny)).astype(np.float32)
