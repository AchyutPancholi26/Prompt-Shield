"""Adapter for sentence-transformers models (optional ``ml`` extra)."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from promptshield.domain.errors import ProviderUnavailableError
from promptshield.domain.models import Embedding
from promptshield.domain.ports import EmbeddingProvider
from promptshield.infrastructure.huggingface_output import silence_hugging_face


class SentenceTransformerEmbeddings(EmbeddingProvider):
    """Loads the model on first use, so commands that never embed never import torch."""

    def __init__(self, model_name: str) -> None:
        self._model_name = model_name
        self._model: Any = None

    def embed(self, texts: Sequence[str]) -> list[Embedding]:
        model = self._loaded_model()
        try:
            vectors = model.encode(list(texts), normalize_embeddings=True, convert_to_numpy=True)
        except Exception as error:  # third-party boundary: any model failure is "unavailable"
            raise ProviderUnavailableError(f"Embedding failed: {error}") from error
        return [tuple(vector.tolist()) for vector in vectors]

    def _loaded_model(self) -> Any:
        if self._model is None:
            self._model = _load(self._model_name)
        return self._model


def _load(model_name: str) -> Any:
    try:
        from sentence_transformers import SentenceTransformer  # noqa: PLC0415 - optional extra
    except ImportError as error:
        raise ProviderUnavailableError(
            'sentence-transformers is not installed; run: pip install -e ".[ml]"'
        ) from error
    try:
        silence_hugging_face()
        return SentenceTransformer(model_name)

    except Exception as error:  # download, file and torch errors alike
        raise ProviderUnavailableError(
            f"Cannot load embedding model {model_name}: {error}"
        ) from error
