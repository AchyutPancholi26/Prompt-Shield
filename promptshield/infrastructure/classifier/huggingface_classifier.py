"""Adapter for a Hugging Face prompt injection classifier (optional ``ml`` extra)."""

from __future__ import annotations

import importlib.util
from typing import Any

from promptshield.domain.errors import ProviderUnavailableError
from promptshield.domain.ports import Classifier
from promptshield.infrastructure.huggingface_output import silence_hugging_face

INJECTION_LABEL = "INJECTION"


class HuggingFaceInjectionClassifier(Classifier):
    """Runs a text-classification pipeline whose labels include ``INJECTION``.

    The model loads on first use. Texts longer than the model's limit are
    truncated, so an injection at the very end of a long document may be missed.
    """

    def __init__(self, model_name: str) -> None:
        self._model_name = model_name
        self._pipeline: Any = None

    @staticmethod
    def is_installed() -> bool:
        return importlib.util.find_spec("transformers") is not None

    def injection_probability(self, text: str) -> float:
        try:
            predictions = self._loaded_pipeline()(text, truncation=True, top_k=None)
        except ProviderUnavailableError:
            raise
        except Exception as error:  # third-party boundary: any model failure is "unavailable"
            raise ProviderUnavailableError(f"Classifier failed: {error}") from error
        return _injection_score(predictions)

    def _loaded_pipeline(self) -> Any:
        if self._pipeline is None:
            self._pipeline = _load(self._model_name)
        return self._pipeline


def _injection_score(predictions: list[dict[str, Any]]) -> float:
    scores = {str(p["label"]).upper(): float(p["score"]) for p in predictions}
    if INJECTION_LABEL not in scores:
        raise ProviderUnavailableError(f"Classifier labels {sorted(scores)} lack {INJECTION_LABEL}")
    return scores[INJECTION_LABEL]


def _load(model_name: str) -> Any:
    try:
        from transformers import pipeline  # noqa: PLC0415 - optional extra
    except ImportError as error:
        raise ProviderUnavailableError(
            'transformers is not installed; run: pip install -e ".[ml]"'
        ) from error
    try:
        silence_hugging_face()
        return pipeline("text-classification", model=model_name)

    except Exception as error:  # download, file and torch errors alike
        raise ProviderUnavailableError(f"Cannot load classifier {model_name}: {error}") from error
