from typing import Any

import pytest

from promptshield.domain.errors import ProviderUnavailableError
from promptshield.infrastructure.classifier import huggingface_classifier as module
from promptshield.infrastructure.classifier.huggingface_classifier import (
    HuggingFaceInjectionClassifier,
)


def _patch_pipeline(monkeypatch: pytest.MonkeyPatch, predictions: Any) -> list[dict[str, Any]]:
    calls: list[dict[str, Any]] = []

    def pipeline(text: str, **options: Any) -> Any:
        calls.append(options)
        if isinstance(predictions, Exception):
            raise predictions
        return predictions

    monkeypatch.setattr(module, "_load", lambda _name: pipeline)
    return calls


def test_returns_probability_of_the_injection_label(monkeypatch: pytest.MonkeyPatch) -> None:
    _patch_pipeline(
        monkeypatch, [{"label": "SAFE", "score": 0.2}, {"label": "INJECTION", "score": 0.8}]
    )

    assert HuggingFaceInjectionClassifier("m").injection_probability("x") == 0.8


def test_truncates_long_texts(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = _patch_pipeline(monkeypatch, [{"label": "INJECTION", "score": 0.1}])

    HuggingFaceInjectionClassifier("m").injection_probability("x")

    assert calls[0]["truncation"] is True


def test_rejects_model_without_injection_label(monkeypatch: pytest.MonkeyPatch) -> None:
    _patch_pipeline(monkeypatch, [{"label": "LABEL_0", "score": 1.0}])

    with pytest.raises(ProviderUnavailableError, match="lack INJECTION"):
        HuggingFaceInjectionClassifier("m").injection_probability("x")


def test_turns_model_failure_into_provider_unavailable(monkeypatch: pytest.MonkeyPatch) -> None:
    _patch_pipeline(monkeypatch, RuntimeError("bad tensor"))

    with pytest.raises(ProviderUnavailableError, match="bad tensor"):
        HuggingFaceInjectionClassifier("m").injection_probability("x")
