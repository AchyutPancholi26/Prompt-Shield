from collections.abc import Sequence
from typing import Any

import numpy as np
import pytest

from promptshield.domain.errors import ProviderUnavailableError
from promptshield.infrastructure.embeddings import sentence_transformer_embeddings as module
from promptshield.infrastructure.embeddings.sentence_transformer_embeddings import (
    SentenceTransformerEmbeddings,
)


class FakeModel:
    def __init__(self) -> None:
        self.loads = 0

    def encode(self, texts: Sequence[str], **_options: Any) -> Any:
        return np.array([[float(len(text)), 0.5] for text in texts], dtype=np.float32)


class BrokenModel:
    def encode(self, texts: Sequence[str], **_options: Any) -> Any:
        raise RuntimeError("CUDA exploded")


def _patch_loader(monkeypatch: pytest.MonkeyPatch, model: object) -> list[str]:
    loaded: list[str] = []

    def load(model_name: str) -> object:
        loaded.append(model_name)
        return model

    monkeypatch.setattr(module, "_load", load)
    return loaded


def test_returns_one_float_tuple_per_text(monkeypatch: pytest.MonkeyPatch) -> None:
    _patch_loader(monkeypatch, FakeModel())

    embeddings = SentenceTransformerEmbeddings("m").embed(["ab", "abc"])

    assert embeddings == [(2.0, 0.5), (3.0, 0.5)]


def test_loads_the_model_once(monkeypatch: pytest.MonkeyPatch) -> None:
    loaded = _patch_loader(monkeypatch, FakeModel())
    embeddings = SentenceTransformerEmbeddings("m")

    embeddings.embed(["a"])
    embeddings.embed(["b"])

    assert loaded == ["m"]


def test_turns_model_failure_into_provider_unavailable(monkeypatch: pytest.MonkeyPatch) -> None:
    _patch_loader(monkeypatch, BrokenModel())

    with pytest.raises(ProviderUnavailableError, match="CUDA exploded"):
        SentenceTransformerEmbeddings("m").embed(["a"])
