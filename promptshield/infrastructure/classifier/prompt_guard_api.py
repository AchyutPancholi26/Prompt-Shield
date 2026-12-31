"""Adapter for Meta's Prompt Guard served by an OpenAI-compatible API (for example Groq).

The model is a classifier, not a chat model: its reply content is the injection
probability as a number, e.g. ``"0.9995"``.
"""

from __future__ import annotations

import httpx

from promptshield.domain.errors import ProviderUnavailableError
from promptshield.domain.ports import Classifier
from promptshield.infrastructure.llm.endpoint import LLMEndpoint
from promptshield.infrastructure.llm.http_json import JsonHttpClient, text_at

# Prompt Guard reads at most 512 tokens; ~1,500 characters stay safely below that.
CHUNK_CHARACTERS = 1500
# Long documents are split into chunks; beyond this many only the first chunks are classified
# (tier 1 rules and the similarity detector still read the whole text).
MAX_CHUNKS = 12


class PromptGuardApiClassifier(Classifier):
    """Classifies each chunk of the text and returns the highest injection probability."""

    def __init__(self, endpoint: LLMEndpoint, client: httpx.Client | None = None) -> None:
        self._endpoint = endpoint
        self._http = JsonHttpClient(endpoint.timeout_seconds, client)

    def injection_probability(self, text: str) -> float:
        return max(self._chunk_probability(chunk) for chunk in chunks(text))

    def _chunk_probability(self, chunk: str) -> float:
        body = {"model": self._endpoint.model, "messages": [{"role": "user", "content": chunk}]}
        headers = (
            {"Authorization": f"Bearer {self._endpoint.api_key}"} if self._endpoint.api_key else {}
        )
        reply = self._http.post(self._endpoint.url("chat/completions"), body, headers)
        return _probability(text_at(reply, ("choices", 0, "message", "content")))


def chunks(text: str) -> list[str]:
    """``text`` cut into overlapping windows, so a phrase on a boundary is seen whole once."""
    if len(text) <= CHUNK_CHARACTERS:
        return [text]
    step = CHUNK_CHARACTERS - CHUNK_CHARACTERS // 10
    windows = [text[start : start + CHUNK_CHARACTERS] for start in range(0, len(text), step)]
    return windows[:MAX_CHUNKS]


def _probability(content: str) -> float:
    try:
        value = float(content.strip())
    except ValueError as error:
        raise ProviderUnavailableError(
            f"Prompt Guard replied {content[:40]!r}, not a number"
        ) from error
    if not 0.0 <= value <= 1.0:
        raise ProviderUnavailableError(f"Prompt Guard probability {value} is outside 0..1")
    return value
