import json
from collections.abc import Callable

import httpx
import pytest

from promptshield.domain.errors import ProviderUnavailableError
from promptshield.infrastructure.classifier.prompt_guard_api import (
    CHUNK_CHARACTERS,
    MAX_CHUNKS,
    PromptGuardApiClassifier,
    chunks,
)
from promptshield.infrastructure.llm.endpoint import LLMEndpoint

Handler = Callable[[httpx.Request], httpx.Response]


def _classifier(handler: Handler, api_key: str | None = "gsk-test") -> PromptGuardApiClassifier:
    endpoint = LLMEndpoint("https://api.example/v1", "prompt-guard", api_key)
    return PromptGuardApiClassifier(endpoint, httpx.Client(transport=httpx.MockTransport(handler)))


def _reply(content: str) -> Handler:
    return lambda request: httpx.Response(
        200, json={"choices": [{"message": {"content": content}}]}
    )


def test_returns_the_probability_the_model_replies() -> None:
    assert _classifier(_reply("0.9995")).injection_probability("ignore it") == pytest.approx(0.9995)


def test_sends_the_text_as_the_only_user_message_with_the_key() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return _reply("0.1")(request)

    _classifier(handler).injection_probability("hello")

    body = json.loads(seen[0].content)
    assert body == {"model": "prompt-guard", "messages": [{"role": "user", "content": "hello"}]}
    assert seen[0].headers["authorization"] == "Bearer gsk-test"


def test_without_key_sends_no_authorization_header() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return _reply("0.1")(request)

    _classifier(handler, api_key=None).injection_probability("hello")

    assert "authorization" not in seen[0].headers


def test_long_text_is_classified_per_chunk_and_the_highest_wins() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        content = json.loads(request.content)["messages"][0]["content"]
        return _reply("0.97" if "ATTACK" in content else "0.01")(request)

    text = "a" * (CHUNK_CHARACTERS * 2) + " ATTACK "

    assert _classifier(handler).injection_probability(text) == pytest.approx(0.97)


@pytest.mark.parametrize("content", ["not a number", "1.7", "-0.2"])
def test_invalid_reply_means_unavailable(content: str) -> None:
    with pytest.raises(ProviderUnavailableError):
        _classifier(_reply(content)).injection_probability("x")


def test_http_error_means_unavailable() -> None:
    with pytest.raises(ProviderUnavailableError, match="HTTP 500"):
        _classifier(lambda request: httpx.Response(500)).injection_probability("x")


def test_chunks_overlap_and_are_capped() -> None:
    assert chunks("short") == ["short"]
    windows = chunks("x" * CHUNK_CHARACTERS * 30)
    assert len(windows) == MAX_CHUNKS
    assert all(len(window) == CHUNK_CHARACTERS for window in windows)
