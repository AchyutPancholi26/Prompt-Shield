import json
from collections.abc import Callable

import httpx
import pytest

from promptshield.domain.errors import ProviderUnavailableError
from promptshield.domain.models import ChatPrompt
from promptshield.infrastructure.llm.endpoint import LLMEndpoint
from promptshield.infrastructure.llm.ollama import OllamaProvider

PROMPT = ChatPrompt(system="classify", user="hello")
Handler = Callable[[httpx.Request], httpx.Response]


def _provider(handler: Handler) -> OllamaProvider:
    endpoint = LLMEndpoint("http://localhost:11434", "llama3.1:8b")
    return OllamaProvider(endpoint, httpx.Client(transport=httpx.MockTransport(handler)))


def _reply(content: str) -> Handler:
    return lambda request: httpx.Response(200, json={"message": {"content": content}})


def test_returns_the_message_content() -> None:
    assert _provider(_reply('{"ok": true}')).complete(PROMPT) == '{"ok": true}'


def test_posts_non_streaming_json_mode_chat_request() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return _reply("x")(request)

    _provider(handler).complete(PROMPT)

    assert str(seen[0].url) == "http://localhost:11434/api/chat"
    assert json.loads(seen[0].content) == {
        "model": "llama3.1:8b",
        "messages": [
            {"role": "system", "content": "classify"},
            {"role": "user", "content": "hello"},
        ],
        "stream": False,
        "format": "json",
        "options": {"temperature": 0},
    }
    assert "Authorization" not in seen[0].headers


def test_error_status_raises_provider_unavailable() -> None:
    provider = _provider(lambda request: httpx.Response(404, json={"error": "model not found"}))

    with pytest.raises(ProviderUnavailableError, match="HTTP 404"):
        provider.complete(PROMPT)


def test_transport_error_raises_provider_unavailable() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("timed out", request=request)

    with pytest.raises(ProviderUnavailableError, match="unreachable"):
        _provider(handler).complete(PROMPT)


def test_invalid_json_raises_provider_unavailable() -> None:
    provider = _provider(lambda request: httpx.Response(200, text="not json"))

    with pytest.raises(ProviderUnavailableError, match="invalid JSON"):
        provider.complete(PROMPT)


def test_missing_message_content_raises_provider_unavailable() -> None:
    provider = _provider(lambda request: httpx.Response(200, json={"done": True}))

    with pytest.raises(ProviderUnavailableError, match=r"message\.content"):
        provider.complete(PROMPT)
