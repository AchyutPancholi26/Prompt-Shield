import json
from collections.abc import Callable

import httpx
import pytest

from promptshield.domain.errors import ProviderUnavailableError
from promptshield.domain.models import ChatPrompt
from promptshield.infrastructure.llm.endpoint import LLMEndpoint
from promptshield.infrastructure.llm.openai_compatible import OpenAICompatibleProvider

PROMPT = ChatPrompt(system="classify", user="hello")
API_KEY = "sk-secret-123"
Handler = Callable[[httpx.Request], httpx.Response]


def _provider(handler: Handler, api_key: str | None = API_KEY) -> OpenAICompatibleProvider:
    endpoint = LLMEndpoint("https://llm.example/v1/", "test-model", api_key)
    return OpenAICompatibleProvider(endpoint, httpx.Client(transport=httpx.MockTransport(handler)))


def _reply(content: str) -> Handler:
    payload = {"choices": [{"message": {"content": content}}]}
    return lambda request: httpx.Response(200, json=payload)


def test_returns_the_first_choice_content() -> None:
    assert _provider(_reply('{"ok": true}')).complete(PROMPT) == '{"ok": true}'


def test_posts_model_messages_and_zero_temperature_to_chat_completions() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return _reply("x")(request)

    _provider(handler).complete(PROMPT)

    assert str(seen[0].url) == "https://llm.example/v1/chat/completions"
    assert json.loads(seen[0].content) == {
        "model": "test-model",
        "messages": [
            {"role": "system", "content": "classify"},
            {"role": "user", "content": "hello"},
        ],
        "temperature": 0,
    }


def test_sends_bearer_token_when_api_key_is_set() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return _reply("x")(request)

    _provider(handler).complete(PROMPT)

    assert seen[0].headers["Authorization"] == f"Bearer {API_KEY}"


def test_sends_no_authorization_header_without_api_key() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return _reply("x")(request)

    _provider(handler, api_key=None).complete(PROMPT)

    assert "Authorization" not in seen[0].headers


def test_error_status_raises_provider_unavailable_without_leaking_the_key() -> None:
    provider = _provider(lambda request: httpx.Response(401, text=f"bad key {API_KEY}"))

    with pytest.raises(ProviderUnavailableError, match="HTTP 401") as raised:
        provider.complete(PROMPT)

    assert API_KEY not in str(raised.value)


def test_transport_error_raises_provider_unavailable() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused", request=request)

    with pytest.raises(ProviderUnavailableError, match="unreachable"):
        _provider(handler).complete(PROMPT)


def test_invalid_json_raises_provider_unavailable() -> None:
    provider = _provider(lambda request: httpx.Response(200, text="<html>oops</html>"))

    with pytest.raises(ProviderUnavailableError, match="invalid JSON"):
        provider.complete(PROMPT)


@pytest.mark.parametrize(
    "payload",
    [
        {},
        {"choices": []},
        {"choices": [{"message": {}}]},
        {"choices": [{"message": {"content": 1}}]},
    ],
)
def test_missing_or_wrong_reply_fields_raise_provider_unavailable(payload: object) -> None:
    provider = _provider(lambda request: httpx.Response(200, json=payload))

    with pytest.raises(ProviderUnavailableError, match=r"choices\.0\.message\.content"):
        provider.complete(PROMPT)
