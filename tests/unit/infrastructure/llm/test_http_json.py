import httpx
import pytest

from promptshield.domain.errors import ProviderUnavailableError
from promptshield.infrastructure.llm.http_json import (
    MAX_RETRY_WAIT_SECONDS,
    RATE_LIMIT_RETRIES,
    JsonHttpClient,
)


@pytest.fixture(autouse=True)
def _no_sleep(monkeypatch: pytest.MonkeyPatch) -> list[float]:
    waits: list[float] = []
    monkeypatch.setattr("promptshield.infrastructure.llm.http_json.time.sleep", waits.append)
    return waits


def _client(statuses: list[int], headers: dict[str, str] | None = None) -> JsonHttpClient:
    def handler(request: httpx.Request) -> httpx.Response:
        status = statuses.pop(0) if len(statuses) > 1 else statuses[0]
        return httpx.Response(status, json={"ok": True}, headers=headers or {})

    return JsonHttpClient(5.0, httpx.Client(transport=httpx.MockTransport(handler)))


def test_rate_limited_call_is_retried_until_it_succeeds(_no_sleep: list[float]) -> None:
    client = _client([429, 429, 200], {"retry-after": "2"})

    assert client.post("https://x/y", {}, {}) == {"ok": True}
    assert _no_sleep == [2.0, 2.0]


def test_wait_is_capped_and_invalid_headers_wait_one_second(_no_sleep: list[float]) -> None:
    _client([429, 200], {"retry-after": "60"}).post("https://x/y", {}, {})
    _client([429, 200], {"retry-after": "soon"}).post("https://x/y", {}, {})

    assert _no_sleep == [MAX_RETRY_WAIT_SECONDS, 1.0]


def test_persistent_rate_limit_becomes_unavailable(_no_sleep: list[float]) -> None:
    with pytest.raises(ProviderUnavailableError, match="HTTP 429"):
        _client([429]).post("https://x/y", {}, {})

    assert len(_no_sleep) == RATE_LIMIT_RETRIES
