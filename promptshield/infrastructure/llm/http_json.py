"""JSON-over-HTTP plumbing shared by the LLM providers; failures become ProviderUnavailableError."""

from __future__ import annotations

import time
from collections.abc import Mapping
from typing import Any

import httpx

from promptshield.domain.errors import ProviderUnavailableError
from promptshield.domain.models import ChatPrompt

TOO_MANY_REQUESTS = 429
# Rate-limited calls are retried this often, waiting as the server asks (capped).
RATE_LIMIT_RETRIES = 3
MAX_RETRY_WAIT_SECONDS = 4.0


class JsonHttpClient:
    """Posts JSON and returns the decoded JSON reply."""

    def __init__(self, timeout_seconds: float, client: httpx.Client | None = None) -> None:
        self._timeout_seconds = timeout_seconds
        self._client = client or httpx.Client()

    def post(self, url: str, body: Mapping[str, Any], headers: Mapping[str, str]) -> Any:
        try:
            response = self._post_with_retries(url, body, headers)
            response.raise_for_status()
            return response.json()
        except httpx.HTTPStatusError as error:
            status = error.response.status_code
            raise ProviderUnavailableError(f"LLM at {url} returned HTTP {status}") from error
        except httpx.HTTPError as error:
            # The error type only: messages could echo request details.
            reason = type(error).__name__
            raise ProviderUnavailableError(f"LLM at {url} is unreachable ({reason})") from error
        except ValueError as error:
            raise ProviderUnavailableError(f"LLM at {url} returned invalid JSON") from error

    def _post_with_retries(
        self, url: str, body: Mapping[str, Any], headers: Mapping[str, str]
    ) -> httpx.Response:
        for _ in range(RATE_LIMIT_RETRIES):
            response = self._client.post(
                url, json=body, headers=headers, timeout=self._timeout_seconds
            )
            if response.status_code != TOO_MANY_REQUESTS:
                return response
            time.sleep(_retry_wait(response))
        return self._client.post(url, json=body, headers=headers, timeout=self._timeout_seconds)


def _retry_wait(response: httpx.Response) -> float:
    try:
        requested = float(response.headers.get("retry-after", "1"))
    except ValueError:
        requested = 1.0
    return min(max(requested, 0.0), MAX_RETRY_WAIT_SECONDS)


def chat_messages(prompt: ChatPrompt) -> list[dict[str, str]]:
    return [
        {"role": "system", "content": prompt.system},
        {"role": "user", "content": prompt.user},
    ]


def text_at(payload: Any, path: tuple[str | int, ...]) -> str:
    """The string found by following ``path`` through nested JSON objects and arrays."""
    node = payload
    try:
        for key in path:
            node = node[key]
    except (KeyError, IndexError, TypeError) as error:
        raise ProviderUnavailableError(f"LLM reply has no {_dotted(path)}") from error
    if not isinstance(node, str):
        raise ProviderUnavailableError(f"LLM reply field {_dotted(path)} is not text")
    return node


def _dotted(path: tuple[str | int, ...]) -> str:
    return ".".join(str(key) for key in path)
