"""JSON-over-HTTP plumbing shared by the LLM providers; failures become ProviderUnavailableError."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

import httpx

from promptshield.domain.errors import ProviderUnavailableError
from promptshield.domain.models import ChatPrompt


class JsonHttpClient:
    """Posts JSON and returns the decoded JSON reply."""

    def __init__(self, timeout_seconds: float, client: httpx.Client | None = None) -> None:
        self._timeout_seconds = timeout_seconds
        self._client = client or httpx.Client()

    def post(self, url: str, body: Mapping[str, Any], headers: Mapping[str, str]) -> Any:
        try:
            response = self._client.post(
                url, json=body, headers=headers, timeout=self._timeout_seconds
            )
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
