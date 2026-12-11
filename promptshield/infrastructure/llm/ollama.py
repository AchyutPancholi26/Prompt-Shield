"""LLM provider for a local Ollama server."""

from __future__ import annotations

import httpx

from promptshield.domain.models import ChatPrompt
from promptshield.domain.ports import LLMProvider
from promptshield.infrastructure.llm.endpoint import LLMEndpoint
from promptshield.infrastructure.llm.http_json import JsonHttpClient, chat_messages, text_at


class OllamaProvider(LLMProvider):
    def __init__(self, endpoint: LLMEndpoint, client: httpx.Client | None = None) -> None:
        self._endpoint = endpoint
        self._http = JsonHttpClient(endpoint.timeout_seconds, client)

    def complete(self, prompt: ChatPrompt) -> str:
        body = {
            "model": self._endpoint.model,
            "messages": chat_messages(prompt),
            "stream": False,
            # Ollama constrains the reply to valid JSON; every caller here expects JSON.
            "format": "json",
            "options": {"temperature": 0},
        }
        reply = self._http.post(self._endpoint.url("api/chat"), body, {})
        return text_at(reply, ("message", "content"))
