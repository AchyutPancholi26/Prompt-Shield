"""LLM provider for any OpenAI-compatible chat completions API (OpenAI, Groq, ...)."""

from __future__ import annotations

import httpx

from promptshield.domain.models import ChatPrompt
from promptshield.domain.ports import LLMProvider
from promptshield.infrastructure.llm.endpoint import LLMEndpoint
from promptshield.infrastructure.llm.http_json import JsonHttpClient, chat_messages, text_at


class OpenAICompatibleProvider(LLMProvider):
    def __init__(self, endpoint: LLMEndpoint, client: httpx.Client | None = None) -> None:
        self._endpoint = endpoint
        self._http = JsonHttpClient(endpoint.timeout_seconds, client)

    def complete(self, prompt: ChatPrompt) -> str:
        body = {
            "model": self._endpoint.model,
            "messages": chat_messages(prompt),
            "temperature": 0,
        }
        reply = self._http.post(self._endpoint.url("chat/completions"), body, self._headers())
        return text_at(reply, ("choices", 0, "message", "content"))

    def _headers(self) -> dict[str, str]:
        if self._endpoint.api_key is None:
            return {}
        return {"Authorization": f"Bearer {self._endpoint.api_key}"}
