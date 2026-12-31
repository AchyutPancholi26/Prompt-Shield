"""The system prompt registered by the protected app, kept in memory for leak detection."""

from __future__ import annotations

from promptshield.domain.errors import InvalidValueError
from promptshield.domain.ports import SystemPromptSource


class RegisteredSystemPrompt(SystemPromptSource):
    """Holds the one system prompt the app registered; registering again replaces it."""

    def __init__(self) -> None:
        self._prompt: str | None = None

    def register(self, prompt: str) -> None:
        if not prompt.strip():
            raise InvalidValueError("System prompt must not be empty")
        self._prompt = prompt

    def system_prompt(self) -> str | None:
        return self._prompt
