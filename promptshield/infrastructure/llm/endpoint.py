"""Connection details of one LLM HTTP endpoint."""

from dataclasses import dataclass


@dataclass(frozen=True)
class LLMEndpoint:
    base_url: str
    model: str
    api_key: str | None = None
    timeout_seconds: float = 20.0

    def url(self, path: str) -> str:
        return f"{self.base_url.rstrip('/')}/{path.lstrip('/')}"
