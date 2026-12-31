"""Use case: scan the model's response before it reaches the user."""

from __future__ import annotations

from promptshield.application.guard import Guard
from promptshield.domain.models import Direction, ScanRequest, ScanResult


class OutputGuard:
    """Scans responses for a leaked canary or system prompt and for personal data."""

    def __init__(self, guard: Guard) -> None:
        self._guard = guard

    def scan(self, response: str, session_id: str | None = None) -> ScanResult:
        return self._guard.scan(ScanRequest(response, Direction.OUTPUT, session_id=session_id))
