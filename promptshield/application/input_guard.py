"""Use case: scan user messages and retrieved documents before they reach the model."""

from __future__ import annotations

from promptshield.application.guard import Guard
from promptshield.domain.models import Direction, ScanRequest, ScanResult


class InputGuard:
    """Scans user messages with the chat profile and documents with the stricter one."""

    def __init__(self, messages: Guard, documents: Guard) -> None:
        self._messages = messages
        self._documents = documents

    def scan(self, text: str, session_id: str | None = None) -> ScanResult:
        """Scan a user message; within a session, recent messages are also scanned together."""
        return self._messages.scan(ScanRequest(text, Direction.INPUT, session_id=session_id))

    def scan_document(self, text: str, source: str | None = None) -> ScanResult:
        """Scan retrieved content (indirect injection), e.g. a RAG chunk from ``source``."""
        return self._documents.scan(ScanRequest(text, Direction.DOCUMENT, source=source))
