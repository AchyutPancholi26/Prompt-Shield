"""Use case: issue one canary token per conversation session."""

from __future__ import annotations

from promptshield.domain.models import CanaryToken
from promptshield.domain.ports import CanaryRepository


class CanaryService:
    """Hands out the canary token of a session, creating it on first request.

    The app plants ``token.value`` in its system prompt; the output guard's
    ``CanaryLeakDetector`` then recognises it if the model ever repeats it.
    """

    def __init__(self, canaries: CanaryRepository) -> None:
        self._canaries = canaries

    def canary_for(self, session_id: str) -> CanaryToken:
        existing = self._canaries.token_for(session_id)
        if existing is not None:
            return existing
        token = CanaryToken.generate()
        self._canaries.add(session_id, token)
        return token
