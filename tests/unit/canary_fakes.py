"""In-memory canary repository shared by canary unit tests."""

from collections.abc import Iterable

from promptshield.domain.models import CanaryToken
from promptshield.domain.ports import CanaryRepository


class InMemoryCanaryRepository(CanaryRepository):
    def __init__(self) -> None:
        self.tokens: dict[str, CanaryToken] = {}
        self.known_queries = 0

    def add(self, session_id: str, token: CanaryToken) -> None:
        self.tokens[session_id] = token

    def token_for(self, session_id: str) -> CanaryToken | None:
        return self.tokens.get(session_id)

    def known(self, candidates: Iterable[str]) -> set[str]:
        self.known_queries += 1
        issued = {token.value for token in self.tokens.values()}
        return set(candidates) & issued
