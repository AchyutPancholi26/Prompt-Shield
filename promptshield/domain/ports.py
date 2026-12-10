"""Interfaces the application layer depends on; adapters in outer layers implement them."""

from abc import ABC, abstractmethod
from collections.abc import Iterable

from promptshield.domain.models import AttackSample, ScanContent, ScanQuery, ScanRecord, ScanResult


class TextNormalizer(ABC):
    """Produces the normalised, origin-tracked copy of a text that detectors analyse."""

    @abstractmethod
    def normalize(self, text: str) -> ScanContent:
        """Return ``text`` together with its normalised form."""


class ScanRepository(ABC):
    """The audit log of every scan and its detector findings."""

    @abstractmethod
    def add(self, result: ScanResult) -> int:
        """Store ``result`` with its findings and return the new scan id."""

    @abstractmethod
    def recent(self, query: ScanQuery) -> list[ScanRecord]:
        """Return stored scans matching ``query``, newest first."""


class MessageRepository(ABC):
    """User messages per conversation session, oldest first."""

    @abstractmethod
    def add_user_message(self, session_id: str, content: str) -> None:
        """Append a user message to the session."""

    @abstractmethod
    def recent_user_messages(self, session_id: str, limit: int) -> list[str]:
        """Return the last ``limit`` user messages of the session, oldest first."""


class AttackSampleRepository(ABC):
    """The library of known attack samples."""

    @abstractmethod
    def add_new(self, samples: Iterable[AttackSample]) -> int:
        """Store samples whose text is not stored yet; return how many were added."""
