"""Interfaces the application layer depends on; adapters in outer layers implement them."""

from abc import ABC, abstractmethod

from promptshield.domain.models import ScanContent


class TextNormalizer(ABC):
    """Produces the normalised, origin-tracked copy of a text that detectors analyse."""

    @abstractmethod
    def normalize(self, text: str) -> ScanContent:
        """Return ``text`` together with its normalised form."""
