"""The abstraction every concrete detector implements."""

from abc import ABC, abstractmethod

from promptshield.domain.models import DetectorFinding, ScanContent, Tier


class Detector(ABC):
    """Analyses text and reports how likely it is to contain an attack.

    Implementations must be stateless with respect to a single scan so the
    pipeline can run them in any order. A detector that cannot do its job
    raises ``DetectorError``; the pipeline decides whether that is fatal.
    """

    @property
    @abstractmethod
    def name(self) -> str:
        """A stable, unique identifier used in findings, logs and policies."""

    @property
    @abstractmethod
    def tier(self) -> Tier:
        """The cost tier this detector belongs to."""

    @abstractmethod
    def detect(self, content: ScanContent) -> DetectorFinding:
        """Analyse ``content`` and return a finding (score 0.0 when nothing matched)."""
