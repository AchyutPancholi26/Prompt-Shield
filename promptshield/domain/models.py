"""Entities and value objects shared by every layer of PromptShield."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum, IntEnum

from promptshield.domain.errors import InvalidValueError


class Verdict(Enum):
    """What the firewall decides to do with a scanned text."""

    ALLOW = "allow"
    SANITIZE = "sanitize"
    BLOCK = "block"


class Direction(Enum):
    """Where the scanned text comes from."""

    INPUT = "input"
    OUTPUT = "output"
    DOCUMENT = "document"


class Tier(IntEnum):
    """Cost class of a detector; cheaper tiers run first."""

    FAST = 1
    STANDARD = 2
    EXPENSIVE = 3


@dataclass(frozen=True, order=True)
class RiskScore:
    """A probability-like risk value between 0.0 (safe) and 1.0 (malicious)."""

    value: float

    def __post_init__(self) -> None:
        if not 0.0 <= self.value <= 1.0:
            raise InvalidValueError(f"RiskScore must be within [0.0, 1.0], got {self.value}")

    @classmethod
    def safe(cls) -> RiskScore:
        return cls(0.0)

    def is_below(self, threshold: float) -> bool:
        return self.value < threshold

    def is_above(self, threshold: float) -> bool:
        return self.value > threshold


@dataclass(frozen=True)
class Span:
    """A half-open character range ``[start, end)`` inside a text."""

    start: int
    end: int

    def __post_init__(self) -> None:
        if self.start < 0:
            raise InvalidValueError(f"Span start must be >= 0, got {self.start}")
        if self.end < self.start:
            raise InvalidValueError(f"Span end ({self.end}) must be >= start ({self.start})")


@dataclass(frozen=True)
class ScanContent:
    """The text a detector analyses: the original and its normalised copy."""

    original: str
    normalized: str


@dataclass(frozen=True)
class DetectorFinding:
    """The result of one detector analysing one text."""

    detector_name: str
    score: RiskScore
    reason: str
    spans: tuple[Span, ...] = field(default=())

    @classmethod
    def clean(cls, detector_name: str) -> DetectorFinding:
        return cls(detector_name=detector_name, score=RiskScore.safe(), reason="No match")


@dataclass(frozen=True)
class ScanRequest:
    """A request to scan one piece of text."""

    text: str
    direction: Direction
    session_id: str | None = None
    source: str | None = None

    def __post_init__(self) -> None:
        if not self.text.strip():
            raise InvalidValueError("ScanRequest text must not be empty")
