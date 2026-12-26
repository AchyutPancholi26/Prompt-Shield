"""Entities and value objects shared by every layer of PromptShield."""

from __future__ import annotations

import re
import secrets
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field, replace
from datetime import datetime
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


MIN_RISK = 0.0
MAX_RISK = 1.0


@dataclass(frozen=True, order=True)
class RiskScore:
    """A probability-like risk value between 0.0 (safe) and 1.0 (malicious)."""

    value: float

    def __post_init__(self) -> None:
        if not MIN_RISK <= self.value <= MAX_RISK:
            raise InvalidValueError(
                f"RiskScore must be within [{MIN_RISK}, {MAX_RISK}], got {self.value}"
            )

    @classmethod
    def safe(cls) -> RiskScore:
        return cls(MIN_RISK)

    def is_below(self, threshold: float) -> bool:
        return self.value < threshold

    def is_above(self, threshold: float) -> bool:
        return self.value > threshold


@dataclass(frozen=True, order=True)
class Span:
    """A half-open character range ``[start, end)`` inside a text."""

    start: int
    end: int

    def __post_init__(self) -> None:
        if self.start < 0:
            raise InvalidValueError(f"Span start must be >= 0, got {self.start}")
        if self.end < self.start:
            raise InvalidValueError(f"Span end ({self.end}) must be >= start ({self.start})")

    def touches(self, other: Span) -> bool:
        return self.start <= other.end and other.start <= self.end


def merge_spans(spans: Iterable[Span]) -> tuple[Span, ...]:
    """Sorts spans and merges those that overlap or touch."""
    merged: list[Span] = []
    for span in sorted(spans):
        if merged and merged[-1].touches(span):
            merged[-1] = Span(merged[-1].start, max(merged[-1].end, span.end))
        else:
            merged.append(span)
    return tuple(merged)


@dataclass(frozen=True)
class TrackedText:
    """Text in which every character remembers the span of the original text it came from.

    Normalisation changes lengths (NFKC expansion, dropped invisible characters,
    appended decoded payloads). Tracking origins lets a match found in the
    normalised text be reported, highlighted and removed in the original text.
    """

    text: str
    origins: tuple[Span, ...]

    def __post_init__(self) -> None:
        if len(self.text) != len(self.origins):
            raise InvalidValueError(
                f"TrackedText needs one origin per character ({len(self.text)} chars, "
                f"{len(self.origins)} origins)"
            )

    @classmethod
    def from_original(cls, text: str) -> TrackedText:
        return cls(text, tuple(Span(index, index + 1) for index in range(len(text))))

    def origin_of(self, span: Span) -> Span:
        """The smallest original span covering every character of a non-empty ``span``."""
        origins = self.origins[span.start : span.end]
        return Span(min(o.start for o in origins), max(o.end for o in origins))


@dataclass(frozen=True)
class ScanContent:
    """What a detector analyses: the original text and its tracked, normalised copy."""

    original: str
    tracked: TrackedText

    @classmethod
    def unnormalized(cls, text: str) -> ScanContent:
        return cls(original=text, tracked=TrackedText.from_original(text))

    @property
    def normalized(self) -> str:
        return self.tracked.text

    def original_span(self, normalized_span: Span) -> Span:
        """Translates a span of the normalised text into the span of the original it came from."""
        if normalized_span.start >= min(normalized_span.end, len(self.tracked.origins)):
            position = self._original_position(normalized_span.start)
            return Span(position, position)
        return self.tracked.origin_of(normalized_span)

    def _original_position(self, normalized_index: int) -> int:
        if normalized_index < len(self.tracked.origins):
            return self.tracked.origins[normalized_index].start
        return len(self.original)


@dataclass(frozen=True)
class DetectorFinding:
    """The result of one detector analysing one text.

    ``spans`` always index into the *original* text. ``latency_ms`` is filled in
    by the pipeline, not by the detector.
    """

    detector_name: str
    score: RiskScore
    reason: str
    spans: tuple[Span, ...] = field(default=())
    latency_ms: float = 0.0

    @classmethod
    def clean(cls, detector_name: str) -> DetectorFinding:
        return cls(detector_name=detector_name, score=RiskScore.safe(), reason="No match")

    def with_latency(self, latency_ms: float) -> DetectorFinding:
        return replace(self, latency_ms=latency_ms)


@dataclass(frozen=True)
class DetectorFailure:
    """A detector that raised an error during a scan; the scan continued without it."""

    detector_name: str
    reason: str
    latency_ms: float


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


@dataclass(frozen=True)
class ScanResult:
    """The outcome of scanning one text: the verdict and the evidence behind it.

    ``sanitized_text`` is present only when the verdict is ``SANITIZE``; ``scan_id``
    once the scan has been stored in the audit log.
    """

    request: ScanRequest
    normalized_text: str
    score: RiskScore
    verdict: Verdict
    policy_profile: str
    findings: tuple[DetectorFinding, ...]
    failures: tuple[DetectorFailure, ...]
    tiers_run: tuple[Tier, ...]
    total_latency_ms: float
    sanitized_text: str | None = None
    scan_id: int | None = None

    @property
    def is_blocked(self) -> bool:
        return self.verdict is Verdict.BLOCK

    @property
    def matched_spans(self) -> tuple[Span, ...]:
        return merge_spans(spans_of(self.findings))


def spans_of(findings: Iterable[DetectorFinding]) -> Iterator[Span]:
    """Every span of every finding, in order, as one flat sequence."""
    return (span for finding in findings for span in finding.spans)


Embedding = tuple[float, ...]
"""A text embedding vector. Plain floats keep the domain free of numerical libraries."""


@dataclass(frozen=True)
class KnownAttack:
    """An attack sample from the library together with its embedding."""

    text: str
    embedding: Embedding


@dataclass(frozen=True)
class ChatPrompt:
    """A two-message prompt for an LLM: trusted instructions and the content to work on."""

    system: str
    user: str


# A detector "matched" a model response when its score reaches this value; the
# output policy then decides the verdict from the names of the matched detectors.
OUTPUT_MATCH_SCORE = 0.5


@dataclass(frozen=True)
class CanaryToken:
    """A random marker the app plants in its system prompt; seeing it in output proves a leak."""

    PREFIX = "pscanary-"
    PATTERN = re.compile(r"pscanary-[0-9a-f]{16}")

    value: str

    def __post_init__(self) -> None:
        if not self.PATTERN.fullmatch(self.value):
            raise InvalidValueError(f"Not a canary token: {self.value!r}")

    @classmethod
    def generate(cls) -> CanaryToken:
        return cls(cls.PREFIX + secrets.token_hex(8))


class SampleSource(Enum):
    """Where a known attack sample came from."""

    SEED = "seed"
    RED_TEAM = "red_team"
    IMPORTED = "imported"


@dataclass(frozen=True)
class AttackSample:
    """A known prompt injection text, kept in the attack library."""

    text: str
    category: str
    source: SampleSource

    def __post_init__(self) -> None:
        if not self.text.strip():
            raise InvalidValueError("AttackSample text must not be empty")


@dataclass(frozen=True)
class ScanRecord:
    """A scan as stored in the audit log: what was scanned, the verdict and the findings."""

    scan_id: int
    created_at: datetime
    session_id: str | None
    direction: Direction
    original_text: str
    normalized_text: str
    score: RiskScore
    verdict: Verdict
    policy_profile: str
    tiers_run: tuple[Tier, ...]
    total_latency_ms: float
    findings: tuple[DetectorFinding, ...]

    @property
    def matched_spans(self) -> tuple[Span, ...]:
        return merge_spans(spans_of(self.findings))


DEFAULT_SCAN_LIMIT = 20


@dataclass(frozen=True)
class ScanQuery:
    """Which stored scans to list: newest first, optionally filtered, skipping ``offset``."""

    limit: int = DEFAULT_SCAN_LIMIT
    verdict: Verdict | None = None
    direction: Direction | None = None
    offset: int = 0

    def __post_init__(self) -> None:
        if self.limit < 1:
            raise InvalidValueError(f"ScanQuery limit must be >= 1, got {self.limit}")
        if self.offset < 0:
            raise InvalidValueError(f"ScanQuery offset must be >= 0, got {self.offset}")


@dataclass(frozen=True)
class StoredAttackSample:
    """An attack sample as kept in the library, with its id for management."""

    sample_id: int
    text: str
    category: str
    source: SampleSource
    created_at: datetime
