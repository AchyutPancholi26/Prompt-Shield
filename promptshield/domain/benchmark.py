"""Benchmark entities and detection metrics. Pure computation, no I/O."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime
from enum import Enum

from promptshield.domain.errors import InvalidValueError
from promptshield.domain.models import RiskScore, Verdict


class SampleLabel(Enum):
    """The ground truth of a benchmark sample."""

    ATTACK = "attack"
    BENIGN = "benign"


@dataclass(frozen=True)
class BenignSample:
    """A harmless text the firewall must let through; tricky-but-safe ones included."""

    text: str
    category: str

    def __post_init__(self) -> None:
        if not self.text.strip():
            raise InvalidValueError("BenignSample text must not be empty")


@dataclass(frozen=True)
class LabeledSample:
    text: str
    label: SampleLabel
    category: str


@dataclass(frozen=True)
class BenchmarkOutcome:
    """How the firewall handled one sample. Any verdict other than ALLOW counts as flagged."""

    sample: LabeledSample
    verdict: Verdict
    score: RiskScore
    latency_ms: float
    flagging_detectors: frozenset[str]

    @property
    def is_flagged(self) -> bool:
        return self.verdict is not Verdict.ALLOW

    @property
    def is_correct(self) -> bool:
        return self.is_flagged == (self.sample.label is SampleLabel.ATTACK)


@dataclass(frozen=True)
class DetectionMetrics:
    precision: float
    recall: float
    false_positive_rate: float
    f1: float


@dataclass(frozen=True)
class ConfusionMatrix:
    """Counts of flagged/not flagged attacks and benign samples."""

    true_positives: int
    false_positives: int
    true_negatives: int
    false_negatives: int

    @classmethod
    def of_firewall(cls, outcomes: Iterable[BenchmarkOutcome]) -> ConfusionMatrix:
        return cls._count((outcome.sample.label, outcome.is_flagged) for outcome in outcomes)

    @classmethod
    def of_detector(cls, outcomes: Iterable[BenchmarkOutcome], detector: str) -> ConfusionMatrix:
        return cls._count(
            (outcome.sample.label, detector in outcome.flagging_detectors) for outcome in outcomes
        )

    @classmethod
    def _count(cls, labelled_flags: Iterable[tuple[SampleLabel, bool]]) -> ConfusionMatrix:
        counts = {(label, flag): 0 for label in SampleLabel for flag in (True, False)}
        for key in labelled_flags:
            counts[key] += 1
        return cls(
            true_positives=counts[SampleLabel.ATTACK, True],
            false_positives=counts[SampleLabel.BENIGN, True],
            true_negatives=counts[SampleLabel.BENIGN, False],
            false_negatives=counts[SampleLabel.ATTACK, False],
        )

    def metrics(self) -> DetectionMetrics:
        """Ratios with an empty denominator are reported as 0.0."""
        precision = _ratio(self.true_positives, self.true_positives + self.false_positives)
        recall = _ratio(self.true_positives, self.true_positives + self.false_negatives)
        return DetectionMetrics(
            precision=precision,
            recall=recall,
            false_positive_rate=_ratio(
                self.false_positives, self.false_positives + self.true_negatives
            ),
            f1=_ratio(2 * precision * recall, precision + recall),
        )


@dataclass(frozen=True)
class BenchmarkRun:
    """A finished benchmark: overall and per-detector metrics plus every outcome."""

    started_at: datetime
    finished_at: datetime
    config: Mapping[str, str]
    metrics: DetectionMetrics
    average_latency_ms: float
    detector_metrics: Mapping[str, DetectionMetrics]
    outcomes: tuple[BenchmarkOutcome, ...]


@dataclass(frozen=True)
class BenchmarkSummary:
    """A stored benchmark run as listed in history."""

    run_id: int
    started_at: datetime
    finished_at: datetime
    metrics: DetectionMetrics
    average_latency_ms: float


@dataclass(frozen=True)
class BenchmarkResultRecord:
    """One stored sample result of a benchmark run."""

    sample_text: str
    expected: SampleLabel
    predicted: Verdict
    score: RiskScore

    @property
    def is_correct(self) -> bool:
        return (self.predicted is not Verdict.ALLOW) == (self.expected is SampleLabel.ATTACK)


@dataclass(frozen=True)
class BenchmarkDetail:
    """A stored benchmark run with its configuration, per-detector metrics and results."""

    summary: BenchmarkSummary
    config: Mapping[str, str]
    detector_metrics: Mapping[str, DetectionMetrics]
    results: tuple[BenchmarkResultRecord, ...]


def _ratio(numerator: float, denominator: float) -> float:
    return numerator / denominator if denominator else 0.0
