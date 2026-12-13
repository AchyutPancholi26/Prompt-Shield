"""The tiered scan pipeline: normalise, then run detector tiers from cheap to expensive."""

from __future__ import annotations

import logging
from collections.abc import Iterable, Sequence
from dataclasses import dataclass

from promptshield.application.score_aggregator import ScoreAggregator
from promptshield.application.stopwatch import Stopwatch
from promptshield.domain.detectors import Detector
from promptshield.domain.errors import DetectorError
from promptshield.domain.models import (
    DetectorFailure,
    DetectorFinding,
    RiskScore,
    ScanContent,
    Tier,
)
from promptshield.domain.policy import TierThresholds
from promptshield.domain.ports import TextNormalizer

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class ScanAnalysis:
    """Everything the pipeline learned about one text, before any policy is applied."""

    content: ScanContent
    score: RiskScore
    findings: tuple[DetectorFinding, ...]
    failures: tuple[DetectorFailure, ...]
    tiers_run: tuple[Tier, ...]

    @property
    def normalized_text(self) -> str:
        return self.content.normalized


class DetectorTiers:
    """Groups detectors by cost tier and decides when a score makes further tiers unnecessary."""

    def __init__(self, detectors: Iterable[Detector], thresholds: TierThresholds) -> None:
        self._groups: dict[Tier, list[Detector]] = {}
        for detector in detectors:
            self._groups.setdefault(detector.tier, []).append(detector)
        self._thresholds = thresholds

    @property
    def detector_names(self) -> tuple[str, ...]:
        return tuple(detector.name for _, group in self.cheapest_first() for detector in group)

    def cheapest_first(self) -> list[tuple[Tier, Sequence[Detector]]]:
        return sorted(self._groups.items())

    def is_decisive_after(self, tier: Tier, score: RiskScore) -> bool:
        return self._thresholds.is_decisive_after(tier, score)


class ScanPipeline:
    """Runs detector tiers in order, stopping as soon as the combined score is decisive.

    A detector that raises ``DetectorError`` is recorded as a failure and the
    scan continues with the remaining detectors (fail-safe).
    """

    def __init__(
        self, normalizer: TextNormalizer, tiers: DetectorTiers, aggregator: ScoreAggregator
    ) -> None:
        self._normalizer = normalizer
        self._tiers = tiers
        self._aggregator = aggregator

    @property
    def detector_names(self) -> tuple[str, ...]:
        return self._tiers.detector_names

    def analyze(self, text: str) -> ScanAnalysis:

        content = self._normalizer.normalize(text)
        progress = _ScanProgress()
        for tier, detectors in self._tiers.cheapest_first():
            progress.record_tier(tier, [_run_detector(detector, content) for detector in detectors])
            if self._tiers.is_decisive_after(tier, self._aggregator.aggregate(progress.findings)):
                break
        return progress.to_analysis(content, self._aggregator.aggregate(progress.findings))


class _ScanProgress:
    """Collects detector outcomes tier by tier while the pipeline runs."""

    def __init__(self) -> None:
        self.findings: list[DetectorFinding] = []
        self.failures: list[DetectorFailure] = []
        self.tiers_run: list[Tier] = []

    def record_tier(self, tier: Tier, outcomes: list[DetectorFinding | DetectorFailure]) -> None:
        self.tiers_run.append(tier)
        for outcome in outcomes:
            if isinstance(outcome, DetectorFailure):
                self.failures.append(outcome)
            else:
                self.findings.append(outcome)

    def to_analysis(self, content: ScanContent, score: RiskScore) -> ScanAnalysis:
        return ScanAnalysis(
            content=content,
            score=score,
            findings=tuple(self.findings),
            failures=tuple(self.failures),
            tiers_run=tuple(self.tiers_run),
        )


def _run_detector(detector: Detector, content: ScanContent) -> DetectorFinding | DetectorFailure:
    stopwatch = Stopwatch()
    try:
        finding = detector.detect(content)
    except DetectorError as error:
        logger.warning("Detector %s failed; continuing without it: %s", detector.name, error)
        return DetectorFailure(detector.name, str(error), stopwatch.elapsed_ms())
    return finding.with_latency(stopwatch.elapsed_ms())
