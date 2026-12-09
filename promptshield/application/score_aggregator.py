"""Combines the findings of several detectors into one risk score."""

from collections.abc import Iterable

from promptshield.domain.models import DetectorFinding, RiskScore


class ScoreAggregator:
    """Aggregation rule: the final score is the highest score reported by any detector.

    Why the maximum: detectors look for different kinds of evidence, so one
    confident detector is enough to flag an attack. Averaging would let several
    detectors that saw nothing dilute a strong signal.
    """

    def aggregate(self, findings: Iterable[DetectorFinding]) -> RiskScore:
        return max((finding.score for finding in findings), default=RiskScore.safe())
