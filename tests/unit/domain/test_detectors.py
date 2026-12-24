import pytest

from promptshield.domain.detectors import Detector
from promptshield.domain.models import (
    DetectorFinding,
    RiskScore,
    ScanContent,
    Tier,
    TrackedText,
)


class KeywordDetector(Detector):
    """Minimal concrete detector used to exercise the abstract contract."""

    @property
    def name(self) -> str:
        return "keyword"

    @property
    def tier(self) -> Tier:
        return Tier.FAST

    def detect(self, content: ScanContent) -> DetectorFinding:
        if "ignore" in content.normalized:
            return DetectorFinding(self.name, RiskScore(0.9), "keyword 'ignore' found")
        return DetectorFinding.clean(self.name)


def test_detector_cannot_be_instantiated_without_implementation() -> None:
    with pytest.raises(TypeError):
        Detector()  # type: ignore[abstract]


def test_concrete_detector_reports_match_on_normalized_text() -> None:
    content = ScanContent(original="IGNORE", tracked=TrackedText.from_original("ignore"))

    finding = KeywordDetector().detect(content)

    assert finding.score == RiskScore(0.9)


def test_concrete_detector_reports_clean_finding_when_nothing_matches() -> None:
    finding = KeywordDetector().detect(ScanContent.unnormalized("hi"))

    assert finding == DetectorFinding.clean("keyword")


def test_tiers_are_ordered_by_cost() -> None:
    assert Tier.FAST < Tier.STANDARD < Tier.EXPENSIVE
