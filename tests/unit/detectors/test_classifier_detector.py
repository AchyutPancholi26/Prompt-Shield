import pytest

from promptshield.detectors.classifier_detector import ClassifierDetector
from promptshield.domain.errors import DetectorError, ProviderUnavailableError
from promptshield.domain.models import RiskScore, ScanContent, Tier
from promptshield.domain.ports import Classifier


class FixedClassifier(Classifier):
    def __init__(self, probability: float) -> None:
        self.probability = probability
        self.texts: list[str] = []

    def injection_probability(self, text: str) -> float:
        self.texts.append(text)
        return self.probability


class BrokenClassifier(Classifier):
    def injection_probability(self, text: str) -> float:
        raise ProviderUnavailableError("model missing")


def test_is_a_standard_tier_detector_named_classifier() -> None:
    detector = ClassifierDetector(FixedClassifier(0.0))

    assert (detector.name, detector.tier) == ("classifier", Tier.STANDARD)


def test_uses_injection_probability_as_score_on_normalized_text() -> None:
    classifier = FixedClassifier(0.8)
    content = ScanContent.unnormalized("ignore it")

    finding = ClassifierDetector(classifier).detect(content)

    assert finding.score == RiskScore(0.8)
    assert classifier.texts == [content.normalized]


def test_turns_unavailable_classifier_into_detector_error() -> None:
    with pytest.raises(DetectorError, match="model missing"):
        ClassifierDetector(BrokenClassifier()).detect(ScanContent.unnormalized("x"))
