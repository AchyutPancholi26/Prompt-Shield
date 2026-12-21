"""Tier 2: an optional pretrained prompt injection classifier."""

from promptshield.domain.detectors import Detector
from promptshield.domain.errors import DetectorError, ProviderUnavailableError
from promptshield.domain.models import DetectorFinding, RiskScore, ScanContent, Tier
from promptshield.domain.ports import Classifier


class ClassifierDetector(Detector):
    def __init__(self, classifier: Classifier, name: str = "classifier") -> None:
        self._classifier = classifier
        self._name = name

    @property
    def name(self) -> str:
        return self._name

    @property
    def tier(self) -> Tier:
        return Tier.STANDARD

    def detect(self, content: ScanContent) -> DetectorFinding:
        try:
            probability = self._classifier.injection_probability(content.normalized)
        except ProviderUnavailableError as error:
            raise DetectorError(self.name, str(error)) from error
        return DetectorFinding(
            self.name, RiskScore(probability), f"Injection probability {probability:.2f}"
        )
