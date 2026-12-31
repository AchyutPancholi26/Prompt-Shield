"""Output detector: a planted canary token in the response proves the system prompt leaked."""

from promptshield.domain.detectors import Detector
from promptshield.domain.models import (
    CanaryToken,
    DetectorFinding,
    RiskScore,
    ScanContent,
    Span,
    Tier,
)
from promptshield.domain.ports import CanaryRepository


class CanaryLeakDetector(Detector):
    """Flags issued canary tokens; look-alikes that were never issued are not a leak."""

    def __init__(self, canaries: CanaryRepository) -> None:
        self._canaries = canaries

    @property
    def name(self) -> str:
        return "canary_leak"

    @property
    def tier(self) -> Tier:
        return Tier.FAST

    def detect(self, content: ScanContent) -> DetectorFinding:
        matches = list(CanaryToken.PATTERN.finditer(content.original))
        if not matches:
            return DetectorFinding.clean(self.name)
        issued = self._canaries.known(match.group() for match in matches)
        spans = tuple(Span(m.start(), m.end()) for m in matches if m.group() in issued)
        if not spans:
            return DetectorFinding.clean(self.name)
        return DetectorFinding(
            detector_name=self.name,
            score=RiskScore(1.0),
            reason="Canary token leaked: system prompt exposed",
            spans=spans,
        )
