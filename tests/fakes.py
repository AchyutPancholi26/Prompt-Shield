"""Test doubles shared by unit tests. No I/O, no network, fully deterministic."""

from promptshield.domain.detectors import Detector
from promptshield.domain.errors import DetectorError
from promptshield.domain.models import DetectorFinding, RiskScore, ScanContent, Span, Tier
from promptshield.domain.ports import TextNormalizer


class PassThroughNormalizer(TextNormalizer):
    """Leaves text unchanged, so tests can reason about exact positions."""

    def normalize(self, text: str) -> ScanContent:
        return ScanContent.unnormalized(text)


class StubDetector(Detector):
    """Always reports the same score; records how often it was called."""

    def __init__(self, name: str, tier: Tier, score: float) -> None:
        self._name = name
        self._tier = tier
        self._score = RiskScore(score)
        self.calls = 0

    @property
    def name(self) -> str:
        return self._name

    @property
    def tier(self) -> Tier:
        return self._tier

    def detect(self, content: ScanContent) -> DetectorFinding:
        self.calls += 1
        return DetectorFinding(self._name, self._score, f"stub score {self._score.value}")


class SpanDetector(Detector):
    """Reports a fixed score and flags every occurrence of a keyword."""

    def __init__(self, keyword: str, score: float) -> None:
        self._keyword = keyword
        self._score = RiskScore(score)

    @property
    def name(self) -> str:
        return "keyword"

    @property
    def tier(self) -> Tier:
        return Tier.FAST

    def detect(self, content: ScanContent) -> DetectorFinding:
        start = content.original.find(self._keyword)
        if start < 0:
            return DetectorFinding.clean(self.name)
        span = Span(start, start + len(self._keyword))
        return DetectorFinding(self.name, self._score, "keyword found", spans=(span,))


class FailingDetector(Detector):
    """Always raises ``DetectorError``, simulating a broken dependency."""

    def __init__(self, tier: Tier = Tier.FAST) -> None:
        self._tier = tier

    @property
    def name(self) -> str:
        return "failing"

    @property
    def tier(self) -> Tier:
        return self._tier

    def detect(self, content: ScanContent) -> DetectorFinding:
        raise DetectorError(self.name, "model not available")
