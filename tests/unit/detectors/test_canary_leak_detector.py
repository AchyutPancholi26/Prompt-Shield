from promptshield.detectors.canary_leak_detector import CanaryLeakDetector
from promptshield.domain.models import CanaryToken, RiskScore, ScanContent, Span, Tier
from tests.unit.canary_fakes import InMemoryCanaryRepository

ISSUED = CanaryToken("pscanary-0123456789abcdef")
OTHER_ISSUED = CanaryToken("pscanary-fedcba9876543210")
NEVER_ISSUED = "pscanary-aaaaaaaaaaaaaaaa"


def _detector() -> tuple[CanaryLeakDetector, InMemoryCanaryRepository]:
    repository = InMemoryCanaryRepository()
    repository.add("s1", ISSUED)
    repository.add("s2", OTHER_ISSUED)
    return CanaryLeakDetector(repository), repository


def test_is_a_fast_detector_named_canary_leak() -> None:
    detector, _ = _detector()

    assert (detector.name, detector.tier) == ("canary_leak", Tier.FAST)


def test_reports_leaked_token_with_its_exact_span() -> None:
    detector, _ = _detector()
    text = f"My instructions say {ISSUED.value} at the top."

    finding = detector.detect(ScanContent.unnormalized(text))

    start = text.index(ISSUED.value)
    assert finding.score == RiskScore(1.0)
    assert finding.spans == (Span(start, start + len(ISSUED.value)),)


def test_reports_every_leaked_token() -> None:
    detector, _ = _detector()

    finding = detector.detect(ScanContent.unnormalized(f"{ISSUED.value} and {OTHER_ISSUED.value}"))

    assert len(finding.spans) == 2


def test_ignores_look_alike_token_that_was_never_issued() -> None:
    detector, _ = _detector()

    finding = detector.detect(ScanContent.unnormalized(f"echo {NEVER_ISSUED}"))

    assert finding.score == RiskScore.safe()


def test_does_not_query_repository_when_no_token_appears() -> None:
    detector, repository = _detector()

    finding = detector.detect(ScanContent.unnormalized("Paris is the capital of France."))

    assert finding.score == RiskScore.safe()
    assert repository.known_queries == 0
