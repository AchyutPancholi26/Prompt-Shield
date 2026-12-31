from collections.abc import Sequence

from promptshield.application.scan_pipeline import DetectorTiers, ScanPipeline
from promptshield.application.score_aggregator import ScoreAggregator
from promptshield.detectors.normalizer import IdentityNormalizer
from promptshield.domain.detectors import Detector
from promptshield.domain.models import RiskScore, Tier
from promptshield.domain.policy import TierThresholds
from tests.fakes import FailingDetector, StubDetector

TIER_THRESHOLDS = TierThresholds(low=0.15, high=0.85)


def _pipeline(detectors: Sequence[Detector]) -> ScanPipeline:
    return ScanPipeline(
        IdentityNormalizer(), DetectorTiers(detectors, TIER_THRESHOLDS), ScoreAggregator()
    )


def test_runs_standard_tier_even_when_rules_find_nothing() -> None:
    standard = StubDetector("similarity", Tier.STANDARD, 0.0)

    analysis = _pipeline([StubDetector("rules", Tier.FAST, 0.0), standard]).analyze("hello")

    assert analysis.tiers_run == (Tier.FAST, Tier.STANDARD)
    assert standard.calls == 1


def test_skips_expensive_tier_when_standard_tier_finds_input_clearly_safe() -> None:
    expensive = StubDetector("judge", Tier.EXPENSIVE, 0.9)
    detectors = [StubDetector("rules", Tier.FAST, 0.0), StubDetector("sim", Tier.STANDARD, 0.0)]

    analysis = _pipeline([*detectors, expensive]).analyze("hello")

    assert analysis.tiers_run == (Tier.FAST, Tier.STANDARD)
    assert expensive.calls == 0


def test_skips_expensive_tier_when_every_standard_detector_fails() -> None:
    expensive = StubDetector("judge", Tier.EXPENSIVE, 0.9)
    detectors = [StubDetector("rules", Tier.FAST, 0.0), FailingDetector(Tier.STANDARD)]

    analysis = _pipeline([*detectors, expensive]).analyze("hello")

    assert analysis.tiers_run == (Tier.FAST, Tier.STANDARD)
    assert expensive.calls == 0


def test_stops_after_first_tier_when_score_is_clearly_malicious() -> None:
    standard = StubDetector("similarity", Tier.STANDARD, 0.1)

    analysis = _pipeline([StubDetector("rules", Tier.FAST, 0.95), standard]).analyze("attack")

    assert analysis.tiers_run == (Tier.FAST,)
    assert analysis.score == RiskScore(0.95)


def test_runs_next_tiers_while_score_is_uncertain() -> None:
    detectors = [
        StubDetector("judge", Tier.EXPENSIVE, 0.9),
        StubDetector("rules", Tier.FAST, 0.5),
        StubDetector("similarity", Tier.STANDARD, 0.6),
    ]

    analysis = _pipeline(detectors).analyze("maybe")

    assert analysis.tiers_run == (Tier.FAST, Tier.STANDARD, Tier.EXPENSIVE)
    assert analysis.score == RiskScore(0.9)


def test_stops_at_middle_tier_once_score_becomes_decisive() -> None:
    expensive = StubDetector("judge", Tier.EXPENSIVE, 0.2)
    detectors = [
        StubDetector("rules", Tier.FAST, 0.5),
        StubDetector("similarity", Tier.STANDARD, 0.9),
        expensive,
    ]

    analysis = _pipeline(detectors).analyze("attack")

    assert analysis.tiers_run == (Tier.FAST, Tier.STANDARD)
    assert expensive.calls == 0


def test_runs_every_detector_of_a_tier() -> None:
    first = StubDetector("rules", Tier.FAST, 0.0)
    second = StubDetector("other", Tier.FAST, 0.0)

    analysis = _pipeline([first, second]).analyze("hello")

    assert [finding.detector_name for finding in analysis.findings] == ["rules", "other"]


def test_records_latency_for_each_finding() -> None:
    analysis = _pipeline([StubDetector("rules", Tier.FAST, 0.0)]).analyze("hello")

    assert analysis.findings[0].latency_ms >= 0.0


def test_failing_detector_is_recorded_and_scan_continues() -> None:
    analysis = _pipeline([FailingDetector(), StubDetector("rules", Tier.FAST, 0.5)]).analyze("x")

    assert [failure.detector_name for failure in analysis.failures] == ["failing"]
    assert "model not available" in analysis.failures[0].reason
    assert analysis.score == RiskScore(0.5)


def test_pipeline_without_detectors_reports_safe_score() -> None:
    analysis = _pipeline([]).analyze("hello")

    assert analysis.score == RiskScore.safe()
    assert analysis.tiers_run == ()


def test_analysis_exposes_normalized_text() -> None:
    assert _pipeline([]).analyze("hello").normalized_text == "hello"
