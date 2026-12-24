from promptshield.application.guard import Guard, SingleTextAnalyzer
from promptshield.application.output_guard import OutputGuard
from promptshield.application.policy_enforcer import OutputPolicyEnforcer
from promptshield.application.sanitizer import REDACTION_MARKER, RedactionSanitizer
from promptshield.application.scan_pipeline import DetectorTiers, ScanPipeline
from promptshield.application.score_aggregator import ScoreAggregator
from promptshield.detectors.normalizer import IdentityNormalizer
from promptshield.domain.models import Direction, Verdict
from promptshield.domain.policy import (
    OutputRules,
    PolicyEngine,
    PolicyProfile,
    ScoreThresholds,
    TierThresholds,
)
from tests.fakes import InMemoryScanRepository, SpanDetector

RULES = OutputRules(sanitize_on=frozenset({"keyword"}))


def _guard(scans: InMemoryScanRepository) -> OutputGuard:
    pipeline = ScanPipeline(
        IdentityNormalizer(),
        DetectorTiers([SpanDetector("555-0100", 1.0)], TierThresholds(low=0.0, high=1.0)),
        ScoreAggregator(),
    )
    engine = PolicyEngine(PolicyProfile("default", ScoreThresholds(0.35, 0.75), RULES))
    enforcer = OutputPolicyEnforcer(engine, RedactionSanitizer())
    return OutputGuard(Guard(SingleTextAnalyzer(pipeline), enforcer, scans))


def test_sanitizes_response_and_records_it_as_output() -> None:
    scans = InMemoryScanRepository()

    result = _guard(scans).scan("Call 555-0100 today", session_id="s1")

    assert result.verdict is Verdict.SANITIZE
    assert result.sanitized_text == f"Call {REDACTION_MARKER} today"
    assert result.request.direction is Direction.OUTPUT
    assert result.scan_id == 1
    assert scans.get(1).original_text == "Call 555-0100 today"


def test_allows_clean_response() -> None:
    assert _guard(InMemoryScanRepository()).scan("Hello there").verdict is Verdict.ALLOW
