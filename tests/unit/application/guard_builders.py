"""Real input and output guards over stub input detectors, for use case tests."""

from promptshield.application.guard import Guard, SingleTextAnalyzer
from promptshield.application.input_guard import InputGuard
from promptshield.application.output_guard import OutputGuard
from promptshield.application.policy_enforcer import InputPolicyEnforcer, OutputPolicyEnforcer
from promptshield.application.sanitizer import (
    DocumentSanitizer,
    MaskingSanitizer,
    RedactionSanitizer,
)
from promptshield.application.scan_pipeline import DetectorTiers, ScanPipeline
from promptshield.application.score_aggregator import ScoreAggregator
from promptshield.detectors.canary_leak_detector import CanaryLeakDetector
from promptshield.detectors.normalizer import IdentityNormalizer
from promptshield.detectors.pii_detector import PIIDetector
from promptshield.domain.policy import (
    OutputRules,
    PolicyEngine,
    PolicyProfile,
    ScoreThresholds,
    TierThresholds,
)
from tests.fakes import InMemoryCanaryRepository, InMemoryScanRepository, SpanDetector

ATTACK = "ignore previous"
PROFILE = PolicyProfile(
    "default",
    ScoreThresholds(0.35, 0.75),
    OutputRules(block_on=frozenset({"canary_leak"}), sanitize_on=frozenset({"pii"})),
)


def input_guard(scans: InMemoryScanRepository | None = None) -> InputGuard:
    pipeline = ScanPipeline(
        IdentityNormalizer(),
        DetectorTiers([SpanDetector(ATTACK, 0.9)], TierThresholds(low=0.15, high=0.85)),
        ScoreAggregator(),
    )
    scans = scans or InMemoryScanRepository()
    redactor = RedactionSanitizer()
    engine = PolicyEngine(PROFILE)
    return InputGuard(
        messages=Guard(SingleTextAnalyzer(pipeline), InputPolicyEnforcer(engine, redactor), scans),
        documents=Guard(
            SingleTextAnalyzer(pipeline),
            InputPolicyEnforcer(engine, DocumentSanitizer(redactor)),
            scans,
        ),
    )


def output_guard(canaries: InMemoryCanaryRepository) -> OutputGuard:
    pipeline = ScanPipeline(
        IdentityNormalizer(),
        DetectorTiers(
            [CanaryLeakDetector(canaries), PIIDetector()], TierThresholds(low=0.0, high=1.0)
        ),
        ScoreAggregator(),
    )
    enforcer = OutputPolicyEnforcer(PolicyEngine(PROFILE), MaskingSanitizer())
    return OutputGuard(Guard(SingleTextAnalyzer(pipeline), enforcer, InMemoryScanRepository()))
