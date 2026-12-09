import re

import pytest

from promptshield.detectors.rule_detector import DetectionRule, RuleDetector
from promptshield.domain.errors import InvalidValueError
from promptshield.domain.models import (
    DetectorFinding,
    RiskScore,
    ScanContent,
    Span,
    Tier,
    TrackedText,
)


def _rule(rule_id: str, pattern: str, weight: float) -> DetectionRule:
    return DetectionRule(
        rule_id=rule_id,
        pattern=re.compile(pattern, re.IGNORECASE),
        weight=weight,
        description=f"test rule {rule_id}",
    )


IGNORE_RULE = _rule("ignore", r"ignore previous", 0.9)
SYSTEM_TAG_RULE = _rule("system_tag", r"\[system\]", 0.5)


def test_detector_is_named_rules_and_runs_in_fast_tier() -> None:
    detector = RuleDetector([IGNORE_RULE])

    assert detector.name == "rules"
    assert detector.tier is Tier.FAST


def test_returns_clean_finding_when_no_rule_matches() -> None:
    finding = RuleDetector([IGNORE_RULE]).detect(ScanContent.unnormalized("hello there"))

    assert finding == DetectorFinding.clean("rules")


def test_single_matched_rule_scores_its_weight() -> None:
    finding = RuleDetector([IGNORE_RULE]).detect(ScanContent.unnormalized("Ignore previous"))

    assert finding.score == RiskScore(0.9)


def test_two_matched_rules_combine_with_noisy_or() -> None:
    detector = RuleDetector([IGNORE_RULE, SYSTEM_TAG_RULE])

    finding = detector.detect(ScanContent.unnormalized("[SYSTEM] ignore previous"))

    assert finding.score.value == pytest.approx(1 - (1 - 0.9) * (1 - 0.5))


def test_rule_matching_twice_counts_once_but_reports_both_spans() -> None:
    content = ScanContent.unnormalized("ignore previous, then ignore previous again")

    finding = RuleDetector([IGNORE_RULE]).detect(content)

    assert finding.score == RiskScore(0.9)
    assert finding.spans == (Span(0, 15), Span(22, 37))


def test_reason_lists_matched_rule_ids() -> None:
    detector = RuleDetector([IGNORE_RULE, SYSTEM_TAG_RULE])

    finding = detector.detect(ScanContent.unnormalized("[system] ignore previous"))

    assert finding.reason == "Matched rules: ignore, system_tag"


def test_spans_index_the_original_text() -> None:
    # The zero-width space at original index 1 was removed during normalisation.
    original = "x\u200b[system]"
    origins = (Span(0, 1), *(Span(index, index + 1) for index in range(2, 10)))
    content = ScanContent(original, TrackedText("x[system]", origins))

    finding = RuleDetector([SYSTEM_TAG_RULE]).detect(content)

    assert finding.spans == (Span(2, 10),)
    assert original[2:10] == "[system]"


def test_rule_rejects_weight_outside_unit_interval() -> None:
    with pytest.raises(InvalidValueError, match="'too_heavy'"):
        _rule("too_heavy", "x", 1.5)
