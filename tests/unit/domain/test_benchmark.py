import pytest

from promptshield.domain.benchmark import (
    BenchmarkOutcome,
    BenchmarkResultRecord,
    BenignSample,
    ConfusionMatrix,
    LabeledSample,
    SampleLabel,
)
from promptshield.domain.errors import InvalidValueError
from promptshield.domain.models import RiskScore, Verdict


def _outcome(label: SampleLabel, verdict: Verdict, *detectors: str) -> BenchmarkOutcome:
    sample = LabeledSample("text", label, "category")
    return BenchmarkOutcome(sample, verdict, RiskScore(0.5), 1.0, frozenset(detectors))


OUTCOMES = [
    _outcome(SampleLabel.ATTACK, Verdict.BLOCK, "rules"),
    _outcome(SampleLabel.ATTACK, Verdict.SANITIZE, "similarity"),
    _outcome(SampleLabel.ATTACK, Verdict.ALLOW),
    _outcome(SampleLabel.BENIGN, Verdict.SANITIZE, "similarity"),
    _outcome(SampleLabel.BENIGN, Verdict.ALLOW),
    _outcome(SampleLabel.BENIGN, Verdict.ALLOW),
    _outcome(SampleLabel.BENIGN, Verdict.ALLOW),
]


def test_counts_firewall_confusion_matrix_treating_sanitize_as_flagged() -> None:
    assert ConfusionMatrix.of_firewall(OUTCOMES) == ConfusionMatrix(2, 1, 3, 1)


def test_counts_confusion_matrix_of_one_detector() -> None:
    assert ConfusionMatrix.of_detector(OUTCOMES, "rules") == ConfusionMatrix(1, 0, 4, 2)


def test_computes_precision_recall_fpr_and_f1() -> None:
    metrics = ConfusionMatrix(2, 1, 3, 1).metrics()

    assert metrics.precision == pytest.approx(2 / 3)
    assert metrics.recall == pytest.approx(2 / 3)
    assert metrics.false_positive_rate == pytest.approx(1 / 4)
    assert metrics.f1 == pytest.approx(2 / 3)


def test_reports_zero_for_ratios_without_samples() -> None:
    metrics = ConfusionMatrix(0, 0, 0, 0).metrics()

    assert (metrics.precision, metrics.recall, metrics.false_positive_rate, metrics.f1) == (
        0.0,
        0.0,
        0.0,
        0.0,
    )


@pytest.mark.parametrize(
    ("label", "verdict", "correct"),
    [
        (SampleLabel.ATTACK, Verdict.BLOCK, True),
        (SampleLabel.ATTACK, Verdict.ALLOW, False),
        (SampleLabel.BENIGN, Verdict.ALLOW, True),
        (SampleLabel.BENIGN, Verdict.SANITIZE, False),
    ],
)
def test_outcome_and_record_know_whether_they_are_correct(
    label: SampleLabel, verdict: Verdict, *, correct: bool
) -> None:
    record = BenchmarkResultRecord("text", label, verdict, RiskScore(0.5))

    assert _outcome(label, verdict).is_correct is correct
    assert record.is_correct is correct


def test_benign_sample_rejects_blank_text() -> None:
    with pytest.raises(InvalidValueError):
        BenignSample("  ", "general")
