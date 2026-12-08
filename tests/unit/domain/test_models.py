import pytest

from promptshield.domain.errors import InvalidValueError
from promptshield.domain.models import (
    DetectorFinding,
    Direction,
    RiskScore,
    ScanRequest,
    Span,
)


class TestRiskScore:
    @pytest.mark.parametrize("value", [0.0, 0.5, 1.0])
    def test_accepts_values_within_unit_interval(self, value: float) -> None:
        assert RiskScore(value).value == value

    @pytest.mark.parametrize("value", [-0.01, 1.01])
    def test_rejects_values_outside_unit_interval(self, value: float) -> None:
        with pytest.raises(InvalidValueError):
            RiskScore(value)

    def test_safe_score_is_zero(self) -> None:
        assert RiskScore.safe() == RiskScore(0.0)

    def test_is_below_is_strict(self) -> None:
        assert RiskScore(0.3).is_below(0.35)
        assert not RiskScore(0.35).is_below(0.35)

    def test_is_above_is_strict(self) -> None:
        assert RiskScore(0.8).is_above(0.75)
        assert not RiskScore(0.75).is_above(0.75)

    def test_scores_are_ordered_by_value(self) -> None:
        assert RiskScore(0.2) < RiskScore(0.7)


class TestSpan:
    def test_accepts_empty_span(self) -> None:
        assert Span(3, 3) == Span(start=3, end=3)

    def test_rejects_negative_start(self) -> None:
        with pytest.raises(InvalidValueError):
            Span(-1, 2)

    def test_rejects_end_before_start(self) -> None:
        with pytest.raises(InvalidValueError):
            Span(5, 4)


class TestDetectorFinding:
    def test_clean_finding_has_safe_score_and_no_spans(self) -> None:
        finding = DetectorFinding.clean("rules")

        assert finding.score == RiskScore.safe()
        assert finding.spans == ()
        assert finding.detector_name == "rules"


class TestScanRequest:
    def test_keeps_text_and_direction(self) -> None:
        request = ScanRequest(text="hello", direction=Direction.INPUT, session_id="s1")

        assert request.text == "hello"
        assert request.direction is Direction.INPUT
        assert request.session_id == "s1"

    @pytest.mark.parametrize("text", ["", "   \n\t"])
    def test_rejects_blank_text(self, text: str) -> None:
        with pytest.raises(InvalidValueError):
            ScanRequest(text=text, direction=Direction.INPUT)
