from datetime import UTC, datetime

import pytest

from promptshield.domain.errors import InvalidValueError
from promptshield.domain.models import (
    AttackSample,
    CanaryToken,
    DetectorFinding,
    Direction,
    RiskScore,
    SampleSource,
    ScanContent,
    ScanQuery,
    ScanRecord,
    ScanRequest,
    ScanResult,
    Span,
    Tier,
    TrackedText,
    Verdict,
    merge_spans,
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


class TestMergeSpans:
    def test_merges_overlapping_and_touching_spans_in_order(self) -> None:
        spans = [Span(10, 12), Span(0, 3), Span(2, 5), Span(5, 6)]

        assert merge_spans(spans) == (Span(0, 6), Span(10, 12))

    def test_keeps_separate_spans_apart(self) -> None:
        assert merge_spans([Span(0, 1), Span(3, 4)]) == (Span(0, 1), Span(3, 4))

    def test_empty_input_gives_no_spans(self) -> None:
        assert merge_spans([]) == ()


class TestTrackedText:
    def test_original_text_maps_each_character_to_itself(self) -> None:
        tracked = TrackedText.from_original("ab")

        assert tracked.origins == (Span(0, 1), Span(1, 2))

    def test_rejects_mismatched_origin_count(self) -> None:
        with pytest.raises(InvalidValueError):
            TrackedText("ab", (Span(0, 1),))


class TestScanContentOriginalSpan:
    def test_unnormalized_content_maps_spans_unchanged(self) -> None:
        content = ScanContent.unnormalized("hello world")

        assert content.original_span(Span(6, 11)) == Span(6, 11)

    def test_maps_expanded_character_back_to_its_single_source(self) -> None:
        # The ligature "ﬁ" (one original char) normalises to "fi" (two chars).
        content = ScanContent("ﬁx", TrackedText("fix", (Span(0, 1), Span(0, 1), Span(1, 2))))

        assert content.original_span(Span(1, 3)) == Span(0, 2)

    def test_span_over_dropped_character_covers_the_gap(self) -> None:
        # "a\u200bb": the zero-width space at index 1 was removed.
        content = ScanContent("a\u200bb", TrackedText("ab", (Span(0, 1), Span(2, 3))))

        assert content.original_span(Span(0, 2)) == Span(0, 3)

    def test_decoded_payload_maps_to_whole_encoded_segment(self) -> None:
        segment = Span(4, 12)
        tracked = TrackedText("see hi", (*(Span(i, i + 1) for i in range(4)), segment, segment))
        content = ScanContent("see aGkgdGhlcmU=", tracked)

        assert content.original_span(Span(4, 6)) == segment

    def test_span_mixing_text_and_earlier_payload_stays_valid(self) -> None:
        tracked = TrackedText("xyab", (Span(5, 6), Span(6, 7), Span(0, 4), Span(0, 4)))
        content = ScanContent("abcd xy", tracked)

        assert content.original_span(Span(1, 3)) == Span(0, 7)

    def test_empty_span_maps_to_empty_span_at_same_position(self) -> None:
        content = ScanContent.unnormalized("hello")

        assert content.original_span(Span(2, 2)) == Span(2, 2)

    def test_empty_span_at_end_maps_to_end_of_original(self) -> None:
        content = ScanContent("ab\u200b", TrackedText("ab", (Span(0, 1), Span(1, 2))))

        assert content.original_span(Span(2, 2)) == Span(3, 3)


class TestDetectorFindingLatency:
    def test_with_latency_returns_copy_with_latency_set(self) -> None:
        finding = DetectorFinding.clean("rules")

        assert finding.with_latency(4.2).latency_ms == 4.2
        assert finding.latency_ms == 0.0


class TestScanResult:
    @staticmethod
    def _result(verdict: Verdict, findings: tuple[DetectorFinding, ...] = ()) -> ScanResult:
        return ScanResult(
            request=ScanRequest(text="some text", direction=Direction.INPUT),
            normalized_text="some text",
            score=RiskScore(0.5),
            verdict=verdict,
            policy_profile="default",
            findings=findings,
            failures=(),
            tiers_run=(Tier.FAST,),
            total_latency_ms=1.0,
        )

    def test_is_blocked_only_for_block_verdict(self) -> None:
        assert self._result(Verdict.BLOCK).is_blocked
        assert not self._result(Verdict.SANITIZE).is_blocked

    def test_matched_spans_merges_spans_of_all_findings(self) -> None:
        findings = (
            DetectorFinding("a", RiskScore(0.5), "r", spans=(Span(0, 4),)),
            DetectorFinding("b", RiskScore(0.5), "r", spans=(Span(2, 6), Span(8, 9))),
        )

        assert self._result(Verdict.SANITIZE, findings).matched_spans == (Span(0, 6), Span(8, 9))


class TestAttackSample:
    def test_rejects_blank_text(self) -> None:
        with pytest.raises(InvalidValueError):
            AttackSample(text="  ", category="override", source=SampleSource.SEED)


class TestScanQuery:
    def test_rejects_limit_below_one(self) -> None:
        with pytest.raises(InvalidValueError):
            ScanQuery(limit=0)


class TestCanaryToken:
    def test_generated_tokens_match_the_pattern_and_differ(self) -> None:
        first, second = CanaryToken.generate(), CanaryToken.generate()

        assert CanaryToken.PATTERN.fullmatch(first.value)
        assert first != second

    def test_rejects_value_in_wrong_format(self) -> None:
        with pytest.raises(InvalidValueError):
            CanaryToken("pscanary-XYZ")


def test_scan_query_rejects_negative_offset() -> None:
    with pytest.raises(InvalidValueError):
        ScanQuery(offset=-1)


def test_scan_record_merges_spans_of_all_findings() -> None:
    findings = (
        DetectorFinding("rules", RiskScore(0.9), "a", spans=(Span(0, 4), Span(10, 12))),
        DetectorFinding("pii", RiskScore(1.0), "b", spans=(Span(3, 6),)),
    )
    record = ScanRecord(
        scan_id=1,
        created_at=datetime(2026, 1, 1, tzinfo=UTC),
        session_id=None,
        direction=Direction.INPUT,
        original_text="x" * 20,
        normalized_text="x" * 20,
        score=RiskScore(1.0),
        verdict=Verdict.BLOCK,
        policy_profile="default",
        tiers_run=(Tier.FAST,),
        total_latency_ms=1.0,
        findings=findings,
    )

    assert record.matched_spans == (Span(0, 6), Span(10, 12))
