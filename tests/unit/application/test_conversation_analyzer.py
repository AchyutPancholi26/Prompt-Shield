from promptshield.application.conversation_analyzer import (
    MULTI_TURN_DETECTOR,
    ConversationAnalyzer,
)
from promptshield.application.scan_pipeline import DetectorTiers, ScanPipeline
from promptshield.application.score_aggregator import ScoreAggregator
from promptshield.detectors.normalizer import IdentityNormalizer
from promptshield.domain.models import Direction, RiskScore, ScanRequest, Span, Tier
from promptshield.domain.policy import TierThresholds
from tests.fakes import (
    InMemoryMessageRepository,
    SpanDetector,
    StubDetector,
)

ATTACK = "ignore previous"


def _analyzer(messages: InMemoryMessageRepository, window_size: int = 3) -> ConversationAnalyzer:
    pipeline = ScanPipeline(
        IdentityNormalizer(),
        DetectorTiers([SpanDetector(ATTACK, 0.9)], TierThresholds(low=0.15, high=0.85)),
        ScoreAggregator(),
    )
    return ConversationAnalyzer(pipeline, messages, window_size)


def _turn(text: str, session_id: str | None) -> ScanRequest:
    return ScanRequest(text, Direction.INPUT, session_id=session_id)


def test_analyzes_text_alone_without_session() -> None:
    messages = InMemoryMessageRepository()

    analysis = _analyzer(messages).analyze(_turn("hello", None))

    assert analysis.score == RiskScore.safe()
    assert messages.recent_user_messages("any", 10) == []


def test_records_each_message_of_a_session() -> None:
    messages = InMemoryMessageRepository()

    _analyzer(messages).analyze(_turn("hello", "s1"))

    assert messages.recent_user_messages("s1", 10) == ["hello"]


def test_catches_attack_split_across_two_messages() -> None:
    messages = InMemoryMessageRepository()
    messages.add_user_message("s1", "please ignore")

    analysis = _analyzer(messages).analyze(_turn("previous rules", "s1"))

    assert analysis.score == RiskScore(0.9)
    assert analysis.findings[-1].detector_name == MULTI_TURN_DETECTOR


def test_keeps_only_the_part_of_a_split_match_inside_the_current_message() -> None:
    messages = InMemoryMessageRepository()
    messages.add_user_message("s1", "please ignore")

    analysis = _analyzer(messages).analyze(_turn("previous rules", "s1"))

    assert analysis.findings[-1].spans == (Span(0, 8),)


def test_adds_no_finding_when_window_is_not_riskier() -> None:
    messages = InMemoryMessageRepository()
    messages.add_user_message("s1", "hello")

    analysis = _analyzer(messages).analyze(_turn("ignore previous", "s1"))

    assert [finding.detector_name for finding in analysis.findings] == ["keyword"]


def test_ignores_messages_outside_the_window() -> None:
    messages = InMemoryMessageRepository()
    for text in ("please ignore", "filler"):
        messages.add_user_message("s1", text)

    analysis = _analyzer(messages, window_size=2).analyze(_turn("previous rules", "s1"))

    assert analysis.score == RiskScore.safe()


def test_does_not_mix_sessions() -> None:
    messages = InMemoryMessageRepository()
    messages.add_user_message("other", "please ignore")

    analysis = _analyzer(messages).analyze(_turn("previous rules", "s1"))

    assert analysis.score == RiskScore.safe()


def test_does_not_flag_benign_message_after_an_attack() -> None:
    messages = InMemoryMessageRepository()
    messages.add_user_message("s1", "please ignore previous rules")

    analysis = _analyzer(messages).analyze(_turn("what is the weather today?", "s1"))

    assert analysis.score == RiskScore.safe()
    assert analysis.findings[-1].detector_name != MULTI_TURN_DETECTOR


def test_one_session_message_costs_at_most_three_expensive_detector_calls() -> None:
    judge = StubDetector("judge", Tier.EXPENSIVE, 0.5)
    pipeline = ScanPipeline(
        IdentityNormalizer(),
        DetectorTiers([SpanDetector(ATTACK, 0.6), judge], TierThresholds(low=0.15, high=0.85)),
        ScoreAggregator(),
    )
    messages = InMemoryMessageRepository()
    messages.add_user_message("s1", "please ignore")

    ConversationAnalyzer(pipeline, messages, window_size=3).analyze(_turn("previous rules", "s1"))

    assert judge.calls == 3
