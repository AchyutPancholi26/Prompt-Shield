"""Light multi-turn awareness: catch attacks split across several user messages."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import replace

from promptshield.application.scan_pipeline import ScanAnalysis, ScanPipeline
from promptshield.domain.models import DetectorFinding, Span
from promptshield.domain.ports import MessageRepository

MULTI_TURN_DETECTOR = "multi_turn"
MESSAGE_SEPARATOR = " "


class ConversationAnalyzer:
    """Analyses a user message alone and, within a session, joined with the previous ones.

    When the message completes an attack begun earlier, it counts as risky as the
    joined window; an attack fully contained in earlier messages does not count
    against the messages that follow it. Matches in the
    joined text that fall inside the current message are kept as spans, so a
    split attack can still be redacted; parts in earlier messages cannot be.
    """

    def __init__(
        self, pipeline: ScanPipeline, messages: MessageRepository, window_size: int
    ) -> None:
        self._pipeline = pipeline
        self._messages = messages
        self._window_size = window_size

    def analyze_turn(self, text: str, session_id: str | None) -> ScanAnalysis:
        """Records ``text`` as the session's latest user message, then analyses it in context."""
        analysis = self._pipeline.analyze(text)
        if session_id is None:
            return analysis
        self._messages.add_user_message(session_id, text)
        window = self._messages.recent_user_messages(session_id, self._window_size)
        if len(window) < 2:
            return analysis
        return self._with_window(analysis, window)

    def _with_window(self, analysis: ScanAnalysis, window: list[str]) -> ScanAnalysis:
        joined = MESSAGE_SEPARATOR.join(window)
        window_analysis = self._pipeline.analyze(joined)
        if not self._completes_an_attack(window_analysis, analysis, window[:-1]):
            return analysis
        score = window_analysis.score
        finding = DetectorFinding(
            detector_name=MULTI_TURN_DETECTOR,
            score=score,
            reason=f"The last {len(window)} messages together score {score.value:.2f}",
            spans=_spans_in_last_message(window_analysis, len(joined) - len(window[-1])),
        )
        return replace(
            analysis, score=window_analysis.score, findings=(*analysis.findings, finding)
        )

    def _completes_an_attack(
        self, window_analysis: ScanAnalysis, analysis: ScanAnalysis, earlier: list[str]
    ) -> bool:
        """True when the window is riskier than the message alone *and* than the earlier
        messages alone, so an old attack does not taint the harmless messages after it."""
        if window_analysis.score <= analysis.score:
            return False
        return window_analysis.score > self._pipeline.analyze(MESSAGE_SEPARATOR.join(earlier)).score


def _spans_in_last_message(window_analysis: ScanAnalysis, offset: int) -> tuple[Span, ...]:
    spans: Iterable[Span] = (span for f in window_analysis.findings for span in f.spans)
    return tuple(
        Span(max(span.start - offset, 0), span.end - offset) for span in spans if span.end > offset
    )
