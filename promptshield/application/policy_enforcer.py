"""Enforcers turn a pipeline analysis into a verdict and, when sanitising, the sanitised text."""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Sequence
from dataclasses import dataclass

from promptshield.application.sanitizer import Sanitizer
from promptshield.application.scan_pipeline import ScanAnalysis
from promptshield.domain.models import (
    OUTPUT_MATCH_SCORE,
    DetectorFinding,
    Span,
    Verdict,
    spans_of,
)
from promptshield.domain.policy import PolicyEngine


@dataclass(frozen=True)
class Decision:
    """A verdict; ``sanitized_text`` is present only when the verdict is ``SANITIZE``."""

    verdict: Verdict
    sanitized_text: str | None = None


class Enforcer(ABC):
    """Applies one policy profile to analysed text."""

    @property
    @abstractmethod
    def profile_name(self) -> str:
        """The policy profile this enforcer applies."""

    @abstractmethod
    def decide(self, text: str, analysis: ScanAnalysis) -> Decision:
        """Return the verdict for ``text`` and, when sanitising, its sanitised form."""


class InputPolicyEnforcer(Enforcer):
    """Applies one policy profile and one sanitisation strategy to analysed text.

    Some detectors (similarity, classifier, LLM judge) judge the text as a whole
    and cannot point at the risky part. When such a detector is risky enough on
    its own to prevent ``ALLOW``, the whole text is sanitised: passing it through
    unchanged would make ``SANITIZE`` a silent ``ALLOW``.
    """

    def __init__(self, policy_engine: PolicyEngine, sanitizer: Sanitizer) -> None:
        self._policy_engine = policy_engine
        self._sanitizer = sanitizer

    @property
    def profile_name(self) -> str:
        return self._policy_engine.profile_name

    def decide(self, text: str, analysis: ScanAnalysis) -> Decision:
        verdict = self._policy_engine.decide_input(analysis.score)
        if verdict is not Verdict.SANITIZE:
            return Decision(verdict)
        return Decision(
            verdict, self._sanitizer.sanitize(text, self._spans_to_remove(text, analysis.findings))
        )

    def _spans_to_remove(self, text: str, findings: Sequence[DetectorFinding]) -> list[Span]:
        risky = [
            finding
            for finding in findings
            if self._policy_engine.decide_input(finding.score) is not Verdict.ALLOW
        ]
        if any(not finding.spans for finding in risky):
            return [Span(0, len(text))]
        return list(spans_of(findings))


class OutputPolicyEnforcer(Enforcer):
    """Decides on a model response from the names of the detectors that matched it.

    Only the spans of detectors the profile sanitises on are masked; e.g. PII
    is masked, while a canary leak blocks the whole response.
    """

    def __init__(self, policy_engine: PolicyEngine, sanitizer: Sanitizer) -> None:
        self._policy_engine = policy_engine
        self._sanitizer = sanitizer

    @property
    def profile_name(self) -> str:
        return self._policy_engine.profile_name

    def decide(self, text: str, analysis: ScanAnalysis) -> Decision:
        matched = [
            finding
            for finding in analysis.findings
            if not finding.score.is_below(OUTPUT_MATCH_SCORE)
        ]
        verdict = self._policy_engine.decide_output(finding.detector_name for finding in matched)
        if verdict is not Verdict.SANITIZE:
            return Decision(verdict)
        sanitized_on = [
            finding
            for finding in matched
            if self._policy_engine.sanitizes_output_of(finding.detector_name)
        ]
        return Decision(
            verdict, self._sanitizer.sanitize(text, _spans_or_whole(text, sanitized_on))
        )


def _spans_or_whole(text: str, findings: Sequence[DetectorFinding]) -> list[Span]:
    """Spans to sanitise; the whole text when a finding cannot locate its risk."""
    if any(not finding.spans for finding in findings):
        return [Span(0, len(text))]
    return list(spans_of(findings))
