"""Turns a pipeline analysis into a verdict and, when sanitising, the sanitised text."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass

from promptshield.application.sanitizer import Sanitizer
from promptshield.application.scan_pipeline import ScanAnalysis
from promptshield.domain.models import DetectorFinding, Span, Verdict
from promptshield.domain.policy import PolicyEngine


@dataclass(frozen=True)
class Decision:
    """A verdict; ``sanitized_text`` is present only when the verdict is ``SANITIZE``."""

    verdict: Verdict
    sanitized_text: str | None = None


class PolicyEnforcer:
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
            f for f in findings if self._policy_engine.decide_input(f.score) is not Verdict.ALLOW
        ]
        if any(not finding.spans for finding in risky):
            return [Span(0, len(text))]
        return [span for finding in findings for span in finding.spans]
