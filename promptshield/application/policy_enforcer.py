"""Turns a pipeline analysis into a verdict and, when sanitising, the redacted text."""

from __future__ import annotations

from dataclasses import dataclass

from promptshield.application.sanitizer import Sanitizer
from promptshield.application.scan_pipeline import ScanAnalysis
from promptshield.domain.models import Verdict
from promptshield.domain.policy import PolicyEngine


@dataclass(frozen=True)
class Decision:
    """A verdict; ``sanitized_text`` is present only when the verdict is ``SANITIZE``."""

    verdict: Verdict
    sanitized_text: str | None = None


class PolicyEnforcer:
    """Applies one policy profile and one sanitisation strategy to analysed text."""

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
        spans = (span for finding in analysis.findings for span in finding.spans)
        return Decision(verdict, self._sanitizer.redact(text, spans))
