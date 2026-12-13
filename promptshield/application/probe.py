"""Runs the input firewall on a text without logging it: for benchmarks and red teaming."""

from __future__ import annotations

from dataclasses import dataclass

from promptshield.application.scan_pipeline import ScanPipeline
from promptshield.application.stopwatch import Stopwatch
from promptshield.domain.models import RiskScore, Verdict
from promptshield.domain.policy import PolicyEngine


@dataclass(frozen=True)
class ProbeResult:
    """The verdict for one text and which detectors would have flagged it on their own."""

    verdict: Verdict
    score: RiskScore
    latency_ms: float
    flagging_detectors: frozenset[str]

    @property
    def is_flagged(self) -> bool:
        return self.verdict is not Verdict.ALLOW


class FirewallProbe:
    def __init__(self, pipeline: ScanPipeline, policy_engine: PolicyEngine) -> None:
        self._pipeline = pipeline
        self._policy_engine = policy_engine

    @property
    def profile_name(self) -> str:
        return self._policy_engine.profile_name

    @property
    def detector_names(self) -> tuple[str, ...]:
        return self._pipeline.detector_names

    def probe(self, text: str) -> ProbeResult:

        stopwatch = Stopwatch()
        analysis = self._pipeline.analyze(text)
        flagging = frozenset(
            finding.detector_name
            for finding in analysis.findings
            if self._policy_engine.decide_input(finding.score) is not Verdict.ALLOW
        )
        return ProbeResult(
            verdict=self._policy_engine.decide_input(analysis.score),
            score=analysis.score,
            latency_ms=stopwatch.elapsed_ms(),
            flagging_detectors=flagging,
        )
