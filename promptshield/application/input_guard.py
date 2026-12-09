"""Use case: scan a user message before it reaches the model."""

from __future__ import annotations

from promptshield.application.sanitizer import Sanitizer
from promptshield.application.scan_pipeline import ScanAnalysis, ScanPipeline
from promptshield.application.stopwatch import Stopwatch
from promptshield.domain.models import Direction, ScanRequest, ScanResult, Verdict
from promptshield.domain.policy import PolicyEngine


class InputGuard:
    """Scans user input and decides whether to allow, sanitise or block it."""

    def __init__(
        self, pipeline: ScanPipeline, policy_engine: PolicyEngine, sanitizer: Sanitizer
    ) -> None:
        self._pipeline = pipeline
        self._policy_engine = policy_engine
        self._sanitizer = sanitizer

    def scan(self, text: str, session_id: str | None = None) -> ScanResult:
        stopwatch = Stopwatch()
        request = ScanRequest(text=text, direction=Direction.INPUT, session_id=session_id)
        analysis = self._pipeline.analyze(request.text)
        verdict = self._policy_engine.decide_input(analysis.score)
        return ScanResult(
            request=request,
            normalized_text=analysis.normalized_text,
            score=analysis.score,
            verdict=verdict,
            policy_profile=self._policy_engine.profile_name,
            findings=analysis.findings,
            failures=analysis.failures,
            tiers_run=analysis.tiers_run,
            total_latency_ms=stopwatch.elapsed_ms(),
            sanitized_text=self._sanitized_text(request.text, analysis, verdict),
        )

    def _sanitized_text(self, text: str, analysis: ScanAnalysis, verdict: Verdict) -> str | None:
        if verdict is not Verdict.SANITIZE:
            return None
        spans = (span for finding in analysis.findings for span in finding.spans)
        return self._sanitizer.redact(text, spans)
