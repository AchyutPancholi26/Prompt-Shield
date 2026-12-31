"""The scan use case shared by every guard: analyse, apply the policy, record the scan."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import replace

from promptshield.application.policy_enforcer import Enforcer
from promptshield.application.scan_pipeline import ScanAnalysis, ScanPipeline
from promptshield.application.stopwatch import Stopwatch
from promptshield.domain.models import ScanRequest, ScanResult
from promptshield.domain.ports import ScanRepository


class RequestAnalyzer(ABC):
    """Produces the pipeline analysis for one scan request."""

    @abstractmethod
    def analyze(self, request: ScanRequest) -> ScanAnalysis:
        """Analyse ``request``; may use context such as earlier messages of its session."""


class SingleTextAnalyzer(RequestAnalyzer):
    """Analyses the request text on its own, without any conversation context."""

    def __init__(self, pipeline: ScanPipeline) -> None:
        self._pipeline = pipeline

    def analyze(self, request: ScanRequest) -> ScanAnalysis:
        return self._pipeline.analyze(request.text)


class Guard:
    """Scans one request, decides its verdict with one policy profile, and records the scan."""

    def __init__(
        self, analyzer: RequestAnalyzer, enforcer: Enforcer, scans: ScanRepository
    ) -> None:
        self._analyzer = analyzer
        self._enforcer = enforcer
        self._scans = scans

    def scan(self, request: ScanRequest) -> ScanResult:
        stopwatch = Stopwatch()
        analysis = self._analyzer.analyze(request)
        decision = self._enforcer.decide(request.text, analysis)
        result = ScanResult(
            request=request,
            normalized_text=analysis.normalized_text,
            score=analysis.score,
            verdict=decision.verdict,
            policy_profile=self._enforcer.profile_name,
            findings=analysis.findings,
            failures=analysis.failures,
            tiers_run=analysis.tiers_run,
            total_latency_ms=stopwatch.elapsed_ms(),
            sanitized_text=decision.sanitized_text,
        )
        return replace(result, scan_id=self._scans.add(result))
