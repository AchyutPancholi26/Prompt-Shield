"""Use case: scan a user message before it reaches the model, and log the scan."""

from __future__ import annotations

from promptshield.application.conversation_analyzer import ConversationAnalyzer
from promptshield.application.policy_enforcer import PolicyEnforcer
from promptshield.application.stopwatch import Stopwatch
from promptshield.domain.models import Direction, ScanRequest, ScanResult
from promptshield.domain.ports import ScanRepository


class InputGuard:
    """Scans user input, decides whether to allow, sanitise or block it, and records the scan."""

    def __init__(
        self, analyzer: ConversationAnalyzer, enforcer: PolicyEnforcer, scans: ScanRepository
    ) -> None:
        self._analyzer = analyzer
        self._enforcer = enforcer
        self._scans = scans

    def scan(self, text: str, session_id: str | None = None) -> ScanResult:
        stopwatch = Stopwatch()
        request = ScanRequest(text=text, direction=Direction.INPUT, session_id=session_id)
        analysis = self._analyzer.analyze_turn(request.text, session_id)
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
        self._scans.add(result)
        return result
