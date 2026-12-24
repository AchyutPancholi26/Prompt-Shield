from promptshield.application.policy_enforcer import OutputPolicyEnforcer
from promptshield.application.sanitizer import REDACTION_MARKER, RedactionSanitizer
from promptshield.application.scan_pipeline import ScanAnalysis
from promptshield.domain.models import DetectorFinding, RiskScore, ScanContent, Span, Verdict
from promptshield.domain.policy import OutputRules, PolicyEngine, PolicyProfile, ScoreThresholds

TEXT = "mail me at a@b.co, secret pscanary-0123456789abcdef"
EMAIL = Span(11, 17)
CANARY = Span(26, 51)


def _enforcer() -> OutputPolicyEnforcer:
    rules = OutputRules(block_on=frozenset({"canary_leak"}), sanitize_on=frozenset({"pii"}))
    profile = PolicyProfile("default", ScoreThresholds(0.35, 0.75), rules)
    return OutputPolicyEnforcer(PolicyEngine(profile), RedactionSanitizer())


def _finding(name: str, score: float, span: Span) -> DetectorFinding:
    return DetectorFinding(name, RiskScore(score), name, spans=(span,))


def _analysis(*findings: DetectorFinding) -> ScanAnalysis:
    score = max((f.score for f in findings), default=RiskScore.safe())
    return ScanAnalysis(ScanContent.unnormalized(TEXT), score, findings, (), ())


def test_blocks_when_a_block_on_detector_matched() -> None:
    decision = _enforcer().decide(TEXT, _analysis(_finding("canary_leak", 1.0, CANARY)))

    assert decision.verdict is Verdict.BLOCK
    assert decision.sanitized_text is None


def test_blocking_wins_over_sanitizing() -> None:
    findings = (_finding("pii", 1.0, EMAIL), _finding("canary_leak", 1.0, CANARY))

    assert _enforcer().decide(TEXT, _analysis(*findings)).verdict is Verdict.BLOCK


def test_sanitizes_only_the_spans_of_sanitize_on_detectors() -> None:
    findings = (_finding("pii", 1.0, EMAIL), _finding("other", 0.9, CANARY))

    decision = _enforcer().decide(TEXT, _analysis(*findings))

    assert decision.verdict is Verdict.SANITIZE
    assert (
        decision.sanitized_text
        == f"mail me at {REDACTION_MARKER}, secret pscanary-0123456789abcdef"
    )


def test_ignores_findings_below_the_match_score() -> None:
    decision = _enforcer().decide(TEXT, _analysis(_finding("canary_leak", 0.4, CANARY)))

    assert decision.verdict is Verdict.ALLOW


def test_allows_when_nothing_matched() -> None:
    assert _enforcer().decide(TEXT, _analysis()).verdict is Verdict.ALLOW


def test_reports_the_profile_it_enforces() -> None:
    assert _enforcer().profile_name == "default"


def test_sanitizes_whole_response_when_a_sanitize_on_finding_has_no_location() -> None:
    spanless = DetectorFinding("pii", RiskScore(1.0), "found PII somewhere")

    decision = _enforcer().decide(TEXT, _analysis(spanless))

    assert decision.sanitized_text == REDACTION_MARKER
