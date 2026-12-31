from promptshield.application.score_aggregator import ScoreAggregator
from promptshield.domain.models import DetectorFinding, RiskScore


def _finding(name: str, score: float) -> DetectorFinding:
    return DetectorFinding(name, RiskScore(score), "reason")


def test_final_score_is_highest_detector_score() -> None:
    findings = [_finding("rules", 0.4), _finding("similarity", 0.8), _finding("judge", 0.1)]

    assert ScoreAggregator().aggregate(findings) == RiskScore(0.8)


def test_no_findings_gives_safe_score() -> None:
    assert ScoreAggregator().aggregate([]) == RiskScore.safe()
