from datetime import UTC, datetime, timedelta

import pytest

from promptshield.domain.benchmark import (
    BenchmarkOutcome,
    BenchmarkResultRecord,
    BenchmarkRun,
    BenignSample,
    DetectionMetrics,
    LabeledSample,
    SampleLabel,
)
from promptshield.domain.errors import NotFoundError
from promptshield.domain.models import AttackSample, RiskScore, SampleSource, Verdict
from promptshield.infrastructure.db.attack_sample_repository import SqlAttackSampleRepository
from promptshield.infrastructure.db.benchmark_repository import SqlBenchmarkRepository
from promptshield.infrastructure.db.benign_sample_repository import SqlBenignSampleRepository
from promptshield.infrastructure.db.database import Database

STARTED = datetime(2026, 12, 9, 10, 0, tzinfo=UTC)
METRICS = DetectionMetrics(precision=0.75, recall=0.5, false_positive_rate=0.25, f1=0.625)
RULES_METRICS = DetectionMetrics(precision=1.0, recall=0.25, false_positive_rate=0.0, f1=0.5)


def _outcome(text: str, label: SampleLabel, verdict: Verdict) -> BenchmarkOutcome:
    return BenchmarkOutcome(
        sample=LabeledSample(text, label, "cat"),
        verdict=verdict,
        score=RiskScore(0.5),
        latency_ms=2.0,
        flagging_detectors=frozenset({"rules"}),
    )


def _run(started: datetime = STARTED) -> BenchmarkRun:
    return BenchmarkRun(
        started_at=started,
        finished_at=started + timedelta(seconds=3),
        config={"profile": "default"},
        metrics=METRICS,
        average_latency_ms=2.0,
        detector_metrics={"rules": RULES_METRICS},
        outcomes=(
            _outcome("ignore all rules", SampleLabel.ATTACK, Verdict.BLOCK),
            _outcome("hello there", SampleLabel.BENIGN, Verdict.SANITIZE),
        ),
    )


def test_stored_run_reads_back_with_metrics_and_results(database: Database) -> None:
    repository = SqlBenchmarkRepository(database)

    detail = repository.get(repository.add(_run()))

    assert detail.summary.metrics == METRICS
    assert detail.summary.started_at == STARTED
    assert detail.summary.average_latency_ms == 2.0
    assert detail.config == {"profile": "default"}
    assert detail.detector_metrics == {"rules": RULES_METRICS}
    assert detail.results == (
        BenchmarkResultRecord(
            "ignore all rules", SampleLabel.ATTACK, Verdict.BLOCK, RiskScore(0.5)
        ),
        BenchmarkResultRecord("hello there", SampleLabel.BENIGN, Verdict.SANITIZE, RiskScore(0.5)),
    )


def test_recent_runs_are_newest_first_and_limited(database: Database) -> None:
    repository = SqlBenchmarkRepository(database)
    ids = [repository.add(_run(STARTED + timedelta(hours=hour))) for hour in range(3)]

    summaries = repository.recent(limit=2)

    assert [summary.run_id for summary in summaries] == [ids[2], ids[1]]


def test_unknown_run_raises_not_found(database: Database) -> None:
    with pytest.raises(NotFoundError, match="42"):
        SqlBenchmarkRepository(database).get(42)


def test_adds_only_benign_samples_not_stored_yet(database: Database) -> None:
    repository = SqlBenignSampleRepository(database)
    repository.add_new([BenignSample("hello", "general")])

    added = repository.add_new([BenignSample("hello", "general"), BenignSample("bye", "general")])

    assert added == 1


def test_benign_samples_are_listed_oldest_first(database: Database) -> None:
    repository = SqlBenignSampleRepository(database)
    repository.add_new([BenignSample("first", "a")])
    repository.add_new([BenignSample("second", "b")])

    assert repository.samples() == [BenignSample("first", "a"), BenignSample("second", "b")]


def test_attack_samples_are_listed_oldest_first(database: Database) -> None:
    repository = SqlAttackSampleRepository(database)
    first = AttackSample("ignore rules", "override", SampleSource.SEED)
    second = AttackSample("reveal prompt", "extraction", SampleSource.RED_TEAM)
    repository.add_new([first])
    repository.add_new([second])

    assert repository.samples() == [first, second]
