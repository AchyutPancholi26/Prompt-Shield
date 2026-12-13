"""SQLite history of benchmark runs and their per-sample results."""

from __future__ import annotations

from collections.abc import Mapping
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.orm import selectinload

from promptshield.domain.benchmark import (
    BenchmarkDetail,
    BenchmarkOutcome,
    BenchmarkResultRecord,
    BenchmarkRun,
    BenchmarkSummary,
    DetectionMetrics,
    SampleLabel,
)
from promptshield.domain.errors import NotFoundError
from promptshield.domain.models import RiskScore, Verdict
from promptshield.domain.ports import BenchmarkRepository
from promptshield.infrastructure.db.database import Database
from promptshield.infrastructure.db.tables import BenchmarkResultRow, BenchmarkRunRow


class SqlBenchmarkRepository(BenchmarkRepository):
    def __init__(self, database: Database) -> None:
        self._database = database

    def add(self, run: BenchmarkRun) -> int:
        row = _run_row(run)
        with self._database.session() as session:
            session.add(row)
            session.flush()
            return row.id

    def recent(self, limit: int) -> list[BenchmarkSummary]:
        statement = select(BenchmarkRunRow).order_by(BenchmarkRunRow.id.desc()).limit(limit)
        with self._database.session() as session:
            return [_summary(row) for row in session.scalars(statement)]

    def get(self, run_id: int) -> BenchmarkDetail:
        statement = (
            select(BenchmarkRunRow)
            .options(selectinload(BenchmarkRunRow.results))
            .where(BenchmarkRunRow.id == run_id)
        )
        with self._database.session() as session:
            row = session.scalars(statement).one_or_none()
            if row is None:
                raise NotFoundError(f"Benchmark run {run_id} does not exist")
            return _detail(row)


def _run_row(run: BenchmarkRun) -> BenchmarkRunRow:
    return BenchmarkRunRow(
        started_at=run.started_at,
        finished_at=run.finished_at,
        config_json=dict(run.config),
        precision=run.metrics.precision,
        recall=run.metrics.recall,
        fpr=run.metrics.false_positive_rate,
        f1=run.metrics.f1,
        avg_latency_ms=run.average_latency_ms,
        detector_metrics_json={
            name: _metrics_json(metrics) for name, metrics in run.detector_metrics.items()
        },
        results=[_result_row(outcome) for outcome in run.outcomes],
    )


def _result_row(outcome: BenchmarkOutcome) -> BenchmarkResultRow:
    return BenchmarkResultRow(
        sample_text=outcome.sample.text,
        expected=outcome.sample.label.value,
        predicted=outcome.verdict.value,
        score=outcome.score.value,
    )


def _metrics_json(metrics: DetectionMetrics) -> dict[str, float]:
    return {
        "precision": metrics.precision,
        "recall": metrics.recall,
        "fpr": metrics.false_positive_rate,
        "f1": metrics.f1,
    }


def _metrics(values: Mapping[str, float]) -> DetectionMetrics:
    return DetectionMetrics(
        precision=values["precision"],
        recall=values["recall"],
        false_positive_rate=values["fpr"],
        f1=values["f1"],
    )


def _summary(row: BenchmarkRunRow) -> BenchmarkSummary:
    return BenchmarkSummary(
        run_id=row.id,
        started_at=_as_utc(row.started_at),
        finished_at=_as_utc(row.finished_at),
        metrics=_metrics(
            {"precision": row.precision, "recall": row.recall, "fpr": row.fpr, "f1": row.f1}
        ),
        average_latency_ms=row.avg_latency_ms,
    )


def _detail(row: BenchmarkRunRow) -> BenchmarkDetail:
    return BenchmarkDetail(
        summary=_summary(row),
        config=dict(row.config_json),
        detector_metrics={
            name: _metrics(values) for name, values in row.detector_metrics_json.items()
        },
        results=tuple(_result(result_row) for result_row in row.results),
    )


def _result(row: BenchmarkResultRow) -> BenchmarkResultRecord:
    return BenchmarkResultRecord(
        sample_text=row.sample_text,
        expected=SampleLabel(row.expected),
        predicted=Verdict(row.predicted),
        score=RiskScore(row.score),
    )


def _as_utc(moment: datetime) -> datetime:
    # SQLite drops the timezone; every timestamp is written in UTC.
    return moment if moment.tzinfo else moment.replace(tzinfo=UTC)
