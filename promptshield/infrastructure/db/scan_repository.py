"""SQLite audit log of scans and their detector findings."""

from __future__ import annotations

from sqlalchemy import Select, func, select
from sqlalchemy.orm import selectinload

from promptshield.domain.errors import NotFoundError
from promptshield.domain.models import (
    DetectorFinding,
    Direction,
    RiskScore,
    ScanQuery,
    ScanRecord,
    ScanResult,
    Span,
    Tier,
    Verdict,
)
from promptshield.domain.ports import ScanRepository
from promptshield.infrastructure.db.database import Database
from promptshield.infrastructure.db.tables import DetectorFindingRow, ScanRow, as_utc


class SqlScanRepository(ScanRepository):
    def __init__(self, database: Database) -> None:
        self._database = database

    def add(self, result: ScanResult) -> int:
        row = _scan_row(result)
        with self._database.session() as session:
            session.add(row)
            session.flush()
            return row.id

    def recent(self, query: ScanQuery) -> list[ScanRecord]:
        statement = (
            select(ScanRow)
            .options(selectinload(ScanRow.findings))
            .order_by(ScanRow.id.desc())
            .limit(query.limit)
            .offset(query.offset)
        )
        with self._database.session() as session:
            return [_scan_record(row) for row in session.scalars(_filtered(statement, query))]

    def get(self, scan_id: int) -> ScanRecord:
        with self._database.session() as session:
            row = session.get(ScanRow, scan_id, options=[selectinload(ScanRow.findings)])
            if row is None:
                raise NotFoundError(f"Scan {scan_id} does not exist")
            return _scan_record(row)

    def verdict_counts(self) -> dict[Verdict, int]:
        statement = select(ScanRow.verdict, func.count()).group_by(ScanRow.verdict)
        with self._database.session() as session:
            counted = {Verdict(verdict): count for verdict, count in session.execute(statement)}
        return {verdict: counted.get(verdict, 0) for verdict in Verdict}


def _filtered(statement: Select[ScanRow], query: ScanQuery) -> Select[ScanRow]:
    if query.verdict is not None:
        statement = statement.where(ScanRow.verdict == query.verdict.value)
    if query.direction is not None:
        statement = statement.where(ScanRow.direction == query.direction.value)
    return statement


def _scan_row(result: ScanResult) -> ScanRow:
    return ScanRow(
        session_id=result.request.session_id,
        direction=result.request.direction.value,
        original_text=result.request.text,
        normalized_text=result.normalized_text,
        final_score=result.score.value,
        verdict=result.verdict.value,
        policy_profile=result.policy_profile,
        tiers_run=[int(tier) for tier in result.tiers_run],
        total_latency_ms=result.total_latency_ms,
        findings=[_finding_row(finding) for finding in result.findings],
    )


def _finding_row(finding: DetectorFinding) -> DetectorFindingRow:
    return DetectorFindingRow(
        detector_name=finding.detector_name,
        score=finding.score.value,
        reason=finding.reason,
        spans_json=[[span.start, span.end] for span in finding.spans],
        latency_ms=finding.latency_ms,
    )


def _scan_record(row: ScanRow) -> ScanRecord:
    return ScanRecord(
        scan_id=row.id,
        created_at=as_utc(row.created_at),
        session_id=row.session_id,
        direction=Direction(row.direction),
        original_text=row.original_text,
        normalized_text=row.normalized_text,
        score=RiskScore(row.final_score),
        verdict=Verdict(row.verdict),
        policy_profile=row.policy_profile,
        tiers_run=tuple(Tier(tier) for tier in row.tiers_run),
        total_latency_ms=row.total_latency_ms,
        findings=tuple(_finding(finding_row) for finding_row in row.findings),
    )


def _finding(row: DetectorFindingRow) -> DetectorFinding:
    return DetectorFinding(
        detector_name=row.detector_name,
        score=RiskScore(row.score),
        reason=row.reason,
        spans=tuple(Span(start, end) for start, end in row.spans_json),
        latency_ms=row.latency_ms,
    )
