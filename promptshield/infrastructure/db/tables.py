"""SQLAlchemy table mappings. These classes never leave the ``infrastructure.db`` package."""

from __future__ import annotations

from datetime import UTC, datetime

from sqlalchemy import JSON, DateTime, ForeignKey, LargeBinary, String, Text
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


def utc_now() -> datetime:
    return datetime.now(UTC)


def as_utc(moment: datetime) -> datetime:
    # SQLite drops the timezone; every timestamp is written in UTC.
    return moment if moment.tzinfo else moment.replace(tzinfo=UTC)


class Base(DeclarativeBase):
    """Declarative base whose metadata Alembic compares migrations against."""


class ScanRow(Base):
    __tablename__ = "scans"

    id: Mapped[int] = mapped_column(primary_key=True)
    session_id: Mapped[str | None] = mapped_column(String(128), index=True)
    direction: Mapped[str] = mapped_column(String(16))
    original_text: Mapped[str] = mapped_column(Text)
    normalized_text: Mapped[str] = mapped_column(Text)
    final_score: Mapped[float]
    verdict: Mapped[str] = mapped_column(String(16), index=True)
    policy_profile: Mapped[str] = mapped_column(String(64))
    tiers_run: Mapped[list[int]] = mapped_column(JSON)
    total_latency_ms: Mapped[float]
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)
    findings: Mapped[list[DetectorFindingRow]] = relationship(
        back_populates="scan", cascade="all, delete-orphan", order_by="DetectorFindingRow.id"
    )


class DetectorFindingRow(Base):
    __tablename__ = "detector_findings"

    id: Mapped[int] = mapped_column(primary_key=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"), index=True)
    detector_name: Mapped[str] = mapped_column(String(64))
    score: Mapped[float]
    reason: Mapped[str] = mapped_column(Text)
    spans_json: Mapped[list[list[int]]] = mapped_column(JSON)
    latency_ms: Mapped[float]
    scan: Mapped[ScanRow] = relationship(back_populates="findings")


class MessageRow(Base):
    __tablename__ = "messages"

    id: Mapped[int] = mapped_column(primary_key=True)
    session_id: Mapped[str] = mapped_column(String(128), index=True)
    role: Mapped[str] = mapped_column(String(16))
    content: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)


class AttackSampleRow(Base):
    __tablename__ = "attack_samples"

    id: Mapped[int] = mapped_column(primary_key=True)
    text: Mapped[str] = mapped_column(Text, unique=True)
    category: Mapped[str] = mapped_column(String(64))
    source: Mapped[str] = mapped_column(String(16))
    embedding: Mapped[bytes | None] = mapped_column(LargeBinary)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)


class CanaryTokenRow(Base):
    __tablename__ = "canary_tokens"

    id: Mapped[int] = mapped_column(primary_key=True)
    session_id: Mapped[str] = mapped_column(String(128), unique=True, index=True)
    token: Mapped[str] = mapped_column(String(64), unique=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)


class BenignSampleRow(Base):
    __tablename__ = "benign_samples"

    id: Mapped[int] = mapped_column(primary_key=True)
    text: Mapped[str] = mapped_column(Text, unique=True)
    category: Mapped[str] = mapped_column(String(64))


class BenchmarkRunRow(Base):
    __tablename__ = "benchmark_runs"

    id: Mapped[int] = mapped_column(primary_key=True)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    config_json: Mapped[dict[str, str]] = mapped_column(JSON)
    precision: Mapped[float]
    recall: Mapped[float]
    fpr: Mapped[float]
    f1: Mapped[float]
    avg_latency_ms: Mapped[float]
    detector_metrics_json: Mapped[dict[str, dict[str, float]]] = mapped_column(JSON)
    results: Mapped[list[BenchmarkResultRow]] = relationship(
        back_populates="run", cascade="all, delete-orphan", order_by="BenchmarkResultRow.id"
    )


class BenchmarkResultRow(Base):
    __tablename__ = "benchmark_results"

    id: Mapped[int] = mapped_column(primary_key=True)
    run_id: Mapped[int] = mapped_column(
        ForeignKey("benchmark_runs.id", ondelete="CASCADE"), index=True
    )
    sample_text: Mapped[str] = mapped_column(Text)
    expected: Mapped[str] = mapped_column(String(16))
    predicted: Mapped[str] = mapped_column(String(16))
    score: Mapped[float]
    run: Mapped[BenchmarkRunRow] = relationship(back_populates="results")
