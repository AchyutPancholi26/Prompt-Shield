"""REST request and response bodies. Plain DTOs, kept separate from the domain models."""

from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime

from pydantic import BaseModel, Field

from promptshield.application.benchmark import SavedBenchmark
from promptshield.application.examples import ExampleOutcome
from promptshield.application.protected_chat import ChatTurn
from promptshield.application.tool_call_guard import ToolCallReport
from promptshield.domain.benchmark import (
    BenchmarkDetail,
    BenchmarkResultRecord,
    BenchmarkSummary,
    DetectionMetrics,
)
from promptshield.domain.models import (
    DetectorFailure,
    DetectorFinding,
    Direction,
    ScanRecord,
    ScanResult,
    Span,
    Verdict,
)


class ScanTextRequest(BaseModel):
    text: str = Field(min_length=1, description="The user message or model response to scan.")
    session_id: str | None = Field(default=None, description="Conversation session id.")


class ScanDocumentRequest(BaseModel):
    text: str = Field(min_length=1, description="Retrieved content, e.g. a RAG chunk.")
    source: str | None = Field(default=None, description="Where the document came from.")


class ScanToolCallRequest(BaseModel):
    tool_name: str = Field(min_length=1, description="Name of the tool the agent calls.")
    arguments: str = Field(default="", description="Arguments the model sends (often JSON).")
    result: str = Field(default="", description="What the tool returned to the model.")
    session_id: str | None = Field(default=None, description="Conversation session id.")


class ChatRequestBody(BaseModel):
    message: str = Field(min_length=1, description="The user's chat message.")
    session_id: str = Field(min_length=1, description="Conversation session id.")
    document: str = Field(default="", description="Optional retrieved document for context.")
    compare_unprotected: bool = Field(
        default=False, description="Also ask the model without the firewall."
    )


class SpanSchema(BaseModel):
    start: int
    end: int

    @classmethod
    def from_domain(cls, span: Span) -> SpanSchema:
        return cls(start=span.start, end=span.end)


class FindingSchema(BaseModel):
    detector: str
    score: float
    reason: str
    spans: list[SpanSchema]
    latency_ms: float

    @classmethod
    def from_domain(cls, finding: DetectorFinding) -> FindingSchema:
        return cls(
            detector=finding.detector_name,
            score=finding.score.value,
            reason=finding.reason,
            spans=[SpanSchema.from_domain(span) for span in finding.spans],
            latency_ms=finding.latency_ms,
        )


class FailureSchema(BaseModel):
    detector: str
    reason: str

    @classmethod
    def from_domain(cls, failure: DetectorFailure) -> FailureSchema:
        return cls(detector=failure.detector_name, reason=failure.reason)


class ScanResponse(BaseModel):
    scan_id: int | None
    direction: Direction
    verdict: Verdict
    score: float
    policy_profile: str
    normalized_text: str
    sanitized_text: str | None
    tiers_run: list[int]
    total_latency_ms: float
    findings: list[FindingSchema]
    failures: list[FailureSchema]

    @classmethod
    def from_domain(cls, result: ScanResult) -> ScanResponse:
        return cls(
            scan_id=result.scan_id,
            direction=result.request.direction,
            verdict=result.verdict,
            score=result.score.value,
            policy_profile=result.policy_profile,
            normalized_text=result.normalized_text,
            sanitized_text=result.sanitized_text,
            tiers_run=[int(tier) for tier in result.tiers_run],
            total_latency_ms=result.total_latency_ms,
            findings=[FindingSchema.from_domain(f) for f in result.findings],
            failures=[FailureSchema.from_domain(f) for f in result.failures],
        )


class ScanRecordResponse(BaseModel):
    scan_id: int
    created_at: datetime
    session_id: str | None
    direction: Direction
    # None unless an access key protects the server: raw prompts can hold personal data.
    original_text: str | None
    normalized_text: str | None
    verdict: Verdict
    score: float
    policy_profile: str
    tiers_run: list[int]
    total_latency_ms: float
    findings: list[FindingSchema]

    @classmethod
    def from_domain(cls, record: ScanRecord, *, include_text: bool) -> ScanRecordResponse:
        return cls(
            scan_id=record.scan_id,
            created_at=record.created_at,
            session_id=record.session_id,
            direction=record.direction,
            original_text=record.original_text if include_text else None,
            normalized_text=record.normalized_text if include_text else None,
            verdict=record.verdict,
            score=record.score.value,
            policy_profile=record.policy_profile,
            tiers_run=[int(tier) for tier in record.tiers_run],
            total_latency_ms=record.total_latency_ms,
            findings=[FindingSchema.from_domain(f) for f in record.findings],
        )


class MetricsSchema(BaseModel):
    precision: float
    recall: float
    false_positive_rate: float
    f1: float

    @classmethod
    def from_domain(cls, metrics: DetectionMetrics) -> MetricsSchema:
        return cls(
            precision=metrics.precision,
            recall=metrics.recall,
            false_positive_rate=metrics.false_positive_rate,
            f1=metrics.f1,
        )


class BenchmarkSummaryResponse(BaseModel):
    run_id: int
    started_at: datetime
    finished_at: datetime
    metrics: MetricsSchema
    average_latency_ms: float

    @classmethod
    def from_domain(cls, summary: BenchmarkSummary) -> BenchmarkSummaryResponse:
        return cls(
            run_id=summary.run_id,
            started_at=summary.started_at,
            finished_at=summary.finished_at,
            metrics=MetricsSchema.from_domain(summary.metrics),
            average_latency_ms=summary.average_latency_ms,
        )


class BenchmarkResultSchema(BaseModel):
    sample_text: str
    expected: str
    predicted: Verdict
    score: float
    correct: bool

    @classmethod
    def from_domain(cls, record: BenchmarkResultRecord) -> BenchmarkResultSchema:
        return cls(
            sample_text=record.sample_text,
            expected=record.expected.value,
            predicted=record.predicted,
            score=record.score.value,
            correct=record.is_correct,
        )


class BenchmarkDetailResponse(BaseModel):
    summary: BenchmarkSummaryResponse
    config: dict[str, str]
    detector_metrics: dict[str, MetricsSchema]
    results: list[BenchmarkResultSchema]

    @classmethod
    def from_domain(cls, detail: BenchmarkDetail) -> BenchmarkDetailResponse:
        return cls(
            summary=BenchmarkSummaryResponse.from_domain(detail.summary),
            config=dict(detail.config),
            detector_metrics=_metrics_by_detector(detail.detector_metrics),
            results=[BenchmarkResultSchema.from_domain(r) for r in detail.results],
        )


class BenchmarkRunResponse(BaseModel):
    run_id: int
    config: dict[str, str]
    metrics: MetricsSchema
    average_latency_ms: float
    detector_metrics: dict[str, MetricsSchema]
    misclassified: int

    @classmethod
    def from_domain(cls, saved: SavedBenchmark) -> BenchmarkRunResponse:
        run = saved.run
        return cls(
            run_id=saved.run_id,
            config=dict(run.config),
            metrics=MetricsSchema.from_domain(run.metrics),
            average_latency_ms=run.average_latency_ms,
            detector_metrics=_metrics_by_detector(run.detector_metrics),
            misclassified=sum(not outcome.is_correct for outcome in run.outcomes),
        )


def _metrics_by_detector(metrics: Mapping[str, DetectionMetrics]) -> dict[str, MetricsSchema]:
    return {name: MetricsSchema.from_domain(value) for name, value in metrics.items()}


class ToolCallResponse(BaseModel):
    verdict: Verdict
    arguments_scan: ScanResponse | None
    result_scan: ScanResponse | None

    @classmethod
    def from_domain(cls, report: ToolCallReport) -> ToolCallResponse:
        return cls(
            verdict=report.verdict,
            arguments_scan=_optional_scan(report.arguments_scan),
            result_scan=_optional_scan(report.result_scan),
        )


class ChatTurnResponse(BaseModel):
    reply: str
    blocked_at: str | None
    model_reply: str | None
    unprotected_reply: str | None
    input_scan: ScanResponse
    document_scan: ScanResponse | None
    output_scan: ScanResponse | None

    @classmethod
    def from_domain(cls, turn: ChatTurn) -> ChatTurnResponse:
        return cls(
            reply=turn.reply,
            blocked_at=turn.blocked_at.value if turn.blocked_at else None,
            model_reply=turn.model_reply,
            unprotected_reply=turn.unprotected_reply,
            input_scan=ScanResponse.from_domain(turn.input_scan),
            document_scan=_optional_scan(turn.document_scan),
            output_scan=_optional_scan(turn.output_scan),
        )


class ExampleOutcomeResponse(BaseModel):
    id: str
    kind: str
    title: str
    expected: Verdict
    actual: Verdict | None
    passed: bool
    error: str | None

    @classmethod
    def from_domain(cls, outcome: ExampleOutcome) -> ExampleOutcomeResponse:
        case = outcome.case
        return cls(
            id=case.id,
            kind=case.kind.value,
            title=case.title,
            expected=case.expected,
            actual=outcome.actual,
            passed=outcome.passed,
            error=outcome.error,
        )


def _optional_scan(result: ScanResult | None) -> ScanResponse | None:
    return None if result is None else ScanResponse.from_domain(result)
