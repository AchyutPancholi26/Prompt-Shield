"""REST API routes (mounted under /api). Thin: call the container, map to schemas."""

from dataclasses import dataclass
from typing import Annotated

from fastapi import APIRouter, Depends, Query

from promptshield.container import Container
from promptshield.domain.models import Direction, ScanQuery, Verdict
from promptshield.interfaces.api.schemas import (
    BenchmarkDetailResponse,
    BenchmarkRunResponse,
    BenchmarkSummaryResponse,
    ScanDocumentRequest,
    ScanRecordResponse,
    ScanResponse,
    ScanTextRequest,
)
from promptshield.interfaces.dependencies import get_container

router = APIRouter(tags=["api"])
ContainerDependency = Annotated[Container, Depends(get_container)]


@dataclass
class ScanListFilters:
    """Query parameters of the audit log listing."""

    limit: Annotated[int, Query(ge=1, le=100)] = 20
    offset: Annotated[int, Query(ge=0)] = 0
    verdict: Verdict | None = None
    direction: Direction | None = None

    def to_query(self) -> ScanQuery:
        return ScanQuery(self.limit, self.verdict, self.direction, self.offset)


@router.post("/scan/input", summary="Scan a user message")
def scan_input(body: ScanTextRequest, container: ContainerDependency) -> ScanResponse:
    """Scan user input before it reaches the model; the scan is logged."""
    return ScanResponse.from_domain(container.input_guard.scan(body.text, body.session_id))


@router.post("/scan/output", summary="Scan a model response")
def scan_output(body: ScanTextRequest, container: ContainerDependency) -> ScanResponse:
    """Scan a model response for leaked canaries, system prompt or personal data."""
    return ScanResponse.from_domain(container.output_guard.scan(body.text, body.session_id))


@router.post("/scan/document", summary="Scan a retrieved document")
def scan_document(body: ScanDocumentRequest, container: ContainerDependency) -> ScanResponse:
    """Scan retrieved content (indirect injection) with the stricter document profile."""
    result = container.input_guard.scan_document(body.text, body.source)
    return ScanResponse.from_domain(result)


@router.get("/scans", summary="List logged scans")
def list_scans(
    filters: Annotated[ScanListFilters, Depends()], container: ContainerDependency
) -> list[ScanRecordResponse]:
    """Newest first, optionally filtered by verdict and direction."""
    records = container.scan_repository.recent(filters.to_query())
    return [ScanRecordResponse.from_domain(record) for record in records]


@router.get("/scans/{scan_id}", summary="Get one logged scan")
def get_scan(scan_id: int, container: ContainerDependency) -> ScanRecordResponse:
    return ScanRecordResponse.from_domain(container.scan_repository.get(scan_id))


@router.post("/benchmarks", summary="Run a benchmark")
def run_benchmark(container: ContainerDependency) -> BenchmarkRunResponse:
    """Run all stored attack and benign samples through the firewall and save the run."""
    return BenchmarkRunResponse.from_domain(container.benchmark.run())


@router.get("/benchmarks", summary="List benchmark runs")
def list_benchmarks(
    container: ContainerDependency, limit: Annotated[int, Query(ge=1, le=100)] = 20
) -> list[BenchmarkSummaryResponse]:
    summaries = container.benchmark_runs.recent(limit)
    return [BenchmarkSummaryResponse.from_domain(summary) for summary in summaries]


@router.get("/benchmarks/{run_id}", summary="Get one benchmark run")
def get_benchmark(run_id: int, container: ContainerDependency) -> BenchmarkDetailResponse:
    """Per-detector metrics and every sample result of one run."""
    return BenchmarkDetailResponse.from_domain(container.benchmark_runs.get(run_id))
