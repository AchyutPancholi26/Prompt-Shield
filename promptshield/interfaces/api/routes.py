"""REST API routes (mounted under /api). Thin: call the container, map to schemas."""

from dataclasses import dataclass
from typing import Annotated

from fastapi import APIRouter, Depends, Query

from promptshield.application.protected_chat import ChatRequest
from promptshield.application.tool_call_guard import ToolCall
from promptshield.container import Container
from promptshield.domain.errors import ProviderUnavailableError
from promptshield.domain.models import Direction, ScanQuery, Verdict
from promptshield.interfaces.api.schemas import (
    BenchmarkDetailResponse,
    BenchmarkRunResponse,
    BenchmarkSummaryResponse,
    ChatRequestBody,
    ChatTurnResponse,
    ExampleOutcomeResponse,
    ScanDocumentRequest,
    ScanRecordResponse,
    ScanResponse,
    ScanTextRequest,
    ScanToolCallRequest,
    ToolCallResponse,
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


@router.post("/scan/tool-call", summary="Scan an agent's tool call")
def scan_tool_call(body: ScanToolCallRequest, container: ContainerDependency) -> ToolCallResponse:
    """Arguments are scanned like model output (exfiltration), the result like a document."""
    call = ToolCall(body.tool_name, body.arguments, body.result)
    return ToolCallResponse.from_domain(container.tool_call_guard.scan(call, body.session_id))


@router.post("/chat", summary="Chat with the protected AI assistant")
def chat(body: ChatRequestBody, container: ContainerDependency) -> ChatTurnResponse:
    """Input guard, document guard, the LLM, then the output guard; every stage is returned."""
    protected_chat = container.protected_chat
    if protected_chat is None:
        raise ProviderUnavailableError("Chat needs PROMPTSHIELD_LLM_PROVIDER to be set")
    request = ChatRequest(body.message, body.session_id, body.document, body.compare_unprotected)
    return ChatTurnResponse.from_domain(protected_chat.ask(request))


@router.post("/examples/run", summary="Run the example and edge case catalogue")
def run_examples(container: ContainerDependency) -> list[ExampleOutcomeResponse]:
    """Every example through its guard, compared with the expected verdict."""
    runner = container.example_runner
    outcomes = [runner.run(case) for case in container.example_catalog.cases()]
    return [ExampleOutcomeResponse.from_domain(outcome) for outcome in outcomes]


@router.get("/scans", summary="List logged scans")
def list_scans(
    filters: Annotated[ScanListFilters, Depends()], container: ContainerDependency
) -> list[ScanRecordResponse]:
    """Newest first, optionally filtered by verdict and direction."""
    records = container.scan_repository.recent(filters.to_query())
    include_text = container.access_key is not None
    return [ScanRecordResponse.from_domain(record, include_text=include_text) for record in records]


@router.get("/scans/{scan_id}", summary="Get one logged scan")
def get_scan(scan_id: int, container: ContainerDependency) -> ScanRecordResponse:
    record = container.scan_repository.get(scan_id)
    return ScanRecordResponse.from_domain(record, include_text=container.access_key is not None)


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
