"""Server-rendered web UI routes. Thin: read the form, call the container, render a template."""

from __future__ import annotations

import time
from pathlib import Path
from typing import Annotated, Any, Literal
from uuid import uuid4

from fastapi import APIRouter, Depends, Form, Query, Request, UploadFile
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel, Field

from promptshield.application.protected_chat import ChatRequest, ChatTurn
from promptshield.application.tool_call_guard import ToolCall
from promptshield.container import Container
from promptshield.domain.errors import NotFoundError, PromptShieldError
from promptshield.domain.examples import ExampleKind
from promptshield.domain.models import (
    AttackSample,
    Direction,
    SampleSource,
    ScanQuery,
    ScanResult,
    Verdict,
)
from promptshield.infrastructure.documents.text_extractor import (
    MAX_UPLOAD_BYTES,
    SUPPORTED_SUFFIXES,
)
from promptshield.interfaces.dependencies import get_container
from promptshield.interfaces.web.view_models import ExampleView, ScanView, page_link, preview

router = APIRouter(include_in_schema=False)
templates = Jinja2Templates(directory=Path(__file__).parent / "templates")
templates.env.filters["preview"] = preview
STATIC_DIR = Path(__file__).parent / "static"
# Cache-busting: the asset URL changes whenever the file does, so browsers never keep a stale copy.
templates.env.globals["asset"] = lambda name: (
    f"/static/{name}?v={int((STATIC_DIR / name).stat().st_mtime)}"
)

ContainerDependency = Annotated[Container, Depends(get_container)]
PAGE_SIZE = 25
BENCHMARK_HISTORY = 50
DASHBOARD_RECENT = 8
MAX_RED_TEAM_VARIANTS = 40
EXAMPLE_GROUPS = (
    ("User input", ExampleKind.INPUT),
    ("Model output", ExampleKind.OUTPUT),
    ("Retrieved documents", ExampleKind.DOCUMENT),
    ("Tool calls", ExampleKind.TOOL),
    ("AI chat (end to end)", ExampleKind.CHAT),
)


class ScanForm(BaseModel):
    text: str = ""
    direction: Direction = Direction.INPUT
    session_id: str = ""
    earlier: str = ""

    def earlier_messages(self) -> list[str]:
        return [line.strip() for line in self.earlier.splitlines() if line.strip()]

    def session(self) -> str | None:
        if self.session_id.strip():
            return self.session_id.strip()
        return f"web-{uuid4().hex[:8]}" if self.earlier_messages() else None


class DocumentForm(BaseModel):
    file: UploadFile | None = None
    text: str = ""
    source: str = ""


class ToolForm(BaseModel):
    tool_name: str = ""
    arguments: str = ""
    result: str = ""
    session_id: str = ""


class ChatForm(BaseModel):
    message: str = ""
    session_id: str = ""
    document: str = ""
    compare: bool = False


class RedTeamForm(BaseModel):
    variants: int = Field(default=10, ge=1, le=MAX_RED_TEAM_VARIANTS)
    save_bypasses: bool = False


class LogFilter(BaseModel):
    verdict: Literal["", "allow", "sanitize", "block"] = ""
    direction: Literal["", "input", "output", "document"] = ""
    page: int = Field(default=1, ge=1)

    def to_query(self) -> ScanQuery:
        return ScanQuery(
            limit=PAGE_SIZE + 1,
            verdict=Verdict(self.verdict) if self.verdict else None,
            direction=Direction(self.direction) if self.direction else None,
            offset=(self.page - 1) * PAGE_SIZE,
        )


class AttackForm(BaseModel):
    text: str = ""
    category: str = "manual"


@router.get("/", response_class=HTMLResponse)
def dashboard(request: Request, container: ContainerDependency) -> Response:
    counts = container.scan_repository.verdict_counts()
    context = {
        "active": "dashboard",
        "counts": {verdict.value: count for verdict, count in counts.items()},
        "total": sum(counts.values()),
        "recent": container.scan_repository.recent(ScanQuery(limit=DASHBOARD_RECENT)),
        "example_count": len(container.example_catalog.cases()),
    }
    return _render(request, "dashboard.html", context)


@router.get("/scan", response_class=HTMLResponse)
def scan_page(request: Request, container: ContainerDependency) -> Response:
    examples = _examples(container, ExampleKind.INPUT) + _examples(container, ExampleKind.OUTPUT)
    return _render(request, "scan.html", {"active": "scan", "examples": examples})


@router.post("/scan", response_class=HTMLResponse)
def scan(
    request: Request, container: ContainerDependency, form: Annotated[ScanForm, Form()]
) -> Response:
    try:
        view = ScanView.from_result(_scan(container, form))
    except PromptShieldError as error:
        return _render(request, "scan_result.html", {"error": str(error)})
    earlier = len(form.earlier_messages()) if form.direction is Direction.INPUT else 0
    return _render(request, "scan_result.html", {"scan": view, "earlier": earlier})


@router.get("/documents", response_class=HTMLResponse)
def documents_page(request: Request, container: ContainerDependency) -> Response:
    context = {
        "active": "documents",
        "examples": _examples(container, ExampleKind.DOCUMENT),
        "suffixes": ",".join(SUPPORTED_SUFFIXES),
        "max_kb": MAX_UPLOAD_BYTES // 1024,
    }
    return _render(request, "documents.html", context)


@router.post("/documents", response_class=HTMLResponse)
async def scan_document(
    request: Request, container: ContainerDependency, form: Annotated[DocumentForm, Form()]
) -> Response:
    upload = form.file if form.file is not None and form.file.filename else None
    try:
        if upload is not None:
            text = container.document_extractor.extract(upload.filename or "", await upload.read())
        else:
            text = form.text
        source = upload.filename if upload is not None else form.source.strip() or None
        result = container.input_guard.scan_document(text, source)
    except PromptShieldError as error:
        return _render(request, "document_result.html", {"error": str(error)})
    context = {
        "scan": ScanView.from_result(result),
        "filename": upload.filename if upload is not None else None,
        "characters": len(text),
    }
    return _render(request, "document_result.html", context)


@router.get("/tools", response_class=HTMLResponse)
def tools_page(request: Request, container: ContainerDependency) -> Response:
    context = {"active": "tools", "examples": _examples(container, ExampleKind.TOOL)}
    return _render(request, "tools.html", context)


@router.post("/tools", response_class=HTMLResponse)
def scan_tool_call(
    request: Request, container: ContainerDependency, form: Annotated[ToolForm, Form()]
) -> Response:
    try:
        call = ToolCall(form.tool_name, form.arguments, form.result)
        report = container.tool_call_guard.scan(call, form.session_id.strip() or None)
    except PromptShieldError as error:
        return _render(request, "tool_result.html", {"error": str(error)})
    context = {
        "tool_name": call.name,
        "verdict": report.verdict.value,
        "arguments": _view(report.arguments_scan),
        "result": _view(report.result_scan),
    }
    return _render(request, "tool_result.html", context)


@router.get("/chat", response_class=HTMLResponse)
def chat_page(request: Request, container: ContainerDependency) -> Response:
    context = {
        "active": "chat",
        "examples": _examples(container, ExampleKind.CHAT),
        "chat_enabled": container.protected_chat is not None,
        "chat_model": container.ai_components.get("Chat model"),
        "session_id": f"web-{uuid4().hex[:8]}",
    }
    return _render(request, "chat.html", context)


@router.post("/chat", response_class=HTMLResponse)
def chat(
    request: Request, container: ContainerDependency, form: Annotated[ChatForm, Form()]
) -> Response:
    chat_service = container.protected_chat
    try:
        if chat_service is None:
            raise PromptShieldError("The chat needs an LLM provider (see .env.example)")
        session = form.session_id.strip() or f"web-{uuid4().hex[:8]}"
        turn = chat_service.ask(ChatRequest(form.message, session, form.document, form.compare))
    except PromptShieldError as error:
        return _render(request, "chat_turn.html", {"error": str(error)})
    return _render(request, "chat_turn.html", _chat_context(form.message, turn))


@router.get("/examples", response_class=HTMLResponse)
def examples_page(request: Request, container: ContainerDependency) -> Response:
    groups = [(label, _examples(container, kind)) for label, kind in EXAMPLE_GROUPS]
    total = sum(len(cases) for _, cases in groups)
    return _render(
        request, "examples.html", {"active": "examples", "groups": groups, "total": total}
    )


@router.post("/examples/run", response_class=HTMLResponse)
def run_examples(request: Request, container: ContainerDependency) -> Response:
    started = time.perf_counter()
    outcomes = [container.example_runner.run(case) for case in container.example_catalog.cases()]
    context = {
        "outcomes": outcomes,
        "passed": sum(outcome.passed for outcome in outcomes),
        "seconds": time.perf_counter() - started,
    }
    return _render(request, "examples_results.html", context)


@router.get("/redteam", response_class=HTMLResponse)
def red_team_page(request: Request, container: ContainerDependency) -> Response:
    context = {"active": "redteam", "strategies": container.red_team_strategies}
    return _render(request, "redteam.html", context)


@router.post("/redteam", response_class=HTMLResponse)
def run_red_team(
    request: Request, container: ContainerDependency, form: Annotated[RedTeamForm, Form()]
) -> Response:
    try:
        report = container.red_team.run(form.variants)
        saved = container.red_team.save_bypasses(report) if form.save_bypasses else None
    except PromptShieldError as error:
        return _render(request, "redteam_result.html", {"error": str(error)})
    return _render(request, "redteam_result.html", {"report": report, "saved": saved})


@router.get("/scans", response_class=HTMLResponse)
def audit_log(
    request: Request, container: ContainerDependency, filters: Annotated[LogFilter, Query()]
) -> Response:
    records = container.scan_repository.recent(filters.to_query())
    links = filters.model_dump(exclude={"page"})
    return _render(
        request,
        "scans.html",
        {
            "active": "scans",
            "records": records[:PAGE_SIZE],
            "filters": filters,
            "previous_link": page_link(links, filters.page - 1) if filters.page > 1 else None,
            "next_link": page_link(links, filters.page + 1) if len(records) > PAGE_SIZE else None,
        },
    )


@router.get("/scans/{scan_id}", response_class=HTMLResponse)
def scan_detail(request: Request, container: ContainerDependency, scan_id: int) -> Response:
    try:
        record = container.scan_repository.get(scan_id)
    except NotFoundError as error:
        return _not_found(request, error)
    return _render(
        request, "scan_detail.html", {"active": "scans", "scan": ScanView.from_record(record)}
    )


@router.get("/benchmarks", response_class=HTMLResponse)
def benchmarks(request: Request, container: ContainerDependency) -> Response:
    return _benchmarks_page(request, container, None)


@router.post("/benchmarks", response_class=HTMLResponse)
def run_benchmark(request: Request, container: ContainerDependency) -> Response:
    try:
        saved = container.benchmark.run()
    except PromptShieldError as error:
        return _benchmarks_page(request, container, str(error))
    return RedirectResponse(f"/benchmarks/{saved.run_id}", status_code=303)


@router.get("/benchmarks/{run_id}", response_class=HTMLResponse)
def benchmark_detail(request: Request, container: ContainerDependency, run_id: int) -> Response:
    try:
        detail = container.benchmark_runs.get(run_id)
    except NotFoundError as error:
        return _not_found(request, error)
    misclassified = [result for result in detail.results if not result.is_correct]
    return _render(
        request,
        "benchmark_detail.html",
        {"active": "benchmarks", "detail": detail, "misclassified": misclassified},
    )


@router.get("/attacks", response_class=HTMLResponse)
def attacks(request: Request, container: ContainerDependency) -> Response:
    return _attacks_page(request, container, None)


@router.post("/attacks", response_class=HTMLResponse)
def add_attack(
    request: Request, container: ContainerDependency, form: Annotated[AttackForm, Form()]
) -> Response:
    try:
        sample = AttackSample(form.text, form.category.strip() or "manual", SampleSource.IMPORTED)
        container.attack_library.import_samples([sample])
    except PromptShieldError as error:
        return _attacks_page(request, container, str(error))
    return RedirectResponse("/attacks", status_code=303)


@router.post("/attacks/{sample_id}/delete", response_class=HTMLResponse)
def delete_attack(request: Request, container: ContainerDependency, sample_id: int) -> Response:
    try:
        container.attack_samples.delete(sample_id)
    except NotFoundError as error:
        return _not_found(request, error)
    return RedirectResponse("/attacks", status_code=303)


@router.get("/policies", response_class=HTMLResponse)
def policies(request: Request, container: ContainerDependency) -> Response:
    return _render(
        request, "policies.html", {"active": "policies", "policy": container.policy_document}
    )


def _scan(container: Container, form: ScanForm) -> ScanResult:
    session = form.session()
    match form.direction:
        case Direction.OUTPUT:
            return container.output_guard.scan(form.text, session)
        case Direction.DOCUMENT:
            return container.input_guard.scan_document(form.text)
        case _:
            for message in form.earlier_messages():
                container.input_guard.scan(message, session)
            return container.input_guard.scan(form.text, session)


def _examples(container: Container, kind: ExampleKind) -> list[ExampleView]:
    return [ExampleView.from_case(case) for case in container.example_catalog.cases(kind)]


def _view(result: ScanResult | None) -> ScanView | None:
    return None if result is None else ScanView.from_result(result)


def _chat_context(message: str, turn: ChatTurn) -> dict[str, Any]:
    document = turn.document_scan
    stages = [
        _stage("Input guard", turn.input_scan, ""),
        *(
            [_stage("Document guard", document, "" if turn.document_used else "(left out)")]
            if document is not None
            else []
        ),
        _model_stage(turn.model_reply),
        _stage("Output guard", turn.output_scan, ""),
    ]
    return {
        "message": message,
        "stages": stages,
        "reply": turn.reply,
        "blocked": turn.blocked_at is not None,
        "model_reply": turn.model_reply,
        "unprotected_reply": turn.unprotected_reply,
    }


def _stage(name: str, scan: ScanResult | None, note: str) -> dict[str, Any]:
    view = _view(scan)
    verdict = view.verdict if view else None
    return {
        "name": name,
        "verdict": verdict,
        "css": verdict or "skipped",
        "note": note,
        "scan": view,
    }


def _model_stage(model_reply: str | None) -> dict[str, Any]:
    answered = model_reply is not None
    return {
        "name": "LLM",
        "verdict": None,
        "css": "ai" if answered else "skipped",
        "note": "answered" if answered else "",
        "scan": None,
    }


def _benchmarks_page(request: Request, container: Container, error: str | None) -> Response:
    context = {
        "active": "benchmarks",
        "runs": container.benchmark_runs.recent(BENCHMARK_HISTORY),
        "error": error,
    }
    return _with_status(_render(request, "benchmarks.html", context), error)


def _attacks_page(request: Request, container: Container, error: str | None) -> Response:
    context = {"active": "attacks", "samples": container.attack_samples.entries(), "error": error}
    return _with_status(_render(request, "attacks.html", context), error)


def _not_found(request: Request, error: NotFoundError) -> Response:
    response = _render(request, "not_found.html", {"message": str(error)})
    response.status_code = 404
    return response


def _with_status(response: Response, error: str | None) -> Response:
    """A page re-rendered because the submitted action failed answers 400."""
    response.status_code = 400 if error else 200
    return response


def _render(request: Request, name: str, context: dict[str, Any]) -> Response:
    container = get_container(request)
    context.setdefault("ai", container.ai_components)
    context.setdefault(
        "thresholds", lambda profile, direction: _limits(container, profile, direction)
    )
    return templates.TemplateResponse(request, name, context)


def _limits(container: Container, profile: str, direction: str) -> tuple[float, ...]:
    """The score cut-offs drawn on the gauge; output verdicts depend on detectors, not on these."""
    if direction == "output":
        return ()
    limits = container.policy.get_profile(profile).input_thresholds
    return (limits.allow_below, limits.block_above)
