"""Pages that scan one thing: the dashboard, scan, document, tool call and policy pages."""

from __future__ import annotations

from typing import Annotated
from uuid import uuid4

from fastapi import APIRouter, Form, Request, UploadFile
from fastapi.responses import HTMLResponse, Response
from pydantic import BaseModel

from promptshield.application.tool_call_guard import ToolCall
from promptshield.container import Container
from promptshield.domain.errors import PromptShieldError
from promptshield.domain.examples import ExampleKind
from promptshield.domain.models import Direction, ScanQuery, ScanResult
from promptshield.infrastructure.documents.text_extractor import (
    MAX_UPLOAD_BYTES,
    SUPPORTED_SUFFIXES,
)
from promptshield.interfaces.web.rendering import (
    ContainerDependency,
    examples_of,
    render,
    scan_view,
)
from promptshield.interfaces.web.view_models import ScanView

router = APIRouter(include_in_schema=False)
DASHBOARD_RECENT = 8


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
    return render(request, "dashboard.html", context)


@router.get("/scan", response_class=HTMLResponse)
def scan_page(request: Request, container: ContainerDependency) -> Response:
    examples = examples_of(container, ExampleKind.INPUT) + examples_of(
        container, ExampleKind.OUTPUT
    )
    return render(request, "scan.html", {"active": "scan", "examples": examples})


@router.post("/scan", response_class=HTMLResponse)
def scan(
    request: Request, container: ContainerDependency, form: Annotated[ScanForm, Form()]
) -> Response:
    try:
        view = ScanView.from_result(_scan(container, form))
    except PromptShieldError as error:
        return render(request, "scan_result.html", {"error": str(error)})
    earlier = len(form.earlier_messages()) if form.direction is Direction.INPUT else 0
    return render(request, "scan_result.html", {"scan": view, "earlier": earlier})


@router.get("/documents", response_class=HTMLResponse)
def documents_page(request: Request, container: ContainerDependency) -> Response:
    context = {
        "active": "documents",
        "examples": examples_of(container, ExampleKind.DOCUMENT),
        "suffixes": ",".join(SUPPORTED_SUFFIXES),
        "max_kb": MAX_UPLOAD_BYTES // 1024,
    }
    return render(request, "documents.html", context)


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
        return render(request, "document_result.html", {"error": str(error)})
    context = {
        "scan": ScanView.from_result(result),
        "filename": upload.filename if upload is not None else None,
        "characters": len(text),
    }
    return render(request, "document_result.html", context)


@router.get("/tools", response_class=HTMLResponse)
def tools_page(request: Request, container: ContainerDependency) -> Response:
    context = {"active": "tools", "examples": examples_of(container, ExampleKind.TOOL)}
    return render(request, "tools.html", context)


@router.post("/tools", response_class=HTMLResponse)
def scan_tool_call(
    request: Request, container: ContainerDependency, form: Annotated[ToolForm, Form()]
) -> Response:
    try:
        call = ToolCall(form.tool_name, form.arguments, form.result)
        report = container.tool_call_guard.scan(call, form.session_id.strip() or None)
    except PromptShieldError as error:
        return render(request, "tool_result.html", {"error": str(error)})
    context = {
        "tool_name": call.name,
        "verdict": report.verdict.value,
        "arguments": scan_view(report.arguments_scan),
        "result": scan_view(report.result_scan),
    }
    return render(request, "tool_result.html", context)


@router.get("/policies", response_class=HTMLResponse)
def policies(request: Request, container: ContainerDependency) -> Response:
    return render(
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
