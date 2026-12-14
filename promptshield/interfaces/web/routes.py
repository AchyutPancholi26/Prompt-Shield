"""Server-rendered web UI routes. Thin: read the form, call the container, render a template."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Form, Query, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel, Field

from promptshield.container import Container
from promptshield.domain.errors import NotFoundError, PromptShieldError
from promptshield.domain.models import (
    AttackSample,
    Direction,
    SampleSource,
    ScanQuery,
    ScanResult,
    Verdict,
)
from promptshield.interfaces.dependencies import get_container
from promptshield.interfaces.web.view_models import ScanView, page_link, preview

router = APIRouter(include_in_schema=False)
templates = Jinja2Templates(directory=Path(__file__).parent / "templates")
templates.env.filters["preview"] = preview

ContainerDependency = Annotated[Container, Depends(get_container)]
PAGE_SIZE = 25
BENCHMARK_HISTORY = 50


class ScanForm(BaseModel):
    text: str = ""
    direction: Direction = Direction.INPUT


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
def scan_page(request: Request) -> Response:
    return _render(request, "scan.html", {"active": "scan"})


@router.post("/scan", response_class=HTMLResponse)
def scan(
    request: Request, container: ContainerDependency, form: Annotated[ScanForm, Form()]
) -> Response:
    try:
        view = ScanView.from_result(_scan(container, form))
    except PromptShieldError as error:
        return _render(request, "scan_result.html", {"error": str(error)})
    return _render(request, "scan_result.html", {"scan": view})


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
    match form.direction:
        case Direction.OUTPUT:
            return container.output_guard.scan(form.text)
        case Direction.DOCUMENT:
            return container.input_guard.scan_document(form.text)
        case _:
            return container.input_guard.scan(form.text)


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
    return templates.TemplateResponse(request, name, context)
