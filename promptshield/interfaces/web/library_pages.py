"""The attack library and benchmark pages."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from pydantic import BaseModel

from promptshield.container import Container
from promptshield.domain.errors import NotFoundError, PromptShieldError
from promptshield.domain.models import AttackSample, SampleSource
from promptshield.interfaces.web.rendering import (
    ContainerDependency,
    not_found,
    render,
    with_status,
)

router = APIRouter(include_in_schema=False)
BENCHMARK_HISTORY = 50


class AttackForm(BaseModel):
    text: str = ""
    category: str = "manual"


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
        return not_found(request, error)
    misclassified = [result for result in detail.results if not result.is_correct]
    return render(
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
        return not_found(request, error)
    return RedirectResponse("/attacks", status_code=303)


def _benchmarks_page(request: Request, container: Container, error: str | None) -> Response:
    context = {
        "active": "benchmarks",
        "runs": container.benchmark_runs.recent(BENCHMARK_HISTORY),
        "error": error,
    }
    return with_status(render(request, "benchmarks.html", context), error)


def _attacks_page(request: Request, container: Container, error: str | None) -> Response:
    context = {"active": "attacks", "samples": container.attack_samples.entries(), "error": error}
    return with_status(render(request, "attacks.html", context), error)
