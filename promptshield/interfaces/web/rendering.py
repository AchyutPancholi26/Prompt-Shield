"""Shared web UI rendering: templates, the container dependency and page helpers."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated, Any

from fastapi import Depends, Request
from fastapi.responses import Response
from fastapi.templating import Jinja2Templates

from promptshield.container import Container
from promptshield.domain.errors import NotFoundError
from promptshield.domain.examples import ExampleKind
from promptshield.domain.models import ScanResult
from promptshield.interfaces.dependencies import get_container
from promptshield.interfaces.web.view_models import ExampleView, ScanView, preview

templates = Jinja2Templates(directory=Path(__file__).parent / "templates")
templates.env.filters["preview"] = preview
STATIC_DIR = Path(__file__).parent / "static"
# Cache-busting: the asset URL changes whenever the file does, so browsers never keep a stale copy.
templates.env.globals["asset"] = lambda name: (
    f"/static/{name}?v={int((STATIC_DIR / name).stat().st_mtime)}"
)

ContainerDependency = Annotated[Container, Depends(get_container)]


def examples_of(container: Container, kind: ExampleKind) -> list[ExampleView]:
    return [ExampleView.from_case(case) for case in container.example_catalog.cases(kind)]


def scan_view(result: ScanResult | None) -> ScanView | None:
    return None if result is None else ScanView.from_result(result)


def not_found(request: Request, error: NotFoundError) -> Response:
    response = render(request, "not_found.html", {"message": str(error)})
    response.status_code = 404
    return response


def with_status(response: Response, error: str | None) -> Response:
    """A page re-rendered because the submitted action failed answers 400."""
    response.status_code = 400 if error else 200
    return response


def render(request: Request, name: str, context: dict[str, Any]) -> Response:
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
