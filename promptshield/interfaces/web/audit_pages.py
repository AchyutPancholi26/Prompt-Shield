"""The audit log of stored scans and the detail page of one scan."""

from __future__ import annotations

from typing import Annotated, Literal

from fastapi import APIRouter, Query, Request
from fastapi.responses import HTMLResponse, Response
from pydantic import BaseModel, Field

from promptshield.domain.errors import NotFoundError
from promptshield.domain.models import Direction, ScanQuery, Verdict
from promptshield.interfaces.web.rendering import ContainerDependency, not_found, render
from promptshield.interfaces.web.view_models import ScanView, page_link

router = APIRouter(include_in_schema=False)
PAGE_SIZE = 25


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


@router.get("/scans", response_class=HTMLResponse)
def audit_log(
    request: Request, container: ContainerDependency, filters: Annotated[LogFilter, Query()]
) -> Response:
    records = container.scan_repository.recent(filters.to_query())
    links = filters.model_dump(exclude={"page"})
    return render(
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
        return not_found(request, error)
    return render(
        request, "scan_detail.html", {"active": "scans", "scan": ScanView.from_record(record)}
    )
