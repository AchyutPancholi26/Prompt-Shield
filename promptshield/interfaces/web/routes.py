"""Server-rendered web UI routes, one module per group of pages, joined into one router."""

from fastapi import APIRouter

from promptshield.interfaces.web import assistant_pages, audit_pages, library_pages, scan_pages

router = APIRouter(include_in_schema=False)
for pages in (scan_pages, assistant_pages, audit_pages, library_pages):
    router.include_router(pages.router)
