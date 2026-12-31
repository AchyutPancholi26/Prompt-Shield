"""Builds the FastAPI application that serves the REST API and the web UI."""

import base64
import binascii
import secrets
from collections.abc import Awaitable, Callable
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response
from fastapi.staticfiles import StaticFiles

from promptshield.container import Container
from promptshield.domain.errors import (
    DatasetFormatError,
    InvalidValueError,
    NotFoundError,
    PromptShieldError,
    ProviderUnavailableError,
)
from promptshield.interfaces.api.routes import router as api_router
from promptshield.interfaces.web.routes import router as web_router

STATIC_DIRECTORY = Path(__file__).parent / "web" / "static"


def create_app(container: Container) -> FastAPI:
    """One container per app, so models and connections are set up once per process."""
    app = FastAPI(
        title="PromptShield",
        description="A prompt injection firewall for LLM applications.",
        version="0.1.0",
    )
    app.state.container = container
    app.mount("/static", StaticFiles(directory=STATIC_DIRECTORY), name="static")
    app.include_router(api_router, prefix="/api")
    app.include_router(web_router)
    if container.access_key is not None:
        app.middleware("http")(_key_guard(container.access_key))
    for error_type, status in ERROR_STATUSES.items():
        app.add_exception_handler(error_type, _responder(status))
    return app


# The most specific registered class wins: client mistakes are 4xx, our own faults 5xx.
ERROR_STATUSES: dict[type[Exception], int] = {
    InvalidValueError: 400,
    DatasetFormatError: 400,
    NotFoundError: 404,
    ProviderUnavailableError: 503,
    PromptShieldError: 500,
}


def _responder(status: int) -> Callable[[Request, Exception], Awaitable[JSONResponse]]:
    async def respond(_request: Request, error: Exception) -> JSONResponse:
        return JSONResponse(status_code=status, content={"detail": str(error)})

    return respond


def _key_guard(
    access_key: str,
) -> Callable[[Request, Callable[[Request], Awaitable[Response]]], Awaitable[Response]]:
    """Every request but static files needs the key: X-API-Key, or Basic auth for browsers."""

    async def guard(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        if request.url.path.startswith("/static/") or _has_key(request, access_key):
            return await call_next(request)
        return JSONResponse(
            status_code=401,
            content={"detail": "Access key required"},
            headers={"WWW-Authenticate": 'Basic realm="PromptShield"'},
        )

    return guard


def _has_key(request: Request, access_key: str) -> bool:
    return secrets.compare_digest(_presented_key(request).encode(), access_key.encode())


def _presented_key(request: Request) -> str:
    header_key = request.headers.get("x-api-key")
    if header_key is not None:
        return header_key
    scheme, _, credentials = request.headers.get("authorization", "").partition(" ")
    if scheme.lower() != "basic":
        return ""
    try:
        decoded = base64.b64decode(credentials, validate=True).decode()
    except (binascii.Error, UnicodeDecodeError):
        return ""
    return decoded.partition(":")[2]
