"""Builds the FastAPI application that serves the REST API and the web UI."""

from collections.abc import Awaitable, Callable
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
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
