"""Builds the FastAPI application that serves the REST API and the web UI."""

from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles

from promptshield.container import Container
from promptshield.domain.errors import NotFoundError, PromptShieldError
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
    app.add_exception_handler(NotFoundError, _not_found)
    app.add_exception_handler(PromptShieldError, _bad_request)
    return app


async def _not_found(_request: Request, error: Exception) -> JSONResponse:
    return JSONResponse(status_code=404, content={"detail": str(error)})


async def _bad_request(_request: Request, error: Exception) -> JSONResponse:
    return JSONResponse(status_code=400, content={"detail": str(error)})
