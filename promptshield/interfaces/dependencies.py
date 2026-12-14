"""FastAPI dependencies shared by the REST API and the web UI."""

from fastapi import Request

from promptshield.container import Container


def get_container(request: Request) -> Container:
    """The application's single container, created once when the app starts."""
    container: Container = request.app.state.container
    return container
