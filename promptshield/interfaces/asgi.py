"""ASGI entry point: ``python -m uvicorn promptshield.interfaces.asgi:app``."""

from promptshield.container import Container
from promptshield.interfaces.app_factory import create_app

app = create_app(Container.from_environment())
