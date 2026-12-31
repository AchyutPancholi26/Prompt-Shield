"""ASGI entry point: ``python -m uvicorn promptshield.interfaces.asgi:app``."""

import sys

from promptshield.container import Container
from promptshield.interfaces.app_factory import create_app

container = Container.from_environment()
app = create_app(container)
if container.access_key_is_generated:
    # Shown once on the server console only; set PROMPTSHIELD_ACCESS_KEY to keep one key.
    print(f"PromptShield access key for this run: {container.access_key}", file=sys.stderr)
