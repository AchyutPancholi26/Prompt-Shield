from pathlib import Path

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from promptshield.container import Container
from promptshield.domain.errors import ProviderUnavailableError
from promptshield.infrastructure.config.settings import Settings
from promptshield.interfaces.app_factory import create_app

PROJECT_ROOT = Path(__file__).parents[3]


def _app(monkeypatch: pytest.MonkeyPatch, database_url: str) -> FastAPI:
    monkeypatch.chdir(PROJECT_ROOT)
    return create_app(Container(Settings(_env_file=None, database_url=database_url)))


def _client(app: FastAPI) -> TestClient:
    return TestClient(app, headers={"X-API-Key": app.state.container.access_key})


def test_missing_schema_is_a_server_error(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    client = _client(_app(monkeypatch, f"sqlite:///{(tmp_path / 'empty.db').as_posix()}"))

    response = client.get("/api/scans")

    assert response.status_code == 500
    assert "promptshield db upgrade" in response.json()["detail"]


def test_unavailable_provider_is_service_unavailable(
    monkeypatch: pytest.MonkeyPatch, database_url: str
) -> None:
    app = _app(monkeypatch, database_url)

    @app.get("/boom")
    def boom() -> None:
        raise ProviderUnavailableError("LLM down")

    response = _client(app).get("/boom")

    assert (response.status_code, response.json()) == (503, {"detail": "LLM down"})
