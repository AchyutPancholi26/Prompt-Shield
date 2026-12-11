from pathlib import Path
from typing import Literal

import pytest

from promptshield.container import Container
from promptshield.domain.errors import ConfigurationError
from promptshield.infrastructure.config.settings import Settings

PROJECT_ROOT = Path(__file__).parents[2]


@pytest.fixture(autouse=True)
def _run_from_project_root(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(PROJECT_ROOT)


def _settings(
    database_url: str, provider: Literal["none", "openai", "ollama"], model: str | None
) -> Settings:
    return Settings(
        _env_file=None,
        database_url=database_url,
        embedding_model="offline-test/missing-model",
        classifier_enabled=False,
        llm_provider=provider,
        llm_model=model,
    )


def test_llm_provider_without_model_is_a_configuration_error(database_url: str) -> None:
    container = Container(_settings(database_url, "openai", None))

    with pytest.raises(ConfigurationError, match="PROMPTSHIELD_LLM_MODEL"):
        _ = container.input_guard


def test_ollama_judge_is_wired_without_network_access(database_url: str) -> None:
    container = Container(_settings(database_url, "ollama", "llama3.1:8b"))

    assert container.input_guard is not None
