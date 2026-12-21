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
        classifier_provider="none",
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


def test_prompt_guard_classifier_is_wired_as_a_tier_2_detector(database_url: str) -> None:
    settings = _settings(database_url, "openai", "gpt-test").model_copy(
        update={"classifier_provider": "api"}
    )
    container = Container(settings)

    assert container.ai_components["Classifier"] == "meta-llama/llama-prompt-guard-2-86m"
    assert container.ai_components["Chat model"] == "gpt-test"
    assert container.protected_chat is not None
    assert "paraphrase" in container.red_team_strategies


def test_prompt_guard_needs_an_openai_compatible_provider(database_url: str) -> None:
    settings = _settings(database_url, "none", None).model_copy(
        update={"classifier_provider": "api"}
    )

    with pytest.raises(ConfigurationError, match="CLASSIFIER_PROVIDER=api"):
        _ = Container(settings).input_guard


def test_without_llm_there_is_no_chat_and_ai_is_reported_off(database_url: str) -> None:
    container = Container(_settings(database_url, "none", None))

    assert container.protected_chat is None
    assert container.ai_components["LLM judge"] is None
    assert container.ai_components["Classifier"] is None
