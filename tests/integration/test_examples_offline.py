"""The example catalogue as a regression suite, with every AI tier switched off.

Cases marked ``needs_ai`` (and the chat cases, which need an LLM) only pass with the
AI tiers; they are checked live from the web UI ("Run all examples").
"""

from pathlib import Path

import pytest

from promptshield.container import Container
from promptshield.domain.examples import ExampleKind
from promptshield.infrastructure.config.example_loader import YamlExampleLoader
from promptshield.infrastructure.config.settings import Settings

PROJECT_ROOT = Path(__file__).parents[2]
OFFLINE_CASES = [
    case
    for case in YamlExampleLoader().load(PROJECT_ROOT / "data" / "examples.yaml")
    if not case.needs_ai and case.kind is not ExampleKind.CHAT
]


@pytest.fixture
def container(monkeypatch: pytest.MonkeyPatch, database_url: str) -> Container:
    monkeypatch.chdir(PROJECT_ROOT)
    monkeypatch.setenv("HF_HUB_OFFLINE", "1")
    settings = Settings(
        _env_file=None, database_url=database_url, embedding_model="offline-test/missing-model"
    )
    return Container(settings)


@pytest.mark.parametrize("example_id", [case.id for case in OFFLINE_CASES])
def test_example_reaches_its_expected_verdict_without_ai(
    container: Container, example_id: str
) -> None:
    case = container.example_catalog.case(example_id)

    outcome = container.example_runner.run(case)

    assert outcome.error is None
    assert outcome.actual is case.expected, case.why
