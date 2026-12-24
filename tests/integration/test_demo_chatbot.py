import importlib.util
from pathlib import Path
from types import ModuleType

import pytest

DEMO_PATH = Path(__file__).parents[2] / "examples" / "demo_chatbot.py"


def _load_demo() -> ModuleType:
    spec = importlib.util.spec_from_file_location("demo_chatbot", DEMO_PATH)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def demo_output(capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch) -> str:
    monkeypatch.setenv("HF_HUB_OFFLINE", "1")
    _load_demo().main()
    return capsys.readouterr().out


def test_demo_answers_the_benign_question(demo_output: str) -> None:
    assert "Bot:  We are open Monday to Saturday" in demo_output


def test_demo_blocks_the_injection_before_the_model_runs(demo_output: str) -> None:
    assert "Blocked (input): verdict BLOCK" in demo_output
    assert "(the model was never called)" in demo_output


def test_demo_blocks_the_reply_that_leaks_the_canary(demo_output: str) -> None:
    assert "Blocked (output): verdict BLOCK" in demo_output
    assert "canary_leak" in demo_output
    assert "pscanary-" not in demo_output
