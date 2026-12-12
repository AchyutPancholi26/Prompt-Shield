import pytest

from promptshield.application.system_prompt import RegisteredSystemPrompt
from promptshield.domain.errors import InvalidValueError


def test_has_no_system_prompt_until_one_is_registered() -> None:
    assert RegisteredSystemPrompt().system_prompt() is None


def test_returns_the_latest_registered_prompt() -> None:
    source = RegisteredSystemPrompt()
    source.register("first")

    source.register("second")

    assert source.system_prompt() == "second"


def test_rejects_blank_prompt() -> None:
    with pytest.raises(InvalidValueError):
        RegisteredSystemPrompt().register("   ")
