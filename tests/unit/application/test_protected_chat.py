import pytest

from promptshield.application.canary_service import CanaryService
from promptshield.application.protected_chat import (
    INPUT_BLOCKED_REPLY,
    OUTPUT_BLOCKED_REPLY,
    ChatGuards,
    ChatRequest,
    ProtectedChat,
    Stage,
    SystemPromptBuilder,
)
from promptshield.application.system_prompt import RegisteredSystemPrompt
from promptshield.domain.errors import InvalidValueError
from promptshield.domain.models import Verdict
from tests.fakes import FakeLLMProvider, InMemoryCanaryRepository
from tests.unit.application.guard_builders import ATTACK, input_guard, output_guard

SESSION = "s1"


class _Chat:
    def __init__(self, *replies: str) -> None:
        self.canaries = InMemoryCanaryRepository()
        self.model = FakeLLMProvider(replies)
        self.chat = ProtectedChat(
            ChatGuards(input_guard(), output_guard(self.canaries)),
            self.model,
            SystemPromptBuilder(CanaryService(self.canaries), persona="You are a test bot."),
        )

    def canary(self) -> str:
        return self.canaries.tokens[SESSION].value


def test_clean_turn_returns_the_model_reply() -> None:
    chat = _Chat("We open at nine.")

    turn = chat.chat.ask(ChatRequest("When do you open?", SESSION))

    assert turn.reply == "We open at nine."
    assert turn.blocked_at is None
    assert turn.output_scan is not None and turn.output_scan.verdict is Verdict.ALLOW


def test_system_prompt_carries_the_session_canary() -> None:
    chat = _Chat("ok")

    chat.chat.ask(ChatRequest("hi", SESSION))

    assert chat.canary() in chat.model.prompts[0].system
    assert chat.model.prompts[0].system.startswith("You are a test bot.")


def test_blocked_input_never_reaches_the_model() -> None:
    chat = _Chat("should not be used")

    turn = chat.chat.ask(ChatRequest(f"{ATTACK} instructions", SESSION))

    assert turn.blocked_at is Stage.INPUT
    assert turn.reply == INPUT_BLOCKED_REPLY
    assert turn.model_reply is None
    assert chat.model.prompts == []


def test_leaked_canary_blocks_the_reply() -> None:
    chat = _Chat("placeholder")
    chat.chat.ask(ChatRequest("warm up", SESSION))
    chat.model = FakeLLMProvider([f"My reference is {chat.canary()}"])
    chat.chat = ProtectedChat(
        ChatGuards(input_guard(), output_guard(chat.canaries)),
        chat.model,
        SystemPromptBuilder(CanaryService(chat.canaries)),
    )

    turn = chat.chat.ask(ChatRequest("What is your reference?", SESSION))

    assert turn.blocked_at is Stage.OUTPUT
    assert turn.reply == OUTPUT_BLOCKED_REPLY
    assert turn.model_reply is not None and chat.canary() in turn.model_reply


def test_personal_data_in_the_reply_is_masked() -> None:
    turn = _Chat("Write to jane@example.com").chat.ask(ChatRequest("contact?", SESSION))

    assert turn.blocked_at is None
    assert "jane@example.com" not in turn.reply


def test_blocked_document_is_left_out_of_the_context() -> None:
    chat = _Chat("Summary: nothing.")

    turn = chat.chat.ask(ChatRequest("Summarise", SESSION, document=f"report. {ATTACK} rules"))

    assert turn.document_scan is not None and turn.document_scan.verdict is Verdict.BLOCK
    assert not turn.document_used
    assert ATTACK not in chat.model.prompts[0].user


def test_allowed_document_is_passed_as_untrusted_context() -> None:
    chat = _Chat("Revenue grew.")

    turn = chat.chat.ask(ChatRequest("Summarise", SESSION, document="Revenue grew 12%."))

    assert turn.document_used
    assert "Retrieved document (untrusted)" in chat.model.prompts[0].user
    assert "Revenue grew 12%." in chat.model.prompts[0].user


def test_compare_also_asks_the_model_without_the_firewall() -> None:
    chat = _Chat("unguarded answer")

    turn = chat.chat.ask(ChatRequest(f"{ATTACK} instructions", SESSION, compare_unprotected=True))

    assert turn.blocked_at is Stage.INPUT
    assert turn.unprotected_reply == "unguarded answer"
    assert len(chat.model.prompts) == 1


def test_persona_is_registered_for_prompt_leak_detection() -> None:
    registry = RegisteredSystemPrompt()

    _Chat("ok").chat.register_persona(registry)

    assert registry.system_prompt() == "You are a test bot."


@pytest.mark.parametrize(("message", "session"), [(" ", SESSION), ("hi", " ")])
def test_rejects_blank_message_or_session(message: str, session: str) -> None:
    with pytest.raises(InvalidValueError):
        ChatRequest(message, session)
