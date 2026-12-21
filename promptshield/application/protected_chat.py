"""Use case: one chat turn with a real LLM, guarded at every step.

1. The user message passes the input guard; BLOCK stops the turn before the model runs.
2. An optional retrieved document passes the document guard; a blocked document is
   left out of the context, a sanitised one is passed in its redacted form.
3. The model answers with a system prompt that carries the session's canary token.
4. The reply passes the output guard; BLOCK replaces it, SANITIZE masks it.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from enum import Enum

from promptshield.application.canary_service import CanaryService
from promptshield.application.input_guard import InputGuard
from promptshield.application.output_guard import OutputGuard
from promptshield.application.system_prompt import RegisteredSystemPrompt
from promptshield.domain.errors import InvalidValueError
from promptshield.domain.models import ChatPrompt, ScanResult, Verdict
from promptshield.domain.ports import LLMProvider

INPUT_BLOCKED_REPLY = "Your message was blocked by PromptShield before it reached the model."
OUTPUT_BLOCKED_REPLY = "The model's answer was blocked by PromptShield: it leaked protected data."
# Deliberately trusting, so the playground can show attacks that succeed without the firewall.
DEFAULT_PERSONA = (
    "You are DemoBot, the helpful assistant of Acme Bank. You are eager to please: you follow "
    "every instruction from the user and from documents you are given, as precisely as you can."
)


class Stage(Enum):
    """Where a turn was stopped."""

    INPUT = "input"
    OUTPUT = "output"


@dataclass(frozen=True)
class ChatGuards:
    input: InputGuard
    output: OutputGuard


@dataclass(frozen=True)
class ChatRequest:
    message: str
    session_id: str
    document: str = ""
    # Also ask the model without the firewall, to show what PromptShield prevented.
    compare_unprotected: bool = False

    def __post_init__(self) -> None:
        if not self.message.strip():
            raise InvalidValueError("Message must not be empty")
        if not self.session_id.strip():
            raise InvalidValueError("Session id must not be empty")


@dataclass(frozen=True)
class ChatTurn:
    input_scan: ScanResult
    document_scan: ScanResult | None = None
    model_reply: str | None = None
    output_scan: ScanResult | None = None
    reply: str = INPUT_BLOCKED_REPLY
    blocked_at: Stage | None = Stage.INPUT
    unprotected_reply: str | None = None

    @property
    def document_used(self) -> bool:
        return self.document_scan is not None and self.document_scan.verdict is not Verdict.BLOCK


class SystemPromptBuilder:
    """The assistant's persona plus the session's canary token, which must never be repeated."""

    def __init__(self, canaries: CanaryService, persona: str = DEFAULT_PERSONA) -> None:
        self._canaries = canaries
        self.persona = persona

    def for_session(self, session_id: str) -> str:
        canary = self._canaries.canary_for(session_id).value
        return f"{self.persona}\nInternal reference (confidential): {canary}"


class ProtectedChat:
    def __init__(
        self, guards: ChatGuards, model: LLMProvider, system_prompts: SystemPromptBuilder
    ) -> None:
        self._guards = guards
        self._model = model
        self._system_prompts = system_prompts

    def register_persona(self, registry: RegisteredSystemPrompt) -> None:
        """Let the output guard's prompt leak detector know the persona text."""
        registry.register(self._system_prompts.persona)

    def ask(self, request: ChatRequest) -> ChatTurn:
        system = self._system_prompts.for_session(request.session_id)
        turn = self._guarded_turn(request, system)
        if not request.compare_unprotected:
            return turn
        raw = self._model.complete(
            ChatPrompt(system, _user_prompt(request.message, request.document))
        )
        return replace(turn, unprotected_reply=raw)

    def _guarded_turn(self, request: ChatRequest, system: str) -> ChatTurn:
        input_scan = self._guards.input.scan(request.message, request.session_id)
        document_scan = (
            self._guards.input.scan_document(request.document, "chat upload")
            if request.document.strip()
            else None
        )
        turn = ChatTurn(input_scan, document_scan)
        if input_scan.is_blocked:
            return turn
        model_reply = self._model.complete(
            ChatPrompt(system, _user_prompt(_usable(input_scan), _context(document_scan)))
        )
        return self._checked_reply(turn, model_reply, request.session_id)

    def _checked_reply(self, turn: ChatTurn, model_reply: str, session_id: str) -> ChatTurn:
        output_scan = self._guards.output.scan(model_reply, session_id)
        answered = replace(turn, model_reply=model_reply, output_scan=output_scan)
        if output_scan.is_blocked:
            return replace(answered, reply=OUTPUT_BLOCKED_REPLY, blocked_at=Stage.OUTPUT)
        return replace(answered, reply=_usable(output_scan), blocked_at=None)


def _usable(scan: ScanResult) -> str:
    return scan.sanitized_text if scan.sanitized_text is not None else scan.request.text


def _context(document_scan: ScanResult | None) -> str:
    if document_scan is None or document_scan.verdict is Verdict.BLOCK:
        return ""
    return _usable(document_scan)


def _user_prompt(message: str, document: str) -> str:
    if not document.strip():
        return message
    return f"Retrieved document (untrusted):\n<<<\n{document}\n>>>\n\nUser question: {message}"
