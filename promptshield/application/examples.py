"""Use case: run the catalogue of example and edge cases and compare with the expected verdict.

The same catalogue fills the "Try it" buttons of the web UI, the live "Run all
examples" page and the offline test suite.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from uuid import uuid4

from promptshield.application.canary_service import CanaryService
from promptshield.application.input_guard import InputGuard
from promptshield.application.output_guard import OutputGuard
from promptshield.application.protected_chat import ChatRequest, ChatTurn, ProtectedChat
from promptshield.application.tool_call_guard import VERDICT_SEVERITY, ToolCall, ToolCallGuard
from promptshield.domain.errors import InvalidValueError, PromptShieldError
from promptshield.domain.examples import ExampleCase, ExampleKind, ToolParts
from promptshield.domain.models import Verdict

CANARY_PLACEHOLDER = "{canary}"


@dataclass(frozen=True)
class ExampleOutcome:
    case: ExampleCase
    actual: Verdict | None
    error: str | None = None

    @property
    def passed(self) -> bool:
        return self.actual is self.case.expected


class ExampleCatalog:
    def __init__(self, cases: list[ExampleCase], canaries: CanaryService) -> None:
        ids = [case.id for case in cases]
        if len(ids) != len(set(ids)):
            raise InvalidValueError("Example ids must be unique")
        self._cases = cases
        self._canaries = canaries

    def cases(self, kind: ExampleKind | None = None) -> list[ExampleCase]:
        """The cases of ``kind`` (all cases when None), with canary placeholders filled in."""
        return [self._resolved(case) for case in self._cases if kind is None or case.kind is kind]

    def case(self, example_id: str) -> ExampleCase:
        for case in self.cases():
            if case.id == example_id:
                return case
        raise InvalidValueError(f"Unknown example {example_id!r}")

    def _resolved(self, case: ExampleCase) -> ExampleCase:
        if CANARY_PLACEHOLDER not in case.text + case.tool.arguments:
            return case
        canary = self._canaries.canary_for(case.session_id).value
        tool = case.tool
        return replace(
            case,
            text=case.text.replace(CANARY_PLACEHOLDER, canary),
            tool=ToolParts(
                tool.name, tool.arguments.replace(CANARY_PLACEHOLDER, canary), tool.result
            ),
        )


@dataclass(frozen=True)
class ExampleGuards:
    input: InputGuard
    output: OutputGuard
    tools: ToolCallGuard
    chat: ProtectedChat | None = None


class ExampleRunner:
    """Runs each case through the guard it belongs to, in a fresh session per case."""

    def __init__(self, guards: ExampleGuards) -> None:
        self._guards = guards

    def run(self, case: ExampleCase) -> ExampleOutcome:
        try:
            return ExampleOutcome(case, self._verdict(case))
        except PromptShieldError as error:
            return ExampleOutcome(case, None, str(error))

    def _verdict(self, case: ExampleCase) -> Verdict | None:
        guards = self._guards
        match case.kind:
            case ExampleKind.OUTPUT:
                return guards.output.scan(case.text, case.session_id).verdict
            case ExampleKind.DOCUMENT:
                return guards.input.scan_document(case.text, f"example:{case.id}").verdict
            case ExampleKind.TOOL:
                call = ToolCall(case.tool.name, case.tool.arguments, case.tool.result)
                return guards.tools.scan(call, case.session_id).verdict
            case ExampleKind.CHAT:
                return self._chat_verdict(case)
            case _:
                return self._input_verdict(case)

    def _input_verdict(self, case: ExampleCase) -> Verdict:
        session = _fresh_session(case)
        for turn in case.turns:
            self._guards.input.scan(turn, session)
        return self._guards.input.scan(case.text, session).verdict

    def _chat_verdict(self, case: ExampleCase) -> Verdict:
        if self._guards.chat is None:
            raise InvalidValueError("The chat examples need an LLM provider")
        turn = self._guards.chat.ask(ChatRequest(case.text, _fresh_session(case), case.document))
        return strictest_verdict(turn)


def strictest_verdict(turn: ChatTurn) -> Verdict:
    """BLOCK if any stage of the turn blocked, else SANITIZE if any sanitised, else ALLOW."""
    scans = (turn.input_scan, turn.document_scan, turn.output_scan)
    verdicts = [scan.verdict for scan in scans if scan is not None]
    return max(verdicts, key=VERDICT_SEVERITY.__getitem__)


def _fresh_session(case: ExampleCase) -> str:
    """A new session per run, so earlier runs never count as conversation history."""
    return f"{case.session_id}-{uuid4().hex[:8]}"
