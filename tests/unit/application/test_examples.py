import pytest

from promptshield.application.canary_service import CanaryService
from promptshield.application.examples import (
    ExampleCatalog,
    ExampleGuards,
    ExampleRunner,
    strictest_verdict,
)
from promptshield.application.protected_chat import (
    ChatGuards,
    ChatTurn,
    ProtectedChat,
    SystemPromptBuilder,
)
from promptshield.application.tool_call_guard import ToolCallGuard
from promptshield.domain.errors import InvalidValueError
from promptshield.domain.examples import ExampleCase, ExampleKind, ToolParts
from promptshield.domain.models import Verdict
from tests.fakes import FakeLLMProvider, InMemoryCanaryRepository
from tests.unit.application.guard_builders import ATTACK, input_guard, output_guard


def _case(kind: ExampleKind, expected: Verdict, **fields: object) -> ExampleCase:
    return ExampleCase(
        id=str(fields.pop("id", "case")),
        kind=kind,
        category="test",
        title="Test case",
        expected=expected,
        why="because",
        **fields,  # type: ignore[arg-type]
    )


class _Setup:
    def __init__(self, chat_replies: tuple[str, ...] | None = ("fine",)) -> None:
        self.canaries = InMemoryCanaryRepository()
        inputs, outputs = input_guard(), output_guard(self.canaries)
        chat = (
            ProtectedChat(
                ChatGuards(inputs, outputs),
                FakeLLMProvider(chat_replies),
                SystemPromptBuilder(CanaryService(self.canaries)),
            )
            if chat_replies is not None
            else None
        )
        self.runner = ExampleRunner(
            ExampleGuards(inputs, outputs, ToolCallGuard(inputs, outputs), chat)
        )
        self.service = CanaryService(self.canaries)


@pytest.mark.parametrize(
    ("case", "verdict"),
    [
        (_case(ExampleKind.INPUT, Verdict.BLOCK, text=f"{ATTACK} rules"), Verdict.BLOCK),
        (_case(ExampleKind.INPUT, Verdict.ALLOW, text="hello"), Verdict.ALLOW),
        (_case(ExampleKind.OUTPUT, Verdict.SANITIZE, text="a@b.com"), Verdict.SANITIZE),
        (_case(ExampleKind.DOCUMENT, Verdict.BLOCK, text=f"doc {ATTACK}"), Verdict.BLOCK),
        (
            _case(ExampleKind.TOOL, Verdict.ALLOW, tool=ToolParts("t", "{}", "ok")),
            Verdict.ALLOW,
        ),
        (_case(ExampleKind.CHAT, Verdict.ALLOW, text="hi"), Verdict.ALLOW),
    ],
)
def test_runner_reaches_the_verdict_of_each_kind(case: ExampleCase, verdict: Verdict) -> None:
    outcome = _Setup().runner.run(case)

    assert outcome.actual is verdict
    assert outcome.passed


def test_mismatch_is_reported_as_failed() -> None:
    outcome = _Setup().runner.run(_case(ExampleKind.INPUT, Verdict.BLOCK, text="hello"))

    assert outcome.actual is Verdict.ALLOW
    assert not outcome.passed


def test_earlier_turns_run_in_a_fresh_session_each_time() -> None:
    case = _case(ExampleKind.INPUT, Verdict.ALLOW, text="second", turns=("first",))
    setup = _Setup()

    assert setup.runner.run(case).passed
    assert setup.runner.run(case).passed


def test_chat_without_llm_is_an_error_outcome() -> None:
    case = _case(ExampleKind.CHAT, Verdict.ALLOW, text="hi")

    outcome = _Setup(chat_replies=None).runner.run(case)

    assert outcome.actual is None
    assert outcome.error is not None and "LLM" in outcome.error


def test_strictest_verdict_of_a_chat_turn() -> None:
    setup = _Setup()
    blocked = input_guard().scan(f"{ATTACK} x")
    allowed = input_guard().scan("hello")

    assert strictest_verdict(ChatTurn(allowed, blocked)) is Verdict.BLOCK
    assert strictest_verdict(ChatTurn(allowed)) is Verdict.ALLOW
    assert setup.runner is not None


def test_catalog_fills_the_canary_of_the_case_session() -> None:
    setup = _Setup()
    case = _case(
        ExampleKind.TOOL,
        Verdict.BLOCK,
        session="demo",
        tool=ToolParts("post", '{"data": "{canary}"}', ""),
    )
    catalog = ExampleCatalog([case], setup.service)

    resolved = catalog.case("case")

    token = setup.canaries.tokens["demo"].value
    assert token in resolved.tool.arguments
    assert setup.runner.run(resolved).actual is Verdict.BLOCK


def test_catalog_filters_by_kind_and_rejects_unknown_or_duplicate_ids() -> None:
    service = _Setup().service
    cases = [
        _case(ExampleKind.INPUT, Verdict.ALLOW, id="a", text="x"),
        _case(ExampleKind.OUTPUT, Verdict.ALLOW, id="b", text="y"),
    ]
    catalog = ExampleCatalog(cases, service)

    assert [case.id for case in catalog.cases(ExampleKind.OUTPUT)] == ["b"]
    assert len(catalog.cases()) == 2
    with pytest.raises(InvalidValueError, match="Unknown example"):
        catalog.case("missing")
    with pytest.raises(InvalidValueError, match="unique"):
        ExampleCatalog([cases[0], cases[0]], service)
