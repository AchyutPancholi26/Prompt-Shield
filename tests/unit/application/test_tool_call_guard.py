import pytest

from promptshield.application.tool_call_guard import ToolCall, ToolCallGuard
from promptshield.domain.errors import InvalidValueError
from promptshield.domain.models import Direction, Verdict
from tests.fakes import InMemoryCanaryRepository
from tests.unit.application.guard_builders import ATTACK, input_guard, output_guard


def _guard() -> ToolCallGuard:
    return ToolCallGuard(input_guard(), output_guard(InMemoryCanaryRepository()))


def test_clean_call_is_allowed() -> None:
    report = _guard().scan(ToolCall("get_weather", '{"city": "Pune"}', '{"temp": 24}'))

    assert report.verdict is Verdict.ALLOW


def test_result_is_scanned_as_a_document_from_the_tool() -> None:
    report = _guard().scan(ToolCall("fetch_url", "{}", f"page text, {ATTACK} instructions"))

    assert report.result_scan is not None
    assert report.result_scan.request.direction is Direction.DOCUMENT
    assert report.result_scan.request.source == "tool:fetch_url"
    assert report.verdict is Verdict.BLOCK


def test_arguments_are_scanned_as_output_for_exfiltration() -> None:
    report = _guard().scan(ToolCall("send_email", '{"body": "mail jane@example.com"}'), "s1")

    assert report.arguments_scan is not None
    assert report.arguments_scan.request.direction is Direction.OUTPUT
    assert report.verdict is Verdict.SANITIZE
    assert report.result_scan is None


def test_overall_verdict_is_the_strictest_of_both() -> None:
    call = ToolCall("send_email", '{"to": "jane@example.com"}', f"{ATTACK} now")

    assert _guard().scan(call).verdict is Verdict.BLOCK


@pytest.mark.parametrize(("name", "arguments", "result"), [(" ", "{}", ""), ("tool", " ", "")])
def test_rejects_calls_without_name_or_content(name: str, arguments: str, result: str) -> None:
    with pytest.raises(InvalidValueError):
        ToolCall(name, arguments, result)
