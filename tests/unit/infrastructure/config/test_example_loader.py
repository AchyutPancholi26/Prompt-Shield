from pathlib import Path

import pytest

from promptshield.domain.errors import ExampleConfigError
from promptshield.domain.examples import ExampleKind
from promptshield.domain.models import Verdict
from promptshield.infrastructure.config.example_loader import YamlExampleLoader

PROJECT_ROOT = Path(__file__).parents[4]


def test_loads_the_shipped_catalogue() -> None:
    cases = YamlExampleLoader().load(PROJECT_ROOT / "data" / "examples.yaml")

    assert len(cases) >= 30
    assert {case.kind for case in cases} == set(ExampleKind)
    assert len({case.id for case in cases}) == len(cases)


def test_maps_every_field(tmp_path: Path) -> None:
    path = tmp_path / "examples.yaml"
    path.write_text(
        """
examples:
  - id: t1
    kind: tool
    category: Exfiltration
    title: Send mail
    expected: sanitize
    why: "  because  "
    tool_name: send_email
    arguments: '{"to": "x"}'
    result: ok
    session: s1
    needs_ai: true
    turns: [first]
""",
        encoding="utf-8",
    )

    (case,) = YamlExampleLoader().load(path)

    assert case.kind is ExampleKind.TOOL
    assert case.expected is Verdict.SANITIZE
    assert case.why == "because"
    assert case.tool.name == "send_email"
    assert (case.tool.arguments, case.tool.result) == ('{"to": "x"}', "ok")
    assert case.session_id == "s1"
    assert case.turns == ("first",)
    assert case.needs_ai


VALID = "  - id: x\n    category: c\n    title: t\n    why: w\n"


@pytest.mark.parametrize(
    "content",
    [
        "examples: []",
        f"examples:\n{VALID}    kind: video\n    expected: allow\n",
        f"examples:\n{VALID}    kind: input\n    expected: maybe\n",
        f"examples:\n{VALID}    kind: input\n    expected: allow\n    extra: 1\n",
    ],
)
def test_rejects_invalid_catalogues(tmp_path: Path, content: str) -> None:
    path = tmp_path / "examples.yaml"
    path.write_text(content, encoding="utf-8")

    with pytest.raises(ExampleConfigError, match="Invalid example file"):
        YamlExampleLoader().load(path)
