"""Loads the example and edge case catalogue (``data/examples.yaml``)."""

from __future__ import annotations

from pathlib import Path
from typing import Literal

from pydantic import Field

from promptshield.domain.errors import ExampleConfigError
from promptshield.domain.examples import ExampleCase, ExampleKind, ToolParts
from promptshield.domain.models import Verdict
from promptshield.infrastructure.config.yaml_config import StrictSchema, load_yaml_model


class _ExampleSchema(StrictSchema):
    id: str = Field(min_length=1)
    kind: Literal["input", "output", "document", "tool", "chat"]
    category: str
    title: str
    expected: Literal["allow", "sanitize", "block"]
    why: str
    text: str = ""
    turns: list[str] = Field(default_factory=list)
    document: str = ""
    tool_name: str = ""
    arguments: str = ""
    result: str = ""
    session: str | None = None
    needs_ai: bool = False


class _ExampleFileSchema(StrictSchema):
    examples: list[_ExampleSchema] = Field(min_length=1)


class YamlExampleLoader:
    def load(self, path: Path) -> list[ExampleCase]:
        try:
            schema = load_yaml_model(path, _ExampleFileSchema, ExampleConfigError)
        except ExampleConfigError as error:
            raise ExampleConfigError(f"Invalid example file '{path}': {error}") from error
        return [_to_case(example) for example in schema.examples]


def _to_case(example: _ExampleSchema) -> ExampleCase:
    return ExampleCase(
        id=example.id,
        kind=ExampleKind(example.kind),
        category=example.category,
        title=example.title,
        expected=Verdict(example.expected),
        why=example.why.strip(),
        text=example.text,
        turns=tuple(example.turns),
        document=example.document,
        tool=ToolParts(example.tool_name, example.arguments, example.result),
        session=example.session,
        needs_ai=example.needs_ai,
    )
