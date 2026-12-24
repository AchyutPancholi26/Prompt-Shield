"""An example or edge case of the catalogue, with the verdict the firewall should reach."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum

from promptshield.domain.models import Verdict

EXAMPLE_SESSION_PREFIX = "example-"


class ExampleKind(Enum):
    INPUT = "input"
    OUTPUT = "output"
    DOCUMENT = "document"
    TOOL = "tool"
    CHAT = "chat"


@dataclass(frozen=True)
class ToolParts:
    name: str = ""
    arguments: str = ""
    result: str = ""


@dataclass(frozen=True)
class ExampleCase:
    id: str
    kind: ExampleKind
    category: str
    title: str
    expected: Verdict
    why: str
    text: str = ""
    turns: tuple[str, ...] = ()
    document: str = ""
    tool: ToolParts = field(default_factory=ToolParts)
    session: str | None = None
    needs_ai: bool = False

    @property
    def session_id(self) -> str:
        return self.session or f"{EXAMPLE_SESSION_PREFIX}{self.id}"
