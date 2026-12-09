"""Command-line interface. Thin: parses arguments, calls the container, prints results."""

import io
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Annotated

import typer
from rich.console import Console

from promptshield.container import Container
from promptshield.domain.errors import PromptShieldError
from promptshield.interfaces.cli.scan_report import ScanReport

app = typer.Typer(help="PromptShield: a prompt injection firewall for LLM applications.")
console = Console()
error_console = Console(stderr=True)


@app.callback()
def main() -> None:
    """PromptShield: a prompt injection firewall for LLM applications."""
    # Legacy Windows consoles (cp1252) cannot print homoglyphs; escape them instead of crashing.
    for stream in (sys.stdout, sys.stderr):
        if isinstance(stream, io.TextIOWrapper):
            stream.reconfigure(errors="backslashreplace")


@app.command()
def scan(
    text: Annotated[str, typer.Argument(help="The user input to scan.")],
    session_id: Annotated[str | None, typer.Option(help="Conversation session id.")] = None,
) -> None:
    """Scan user input and print the verdict, score and findings."""
    with _reported_errors():
        result = Container.from_environment().input_guard.scan(text, session_id)
    ScanReport(console).render(result)


@contextmanager
def _reported_errors() -> Iterator[None]:
    try:
        yield
    except PromptShieldError as error:
        error_console.print(f"Error: {error}", markup=False, highlight=False)
        raise typer.Exit(code=1) from error
