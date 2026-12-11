"""Command-line interface. Thin: parses arguments, calls the container, prints results."""

import io
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console

from promptshield.container import Container
from promptshield.domain.errors import PromptShieldError
from promptshield.domain.models import SampleSource, ScanQuery, Verdict
from promptshield.interfaces.cli.log_report import LogReport
from promptshield.interfaces.cli.scan_report import ScanReport

app = typer.Typer(help="PromptShield: a prompt injection firewall for LLM applications.")
db_app = typer.Typer(help="Manage the database schema.")
attacks_app = typer.Typer(help="Manage the attack sample library.")
app.add_typer(db_app, name="db")
app.add_typer(attacks_app, name="attacks")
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
    """Scan user input, log it, and print the verdict, score and findings."""
    with _reported_errors():
        result = Container.from_environment().input_guard.scan(text, session_id)
    ScanReport(console).render(result)


@app.command("scan-file")
def scan_file(
    path: Annotated[Path, typer.Argument(help="UTF-8 text file to scan.")],
    *,
    document: Annotated[
        bool, typer.Option("--document", help="Scan as a retrieved document (stricter profile).")
    ] = False,
) -> None:
    """Scan the contents of a file as user input, or with --document as retrieved content."""
    text = _read_text(path)
    with _reported_errors():
        guard = Container.from_environment().input_guard
        result = guard.scan_document(text, source=str(path)) if document else guard.scan(text)
    ScanReport(console).render(result)


@app.command()
def logs(
    limit: Annotated[int, typer.Option(min=1, help="How many scans to show.")] = 20,
    verdict: Annotated[Verdict | None, typer.Option(help="Show only this verdict.")] = None,
) -> None:
    """List the most recent scans from the audit log."""
    with _reported_errors():
        records = Container.from_environment().scan_repository.recent(ScanQuery(limit, verdict))
    LogReport(console).render(records)


@db_app.command("upgrade")
def upgrade_database() -> None:
    """Create or migrate the database schema to the latest version."""
    with _reported_errors():
        Container.from_environment().migrator.upgrade()
    console.print("Database is up to date.")


@attacks_app.command("import")
def import_attacks(
    path: Annotated[Path, typer.Argument(help="JSON Lines file with text and category.")],
    source: Annotated[SampleSource, typer.Option(help="Origin recorded for the samples.")] = (
        SampleSource.IMPORTED
    ),
) -> None:
    """Add attack samples from a JSONL file; samples already in the library are skipped."""
    with _reported_errors():
        container = Container.from_environment()
        report = container.attack_library.import_samples(container.attack_reader.read(path, source))
    console.print(
        f"Imported {report.added} new attack samples ({report.already_present} already present)."
    )
    console.print(f"Embedded {report.embedded} samples.")
    if report.embeddings_pending:
        console.print(
            f"{report.embeddings_pending} samples still need embeddings: install the ml extra "
            '(pip install -e ".[ml]") and run the import again.'
        )


def _read_text(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as error:
        raise typer.BadParameter(f"Cannot read {path}: {error}") from error


@contextmanager
def _reported_errors() -> Iterator[None]:

    try:
        yield
    except PromptShieldError as error:
        error_console.print(f"Error: {error}", markup=False, highlight=False)
        raise typer.Exit(code=1) from error
