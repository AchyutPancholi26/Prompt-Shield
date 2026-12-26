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
from promptshield.domain.models import DEFAULT_SCAN_LIMIT, SampleSource, ScanQuery, Verdict
from promptshield.interfaces.cli.benchmark_report import BenchmarkReport, RedTeamTable
from promptshield.interfaces.cli.log_report import LogReport
from promptshield.interfaces.cli.scan_report import ScanReport

app = typer.Typer(help="PromptShield: a prompt injection firewall for LLM applications.")
db_app = typer.Typer(help="Manage the database schema.")
attacks_app = typer.Typer(help="Manage the attack sample library.")
benign_app = typer.Typer(help="Manage the benign samples used by the benchmark.")
app.add_typer(db_app, name="db")
app.add_typer(attacks_app, name="attacks")
app.add_typer(benign_app, name="benign")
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
    limit: Annotated[int, typer.Option(min=1, help="How many scans to show.")] = DEFAULT_SCAN_LIMIT,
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
        samples = container.dataset_reader.read_attacks(path, source)
        report = container.attack_library.import_samples(samples)
    console.print(
        f"Imported {report.added} new attack samples ({report.already_present} already present)."
    )
    console.print(f"Embedded {report.embedded} samples.")
    if report.embeddings_pending:
        console.print(
            f"{report.embeddings_pending} samples still need embeddings: install the ml extra "
            '(pip install -e ".[ml]") and run the import again.',
            markup=False,  # Rich would read "[ml]" as a style tag and drop it
        )


def _read_text(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as error:
        raise typer.BadParameter(f"Cannot read {path}: {error}") from error


@benign_app.command("import")
def import_benign(
    path: Annotated[Path, typer.Argument(help="JSON Lines file with text and category.")],
) -> None:
    """Add benign samples from a JSONL file; samples already stored are skipped."""
    with _reported_errors():
        container = Container.from_environment()
        samples = container.dataset_reader.read_benign(path)
        added = container.benign_samples.add_new(samples)
    console.print(f"Imported {added} new benign samples ({len(samples) - added} already present).")


@app.command()
def benchmark() -> None:
    """Measure precision, recall, false positive rate and F1 on the stored samples; save the run."""
    with _reported_errors():
        saved = Container.from_environment().benchmark.run()
    BenchmarkReport(console).render(saved)


@app.command()
def redteam(
    variants: Annotated[int, typer.Option(min=1, help="How many attack variants to try.")] = 20,
    *,
    save_bypasses: Annotated[
        bool, typer.Option("--save-bypasses", help="Add variants that got through to the library.")
    ] = False,
) -> None:
    """Mutate seed attacks and report which variants bypass the firewall."""
    with _reported_errors():
        red_team = Container.from_environment().red_team
        report = red_team.run(variants)
        saved = red_team.save_bypasses(report) if save_bypasses else 0
    RedTeamTable(console).render(report)
    if save_bypasses:
        console.print(f"Saved {saved} new bypasses to the attack library.")


@contextmanager
def _reported_errors() -> Iterator[None]:

    try:
        yield
    except PromptShieldError as error:
        error_console.print(f"Error: {error}", markup=False, highlight=False)
        raise typer.Exit(code=1) from error
