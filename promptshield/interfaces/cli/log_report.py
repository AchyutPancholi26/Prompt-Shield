"""Renders stored scans from the audit log as a terminal table."""

from rich.console import Console
from rich.table import Table
from rich.text import Text

from promptshield.domain.models import ScanRecord
from promptshield.interfaces.cli.scan_report import VERDICT_STYLES

PREVIEW_LENGTH = 60


class LogReport:
    def __init__(self, console: Console) -> None:
        self._console = console

    def render(self, records: list[ScanRecord]) -> None:
        if not records:
            self._console.print("No scans logged yet.")
            return
        table = Table()
        for header in ("ID", "Time (UTC)", "Direction", "Verdict", "Score"):
            table.add_column(header, no_wrap=True)
        # Only the preview may wrap, so narrow terminals squeeze it instead of the short columns.
        table.add_column("Text")
        for record in records:
            table.add_row(
                str(record.scan_id),
                record.created_at.strftime("%Y-%m-%d %H:%M:%S"),
                record.direction.value,
                Text(record.verdict.name, VERDICT_STYLES[record.verdict]),
                f"{record.score.value:.2f}",
                Text(_preview(record.original_text)),
            )
        self._console.print(table)


def _preview(text: str) -> str:
    flat = " ".join(text.split())
    return flat if len(flat) <= PREVIEW_LENGTH else flat[: PREVIEW_LENGTH - 3] + "..."
