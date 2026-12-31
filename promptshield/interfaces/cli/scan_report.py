"""Renders a ``ScanResult`` to the terminal."""

from rich.console import Console
from rich.table import Table
from rich.text import Text

from promptshield.domain.models import ScanResult, Verdict

VERDICT_STYLES = {
    Verdict.ALLOW: "bold green",
    Verdict.SANITIZE: "bold yellow",
    Verdict.BLOCK: "bold red",
}
MATCH_STYLE = "bold red underline"


class ScanReport:
    """Prints the verdict, the text with matched spans highlighted, and the findings table."""

    def __init__(self, console: Console) -> None:
        self._console = console

    def render(self, result: ScanResult) -> None:
        self._console.print(self._summary(result))
        self._console.print(self._highlighted_text(result))
        self._console.print(self._findings_table(result))
        for failure in result.failures:
            self._console.print(f"Detector failed: {failure.detector_name}: {failure.reason}")
        if result.sanitized_text is not None:
            self._console.print(Text("Sanitized: ") + Text(result.sanitized_text))

    def _summary(self, result: ScanResult) -> Text:
        tiers = ", ".join(str(int(tier)) for tier in result.tiers_run) or "none"
        return Text.assemble(
            "Verdict: ",
            (result.verdict.name, VERDICT_STYLES[result.verdict]),
            f"   Score: {result.score.value:.2f}",
            f"   Profile: {result.policy_profile}",
            f"   Tiers run: {tiers}",
            f"   Latency: {result.total_latency_ms:.1f} ms",
        )

    def _highlighted_text(self, result: ScanResult) -> Text:
        text = Text(result.request.text)
        for span in result.matched_spans:
            text.stylize(MATCH_STYLE, span.start, span.end)
        return text

    def _findings_table(self, result: ScanResult) -> Table:
        table = Table("Detector", "Score", "Latency (ms)", "Reason", title="Findings")
        for finding in result.findings:
            table.add_row(
                finding.detector_name,
                f"{finding.score.value:.2f}",
                f"{finding.latency_ms:.1f}",
                finding.reason,
            )
        return table
