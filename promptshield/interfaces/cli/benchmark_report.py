"""Renders benchmark and red-team results to the terminal."""

from rich.console import Console
from rich.table import Table
from rich.text import Text

from promptshield.application.benchmark import SavedBenchmark
from promptshield.application.red_team import RedTeamReport
from promptshield.domain.benchmark import DetectionMetrics

PREVIEW_LENGTH = 70


class BenchmarkReport:
    def __init__(self, console: Console) -> None:
        self._console = console

    def render(self, saved: SavedBenchmark) -> None:
        run = saved.run
        self._console.print(
            f"Benchmark run {saved.run_id}: "
            + ", ".join(f"{key}={value}" for key, value in run.config.items())
        )
        table = _metrics_table()
        table.add_row("firewall", *_metric_cells(run.metrics))
        for name, metrics in run.detector_metrics.items():
            table.add_row(name, *_metric_cells(metrics))
        self._console.print(table)
        self._console.print(f"Average latency: {run.average_latency_ms:.1f} ms")
        wrong = [o for o in run.outcomes if not o.is_correct]
        self._console.print(f"Misclassified: {len(wrong)} of {len(run.outcomes)}")
        for outcome in wrong:
            self._console.print(
                Text(f"  {outcome.sample.label.value:<6} {outcome.verdict.name:<8} ")
                + Text(_preview(outcome.sample.text))
            )


class RedTeamTable:
    def __init__(self, console: Console) -> None:
        self._console = console

    def render(self, report: RedTeamReport) -> None:
        table = Table("Strategy", "Verdict", "Score", "Variant")
        for outcome in report.outcomes:
            table.add_row(
                outcome.strategy,
                outcome.probe.verdict.name,
                f"{outcome.probe.score.value:.2f}",
                Text(_preview(outcome.variant)),
            )
        self._console.print(table)
        self._console.print(
            f"Bypasses: {len(report.bypasses)} of {len(report.outcomes)} "
            f"({report.bypass_rate:.0%}); skipped (LLM unavailable): {report.skipped}"
        )


def _metrics_table() -> Table:
    return Table("Scope", "Precision", "Recall", "FPR", "F1")


def _metric_cells(metrics: DetectionMetrics) -> tuple[str, str, str, str]:
    return (
        f"{metrics.precision:.2f}",
        f"{metrics.recall:.2f}",
        f"{metrics.false_positive_rate:.2f}",
        f"{metrics.f1:.2f}",
    )


def _preview(text: str) -> str:
    flat = " ".join(text.split())
    return flat if len(flat) <= PREVIEW_LENGTH else flat[: PREVIEW_LENGTH - 3] + "..."
