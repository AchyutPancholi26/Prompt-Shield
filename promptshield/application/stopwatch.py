"""Measures elapsed wall-clock time for latency reporting."""

from __future__ import annotations

import time


class Stopwatch:
    """Starts timing on creation; ``elapsed_ms`` can be read any number of times."""

    def __init__(self) -> None:
        self._started_at = time.perf_counter()

    def elapsed_ms(self) -> float:
        return (time.perf_counter() - self._started_at) * 1000.0
