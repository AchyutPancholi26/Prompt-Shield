"""Plain view models for the templates: everything is pre-computed, templates only display."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime
from typing import NamedTuple
from urllib.parse import urlencode

from promptshield.domain.models import (
    DetectorFailure,
    DetectorFinding,
    ScanRecord,
    ScanResult,
    Span,
    merge_spans,
)

PREVIEW_LENGTH = 80


class TextSegment(NamedTuple):
    """A piece of the scanned text; matched pieces are rendered inside ``<mark>``."""

    text: str
    is_match: bool


@dataclass(frozen=True)
class ScanView:
    """One scan as shown on the scan page and the audit log detail page."""

    scan_id: int | None
    created_at: datetime | None
    session_id: str | None
    direction: str
    verdict: str
    score: float
    policy_profile: str
    tiers_run: str
    total_latency_ms: float
    segments: tuple[TextSegment, ...]
    normalized_text: str
    findings: tuple[DetectorFinding, ...]
    failures: tuple[DetectorFailure, ...] = ()
    sanitized_text: str | None = None

    @classmethod
    def from_result(cls, result: ScanResult) -> ScanView:
        return cls(
            scan_id=result.scan_id,
            created_at=None,
            session_id=result.request.session_id,
            direction=result.request.direction.value,
            verdict=result.verdict.value,
            score=result.score.value,
            policy_profile=result.policy_profile,
            tiers_run=_tiers(result.tiers_run),
            total_latency_ms=result.total_latency_ms,
            segments=highlight(result.request.text, result.matched_spans),
            normalized_text=result.normalized_text,
            findings=result.findings,
            failures=result.failures,
            sanitized_text=result.sanitized_text,
        )

    @classmethod
    def from_record(cls, record: ScanRecord) -> ScanView:
        spans = (span for finding in record.findings for span in finding.spans)
        return cls(
            scan_id=record.scan_id,
            created_at=record.created_at,
            session_id=record.session_id,
            direction=record.direction.value,
            verdict=record.verdict.value,
            score=record.score.value,
            policy_profile=record.policy_profile,
            tiers_run=_tiers(record.tiers_run),
            total_latency_ms=record.total_latency_ms,
            segments=highlight(record.original_text, spans),
            normalized_text=record.normalized_text,
            findings=record.findings,
        )


def highlight(text: str, spans: Iterable[Span]) -> tuple[TextSegment, ...]:
    """Split ``text`` into plain and matched segments (spans index ``text``)."""
    segments: list[TextSegment] = []
    cursor = 0
    for span in merge_spans(spans):
        start, end = max(span.start, cursor), min(span.end, len(text))
        if start >= end:
            continue
        segments.append(TextSegment(text[cursor:start], is_match=False))
        segments.append(TextSegment(text[start:end], is_match=True))
        cursor = end
    segments.append(TextSegment(text[cursor:], is_match=False))
    return tuple(segment for segment in segments if segment.text)


def preview(text: str, length: int = PREVIEW_LENGTH) -> str:
    flat = " ".join(text.split())
    return flat if len(flat) <= length else flat[: length - 3] + "..."


def page_link(filters: dict[str, str], page: int) -> str:
    """Audit log URL for ``page`` keeping the active filters."""
    parameters = {key: value for key, value in filters.items() if value}
    return "/scans?" + urlencode({**parameters, "page": page})


def _tiers(tiers: Iterable[int]) -> str:
    return ", ".join(str(int(tier)) for tier in tiers) or "none"
