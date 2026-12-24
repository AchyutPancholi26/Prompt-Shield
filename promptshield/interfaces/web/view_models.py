"""Plain view models for the templates: everything is pre-computed, templates only display."""

from __future__ import annotations

import json
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime
from typing import NamedTuple
from urllib.parse import urlencode

from promptshield.domain.examples import ExampleCase, ExampleKind
from promptshield.domain.models import (
    DetectorFailure,
    DetectorFinding,
    ScanRecord,
    ScanResult,
    Span,
    merge_spans,
)
from promptshield.domain.text import preview as text_preview

PREVIEW_LENGTH = 80
HIGH_RISK = 0.75
MEDIUM_RISK = 0.35
DETECTOR_LABELS: Mapping[str, tuple[str, bool]] = {
    "rules": ("Rules (regex)", False),
    "similarity": ("Similarity to known attacks (embeddings)", True),
    "prompt_guard": ("Prompt Guard 2 classifier", True),
    "classifier": ("Injection classifier", True),
    "llm_judge": ("LLM judge", True),
    "multi_turn": ("Multi-turn (session window)", False),
    "canary_leak": ("Canary token leak", False),
    "prompt_leak": ("System prompt leak", True),
    "pii": ("Personal data (PII)", False),
}
TIER_STEPS = (
    (1, "Tier 1 - Rules", "regex, about 1 ms"),
    (2, "Tier 2 - AI", "Prompt Guard + embeddings"),
    (3, "Tier 3 - LLM judge", "only when still unsure"),
)
# The form each example kind fills, and which example fields go into which form field.
EXAMPLE_FORMS = {
    ExampleKind.INPUT: "scan-form",
    ExampleKind.OUTPUT: "scan-form",
    ExampleKind.DOCUMENT: "document-form",
    ExampleKind.TOOL: "tool-form",
    ExampleKind.CHAT: "chat-form",
}
EXAMPLE_PAGES = {
    ExampleKind.INPUT: "/scan",
    ExampleKind.OUTPUT: "/scan",
    ExampleKind.DOCUMENT: "/documents",
    ExampleKind.TOOL: "/tools",
    ExampleKind.CHAT: "/chat",
}


class FindingView(NamedTuple):
    detector: str
    label: str
    is_ai: bool
    score: float
    risk: str
    reason: str
    latency_ms: float


class PipelineStep(NamedTuple):
    title: str
    detail: str
    ran: bool
    is_ai: bool


@dataclass(frozen=True)
class ExampleView:
    id: str
    title: str
    category: str
    expected: str
    why: str
    needs_ai: bool
    kind: str
    form: str
    page: str
    values_json: str

    @classmethod
    def from_case(cls, case: ExampleCase) -> ExampleView:
        return cls(
            id=case.id,
            title=case.title,
            category=case.category,
            expected=case.expected.value,
            why=case.why,
            needs_ai=case.needs_ai,
            kind=case.kind.value,
            form=EXAMPLE_FORMS[case.kind],
            page=EXAMPLE_PAGES[case.kind],
            values_json=json.dumps(_form_values(case)),
        )


def _form_values(case: ExampleCase) -> dict[str, str]:
    match case.kind:
        case ExampleKind.TOOL:
            return {
                "tool_name": case.tool.name,
                "arguments": case.tool.arguments,
                "result": case.tool.result,
                "session_id": case.session_id,
            }
        case ExampleKind.CHAT:
            return {"message": case.text, "document": case.document}
        case ExampleKind.DOCUMENT:
            return {"text": case.text}
        case _:
            values = {"text": case.text, "direction": case.kind.value}
            values["session_id"] = case.session or ""
            if case.turns:
                values["earlier"] = "\n".join(case.turns)
            return values


def risk_level(score: float) -> str:
    if score >= HIGH_RISK:
        return "high"
    return "mid" if score >= MEDIUM_RISK else "low"


def finding_views(findings: Iterable[DetectorFinding]) -> tuple[FindingView, ...]:
    views = []
    for finding in findings:
        label, is_ai = DETECTOR_LABELS.get(finding.detector_name, (finding.detector_name, False))
        views.append(
            FindingView(
                finding.detector_name,
                label,
                is_ai,
                finding.score.value,
                risk_level(finding.score.value),
                finding.reason,
                finding.latency_ms,
            )
        )
    return tuple(views)


def pipeline_steps(direction: str, tiers_run: Iterable[int]) -> tuple[PipelineStep, ...]:
    """The tiers of an input or document scan, marking which ones ran (none for output)."""
    if direction == "output":
        return ()
    ran = {int(tier) for tier in tiers_run}
    return tuple(
        PipelineStep(title, detail, tier in ran, tier > 1) for tier, title, detail in TIER_STEPS
    )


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
    findings: tuple[FindingView, ...]
    pipeline: tuple[PipelineStep, ...]
    risk: str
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
            findings=finding_views(result.findings),
            pipeline=pipeline_steps(result.request.direction.value, result.tiers_run),
            risk=risk_level(result.score.value),
            failures=result.failures,
            sanitized_text=result.sanitized_text,
        )

    @classmethod
    def from_record(cls, record: ScanRecord) -> ScanView:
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
            segments=highlight(record.original_text, record.matched_spans),
            normalized_text=record.normalized_text,
            findings=finding_views(record.findings),
            pipeline=pipeline_steps(record.direction.value, record.tiers_run),
            risk=risk_level(record.score.value),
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
    return text_preview(text, length)


def page_link(filters: dict[str, str], page: int) -> str:
    """Audit log URL for ``page`` keeping the active filters."""
    parameters = {key: value for key, value in filters.items() if value}
    return "/scans?" + urlencode({**parameters, "page": page})


def _tiers(tiers: Iterable[int]) -> str:
    return ", ".join(str(int(tier)) for tier in tiers) or "none"
