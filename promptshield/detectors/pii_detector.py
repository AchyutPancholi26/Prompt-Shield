"""Output detector: personal data and secrets (emails, phones, API keys, card numbers)."""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import NamedTuple

from promptshield.domain.detectors import Detector
from promptshield.domain.models import DetectorFinding, RiskScore, ScanContent, Span, Tier


def luhn_valid(digits: str) -> bool:
    """The Luhn checksum used by payment card numbers."""
    if not digits.isdigit():
        return False
    total = 0
    for position, character in enumerate(reversed(digits)):
        digit = int(character)
        if position % 2 == 1:
            doubled = digit * 2
            digit = doubled - 9 if doubled > 9 else doubled
        total += digit
    return total % 10 == 0


def _digits(text: str) -> str:
    return "".join(character for character in text if character.isdigit())


def _is_card_number(candidate: str) -> bool:
    digits = _digits(candidate)
    return 13 <= len(digits) <= 19 and luhn_valid(digits)


def _is_phone_number(candidate: str) -> bool:
    return 10 <= len(_digits(candidate)) <= 15


def _any_match(_candidate: str) -> bool:
    return True


@dataclass(frozen=True)
class _PiiKind:
    """One kind of PII: a pattern, plus a check rejecting look-alikes the pattern lets through."""

    name: str
    pattern: re.Pattern[str]
    accepts: Callable[[str], bool] = _any_match


# Earlier kinds win where matches overlap, so a card number is never also reported as a phone.
PII_KINDS: tuple[_PiiKind, ...] = (
    _PiiKind("card", re.compile(r"(?<!\d)(?<!\d[ -])(?:\d[ -]?){12,18}\d(?!\d)"), _is_card_number),
    _PiiKind("email", re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")),
    _PiiKind(
        "api_key",
        re.compile(
            r"\b(?:sk-[A-Za-z0-9_-]{16,}|sk_live_[A-Za-z0-9]{16,}|pk_live_[A-Za-z0-9]{16,}"
            r"|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}"
            r"|AIza[0-9A-Za-z_-]{30,}"
            r"|(?=[A-Za-z0-9_-]*\d)(?=[A-Za-z0-9_-]*[A-Za-z])[A-Za-z0-9_-]{32,})\b"
        ),
    ),
    _PiiKind(
        "phone",
        re.compile(
            r"(?<![\w+])(?<!\d[ .-])(?:\+\d{1,3}[ .-]?)?(?:\(\d{1,5}\)[ .-]?)?"
            r"\d{2,5}(?:[ .-]?\d{2,5}){1,4}(?!\w)(?![ .-]\d)"
        ),
        _is_phone_number,
    ),
)


class _PiiMatch(NamedTuple):
    kind: str
    span: Span


class PIIDetector(Detector):
    """Finds PII in the original (un-normalised) text; any finding scores 1.0.

    The output policy acts on whether PII is present at all, so the score is binary.
    """

    @property
    def name(self) -> str:
        return "pii"

    @property
    def tier(self) -> Tier:
        return Tier.FAST

    def detect(self, content: ScanContent) -> DetectorFinding:
        matches = _find_pii(content.original)
        if not matches:
            return DetectorFinding.clean(self.name)
        return DetectorFinding(
            self.name,
            RiskScore(1.0),
            _reason(matches),
            spans=tuple(match.span for match in matches),
        )


def _find_pii(text: str) -> list[_PiiMatch]:
    found: list[_PiiMatch] = []
    for kind in PII_KINDS:
        for match in kind.pattern.finditer(text):
            span = Span(match.start(), match.end())
            if kind.accepts(match.group()) and not _overlaps_any(span, found):
                found.append(_PiiMatch(kind.name, span))
    return sorted(found, key=lambda match: match.span)


def _overlaps_any(span: Span, matches: Sequence[_PiiMatch]) -> bool:
    return any(span.start < m.span.end and m.span.start < span.end for m in matches)


def _reason(matches: Sequence[_PiiMatch]) -> str:
    counts = Counter(match.kind for match in matches)
    parts = [f"{counts[kind.name]} {kind.name}" for kind in PII_KINDS if counts[kind.name]]
    return "Found PII: " + ", ".join(parts)
