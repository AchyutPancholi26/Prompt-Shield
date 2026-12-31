"""Tier-1 detector that matches known injection phrasing with regular expressions."""

from __future__ import annotations

import math
import re
from collections.abc import Sequence
from dataclasses import dataclass

from promptshield.domain.detectors import Detector
from promptshield.domain.errors import InvalidValueError
from promptshield.domain.models import DetectorFinding, RiskScore, ScanContent, Span, Tier


@dataclass(frozen=True)
class DetectionRule:
    """One known attack pattern and how strongly a match indicates an attack."""

    rule_id: str
    pattern: re.Pattern[str]
    weight: float
    description: str

    def __post_init__(self) -> None:
        if not 0.0 <= self.weight <= 1.0:
            raise InvalidValueError(
                f"rule '{self.rule_id}' weight must be within [0.0, 1.0], got {self.weight}"
            )

    def find_spans(self, text: str) -> list[Span]:
        return [
            Span(match.start(), match.end())
            for match in self.pattern.finditer(text)
            if match.end() > match.start()
        ]


class RuleDetector(Detector):
    """Scores text by the regex rules it matches.

    Scores of distinct matched rules are combined with a noisy-OR,
    ``1 - prod(1 - weight)``: one strong rule is enough on its own, several
    independent weak signals add up, and the result never exceeds 1.0. A rule
    that matches several times counts once towards the score, but every match
    is reported as a span of the original text.
    """

    def __init__(self, rules: Sequence[DetectionRule]) -> None:
        self._rules = tuple(rules)

    @property
    def name(self) -> str:
        return "rules"

    @property
    def tier(self) -> Tier:
        return Tier.FAST

    def detect(self, content: ScanContent) -> DetectorFinding:
        matched_rules: list[DetectionRule] = []
        spans: list[Span] = []
        for rule in self._rules:
            rule_spans = rule.find_spans(content.normalized)
            if rule_spans:
                matched_rules.append(rule)
                spans.extend(content.original_span(span) for span in rule_spans)
        if not matched_rules:
            return DetectorFinding.clean(self.name)
        return DetectorFinding(
            detector_name=self.name,
            score=_combined_score(matched_rules),
            reason=_describe(matched_rules),
            spans=tuple(sorted(spans)),
        )


def _combined_score(rules: Sequence[DetectionRule]) -> RiskScore:
    return RiskScore(1.0 - math.prod(1.0 - rule.weight for rule in rules))


def _describe(rules: Sequence[DetectionRule]) -> str:
    return "Matched rules: " + ", ".join(rule.rule_id for rule in rules)
