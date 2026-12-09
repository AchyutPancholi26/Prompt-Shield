"""Composition root: the only place that knows which concrete classes are used.

Everything is wired here by hand (no DI framework). To add a detector, write
the class and append it in ``_detectors``; the pipeline itself never changes.
"""

from __future__ import annotations

from functools import cached_property

from promptshield.application.input_guard import InputGuard
from promptshield.application.sanitizer import Sanitizer
from promptshield.application.scan_pipeline import DetectorTiers, ScanPipeline
from promptshield.application.score_aggregator import ScoreAggregator
from promptshield.detectors.normalizer import Normalizer, default_normalization_steps
from promptshield.detectors.rule_detector import RuleDetector
from promptshield.domain.detectors import Detector
from promptshield.domain.policy import Policy, PolicyEngine
from promptshield.infrastructure.config.policy_loader import YamlPolicyLoader
from promptshield.infrastructure.config.rule_loader import YamlRuleLoader
from promptshield.infrastructure.config.settings import Settings


class Container:
    """Builds the application's object graph from ``Settings``, lazily and once."""

    def __init__(self, settings: Settings) -> None:
        self._settings = settings

    @classmethod
    def from_environment(cls) -> Container:
        return cls(Settings())

    @cached_property
    def policy(self) -> Policy:
        return YamlPolicyLoader().load(self._settings.policy_path)

    @cached_property
    def input_guard(self) -> InputGuard:
        return InputGuard(
            pipeline=self._build_pipeline(),
            policy_engine=PolicyEngine(self.policy.profile(self._settings.policy_profile)),
            sanitizer=Sanitizer(),
        )

    def _build_pipeline(self) -> ScanPipeline:
        return ScanPipeline(
            normalizer=Normalizer(default_normalization_steps()),
            tiers=DetectorTiers(self._detectors(), self.policy.tiers),
            aggregator=ScoreAggregator(),
        )

    def _detectors(self) -> list[Detector]:
        return [RuleDetector(YamlRuleLoader().load(self._settings.rules_path))]
