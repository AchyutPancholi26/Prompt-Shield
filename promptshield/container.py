"""Composition root: the only place that knows which concrete classes are used.

Everything is wired here by hand (no DI framework). To add a detector, write
the class and append it in ``_detectors``; the pipeline itself never changes.
"""

from __future__ import annotations

from functools import cached_property

from promptshield.application.conversation_analyzer import ConversationAnalyzer
from promptshield.application.input_guard import InputGuard
from promptshield.application.policy_enforcer import PolicyEnforcer
from promptshield.application.sanitizer import Sanitizer
from promptshield.application.scan_pipeline import DetectorTiers, ScanPipeline
from promptshield.application.score_aggregator import ScoreAggregator
from promptshield.detectors.normalizer import Normalizer, default_normalization_steps
from promptshield.detectors.rule_detector import RuleDetector
from promptshield.domain.detectors import Detector
from promptshield.domain.policy import Policy, PolicyEngine
from promptshield.domain.ports import AttackSampleRepository, ScanRepository
from promptshield.infrastructure.config.policy_loader import YamlPolicyLoader
from promptshield.infrastructure.config.rule_loader import YamlRuleLoader
from promptshield.infrastructure.config.settings import Settings
from promptshield.infrastructure.datasets.jsonl_attack_reader import JsonlAttackReader
from promptshield.infrastructure.db.attack_sample_repository import SqlAttackSampleRepository
from promptshield.infrastructure.db.database import Database
from promptshield.infrastructure.db.message_repository import SqlMessageRepository
from promptshield.infrastructure.db.migrator import DatabaseMigrator
from promptshield.infrastructure.db.scan_repository import SqlScanRepository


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
            analyzer=ConversationAnalyzer(
                self._build_pipeline(),
                SqlMessageRepository(self._database),
                self._settings.multi_turn_window,
            ),
            enforcer=PolicyEnforcer(
                PolicyEngine(self.policy.profile(self._settings.policy_profile)), Sanitizer()
            ),
            scans=self.scan_repository,
        )

    @cached_property
    def scan_repository(self) -> ScanRepository:
        return SqlScanRepository(self._database)

    @cached_property
    def attack_sample_repository(self) -> AttackSampleRepository:
        return SqlAttackSampleRepository(self._database)

    @cached_property
    def attack_reader(self) -> JsonlAttackReader:
        return JsonlAttackReader()

    @cached_property
    def migrator(self) -> DatabaseMigrator:
        return DatabaseMigrator(self._settings.database_url)

    @cached_property
    def _database(self) -> Database:
        return Database(self._settings.database_url)

    def _build_pipeline(self) -> ScanPipeline:
        return ScanPipeline(
            normalizer=Normalizer(default_normalization_steps()),
            tiers=DetectorTiers(self._detectors(), self.policy.tiers),
            aggregator=ScoreAggregator(),
        )

    def _detectors(self) -> list[Detector]:
        return [RuleDetector(YamlRuleLoader().load(self._settings.rules_path))]
