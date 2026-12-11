"""Composition root: the only place that knows which concrete classes are used.

Everything is wired here by hand (no DI framework). To add a detector, write
the class and register it in ``_detectors``; the pipeline itself never changes.
"""

from __future__ import annotations

import logging
from functools import cached_property

from promptshield.application.attack_library import AttackLibrary
from promptshield.application.conversation_analyzer import ConversationAnalyzer
from promptshield.application.guard import Guard, RequestAnalyzer, SingleTextAnalyzer
from promptshield.application.input_guard import InputGuard
from promptshield.application.policy_enforcer import PolicyEnforcer
from promptshield.application.sanitizer import DocumentSanitizer, RedactionSanitizer, Sanitizer
from promptshield.application.scan_pipeline import DetectorTiers, ScanPipeline
from promptshield.application.score_aggregator import ScoreAggregator
from promptshield.detectors.classifier_detector import ClassifierDetector
from promptshield.detectors.llm_judge_detector import LLMJudgeDetector
from promptshield.detectors.normalizer import Normalizer, default_normalization_steps
from promptshield.detectors.rule_detector import RuleDetector
from promptshield.detectors.similarity_detector import SimilarityDetector
from promptshield.domain.detectors import Detector
from promptshield.domain.errors import ConfigurationError
from promptshield.domain.policy import Policy, PolicyEngine
from promptshield.domain.ports import (
    AttackSampleRepository,
    EmbeddingProvider,
    LLMProvider,
    ScanRepository,
)
from promptshield.infrastructure.classifier.huggingface_classifier import (
    HuggingFaceInjectionClassifier,
)
from promptshield.infrastructure.config.policy_loader import YamlPolicyLoader
from promptshield.infrastructure.config.rule_loader import YamlRuleLoader
from promptshield.infrastructure.config.settings import Settings
from promptshield.infrastructure.datasets.jsonl_attack_reader import JsonlAttackReader
from promptshield.infrastructure.db.attack_sample_repository import SqlAttackSampleRepository
from promptshield.infrastructure.db.database import Database
from promptshield.infrastructure.db.message_repository import SqlMessageRepository
from promptshield.infrastructure.db.migrator import DatabaseMigrator
from promptshield.infrastructure.db.scan_repository import SqlScanRepository
from promptshield.infrastructure.embeddings.sentence_transformer_embeddings import (
    SentenceTransformerEmbeddings,
)
from promptshield.infrastructure.llm.endpoint import LLMEndpoint
from promptshield.infrastructure.llm.ollama import OllamaProvider
from promptshield.infrastructure.llm.openai_compatible import OpenAICompatibleProvider

logger = logging.getLogger(__name__)

DEFAULT_LLM_BASE_URLS = {"openai": "https://api.openai.com/v1", "ollama": "http://localhost:11434"}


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
        pipeline = self._build_pipeline()
        conversation = ConversationAnalyzer(
            pipeline, SqlMessageRepository(self._database), self._settings.multi_turn_window
        )
        return InputGuard(
            messages=self._guard(conversation, self._settings.policy_profile, RedactionSanitizer()),
            documents=self._guard(
                SingleTextAnalyzer(pipeline),
                self._settings.document_policy_profile,
                DocumentSanitizer(RedactionSanitizer()),
            ),
        )

    @cached_property
    def scan_repository(self) -> ScanRepository:
        return SqlScanRepository(self._database)

    @cached_property
    def attack_library(self) -> AttackLibrary:
        return AttackLibrary(self._attack_samples, self._embedder)

    @cached_property
    def attack_reader(self) -> JsonlAttackReader:
        return JsonlAttackReader()

    @cached_property
    def migrator(self) -> DatabaseMigrator:
        return DatabaseMigrator(self._settings.database_url)

    @cached_property
    def _database(self) -> Database:
        return Database(self._settings.database_url)

    @cached_property
    def _attack_samples(self) -> AttackSampleRepository:
        return SqlAttackSampleRepository(self._database)

    @cached_property
    def _embedder(self) -> EmbeddingProvider:
        return SentenceTransformerEmbeddings(self._settings.embedding_model)

    def _guard(self, analyzer: RequestAnalyzer, profile_name: str, sanitizer: Sanitizer) -> Guard:
        engine = PolicyEngine(self.policy.profile(profile_name))
        return Guard(analyzer, PolicyEnforcer(engine, sanitizer), self.scan_repository)

    def _build_pipeline(self) -> ScanPipeline:
        return ScanPipeline(
            normalizer=Normalizer(default_normalization_steps()),
            tiers=DetectorTiers(self._detectors(), self.policy.tiers),
            aggregator=ScoreAggregator(),
        )

    def _detectors(self) -> list[Detector]:
        detectors: list[Detector] = [
            RuleDetector(YamlRuleLoader().load(self._settings.rules_path)),
            SimilarityDetector(self._embedder, self._attack_samples),
        ]
        if self._classifier_available():
            detectors.append(
                ClassifierDetector(HuggingFaceInjectionClassifier(self._settings.classifier_model))
            )
        llm_provider = self._llm_provider()
        if llm_provider is not None:
            detectors.append(LLMJudgeDetector(llm_provider))
        return detectors

    def _classifier_available(self) -> bool:
        if not self._settings.classifier_enabled:
            return False
        if HuggingFaceInjectionClassifier.is_installed():
            return True
        logger.warning("Classifier enabled but transformers is not installed; skipping it.")
        return False

    def _llm_provider(self) -> LLMProvider | None:
        provider = self._settings.llm_provider
        if provider == "none":
            return None
        if not self._settings.llm_model:
            raise ConfigurationError(
                f"PROMPTSHIELD_LLM_MODEL is required when PROMPTSHIELD_LLM_PROVIDER={provider}"
            )
        endpoint = LLMEndpoint(
            base_url=self._settings.llm_base_url or DEFAULT_LLM_BASE_URLS[provider],
            model=self._settings.llm_model,
            api_key=_secret(self._settings),
            timeout_seconds=self._settings.llm_timeout_seconds,
        )
        if provider == "ollama":
            return OllamaProvider(endpoint)
        return OpenAICompatibleProvider(endpoint)


def _secret(settings: Settings) -> str | None:
    return settings.llm_api_key.get_secret_value() if settings.llm_api_key else None
