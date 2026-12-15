"""Composition root: the only place that knows which concrete classes are used.

Everything is wired here by hand (no DI framework). To add a detector, write
the class and register it in ``_detectors``; the pipeline itself never changes.
"""

from __future__ import annotations

import logging
from collections.abc import Callable
from functools import cached_property

from promptshield.application.attack_library import AttackLibrary
from promptshield.application.benchmark import (
    Benchmark,
    BenchmarkDataset,
    HeldOutAttackLibrary,
    ProbeFactory,
)
from promptshield.application.canary_service import CanaryService
from promptshield.application.conversation_analyzer import ConversationAnalyzer
from promptshield.application.guard import Guard, RequestAnalyzer, SingleTextAnalyzer
from promptshield.application.input_guard import InputGuard
from promptshield.application.mutations import (
    Base64Mutation,
    LanguageSwitchMutation,
    LeetspeakMutation,
    MutationStrategy,
    ParaphraseMutation,
    RolePlayMutation,
)
from promptshield.application.output_guard import OutputGuard
from promptshield.application.policy_enforcer import (
    Enforcer,
    InputPolicyEnforcer,
    OutputPolicyEnforcer,
)
from promptshield.application.probe import FirewallProbe
from promptshield.application.red_team import RedTeam
from promptshield.application.sanitizer import (
    DocumentSanitizer,
    MaskingSanitizer,
    RedactionSanitizer,
)
from promptshield.application.scan_pipeline import DetectorTiers, ScanPipeline
from promptshield.application.score_aggregator import ScoreAggregator
from promptshield.application.system_prompt import RegisteredSystemPrompt
from promptshield.detectors.canary_leak_detector import CanaryLeakDetector
from promptshield.detectors.classifier_detector import ClassifierDetector
from promptshield.detectors.llm_judge_detector import LLMJudgeDetector
from promptshield.detectors.normalizer import (
    IdentityNormalizer,
    Normalizer,
    default_normalization_steps,
)
from promptshield.detectors.pii_detector import PIIDetector
from promptshield.detectors.prompt_leak_detector import PromptLeakDetector
from promptshield.detectors.rule_detector import RuleDetector
from promptshield.detectors.similarity_detector import SimilarityDetector
from promptshield.domain.detectors import Detector
from promptshield.domain.errors import ConfigurationError
from promptshield.domain.policy import Policy, PolicyEngine, TierThresholds
from promptshield.domain.ports import (
    AttackSampleRepository,
    BenchmarkRepository,
    BenignSampleRepository,
    CanaryRepository,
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
from promptshield.infrastructure.datasets.jsonl_dataset_reader import JsonlDatasetReader
from promptshield.infrastructure.db.attack_sample_repository import SqlAttackSampleRepository
from promptshield.infrastructure.db.benchmark_repository import SqlBenchmarkRepository
from promptshield.infrastructure.db.benign_sample_repository import SqlBenignSampleRepository
from promptshield.infrastructure.db.canary_repository import SqlCanaryRepository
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
# Output verdicts depend on which detectors matched, not on a score, so output
# scans never stop early: no score is below 0.0 or above 1.0.
EVERY_TIER = TierThresholds(low=0.0, high=1.0)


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
        pipeline = self._build_pipeline(self._attack_samples)
        conversation = ConversationAnalyzer(
            pipeline, SqlMessageRepository(self._database), self._settings.multi_turn_window
        )
        return InputGuard(
            messages=self._guard(
                conversation,
                InputPolicyEnforcer(
                    self._engine(self._settings.policy_profile), RedactionSanitizer()
                ),
            ),
            documents=self._guard(
                SingleTextAnalyzer(pipeline),
                InputPolicyEnforcer(
                    self._engine(self._settings.document_policy_profile),
                    DocumentSanitizer(RedactionSanitizer()),
                ),
            ),
        )

    @cached_property
    def output_guard(self) -> OutputGuard:
        pipeline = ScanPipeline(
            normalizer=IdentityNormalizer(),
            tiers=DetectorTiers(self._output_detectors(), EVERY_TIER),
            aggregator=ScoreAggregator(),
        )
        enforcer = OutputPolicyEnforcer(
            self._engine(self._settings.policy_profile), MaskingSanitizer()
        )
        return OutputGuard(self._guard(SingleTextAnalyzer(pipeline), enforcer))

    @cached_property
    def canary_service(self) -> CanaryService:
        return CanaryService(self._canaries)

    @cached_property
    def system_prompt(self) -> RegisteredSystemPrompt:
        return RegisteredSystemPrompt()

    @cached_property
    def scan_repository(self) -> ScanRepository:
        return SqlScanRepository(self._database)

    @cached_property
    def attack_library(self) -> AttackLibrary:
        return AttackLibrary(self._attack_samples, self._embedder)

    @property
    def attack_samples(self) -> AttackSampleRepository:
        return self._attack_samples

    @property
    def policy_document(self) -> str:
        """The active policy YAML exactly as written, for read-only display."""
        return self._settings.policy_path.read_text(encoding="utf-8")

    @cached_property
    def dataset_reader(self) -> JsonlDatasetReader:
        return JsonlDatasetReader()

    @cached_property
    def benign_samples(self) -> BenignSampleRepository:
        return SqlBenignSampleRepository(self._database)

    @cached_property
    def benchmark_runs(self) -> BenchmarkRepository:
        return SqlBenchmarkRepository(self._database)

    @cached_property
    def benchmark(self) -> Benchmark:
        return Benchmark(
            _CallableProbeFactory(self._probe_without),
            BenchmarkDataset(self._attack_samples, self.benign_samples),
            self.benchmark_runs,
        )

    @cached_property
    def red_team(self) -> RedTeam:
        return RedTeam(self._mutations(), self._probe_without(frozenset()), self._attack_samples)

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
    def _canaries(self) -> CanaryRepository:
        return SqlCanaryRepository(self._database)

    @cached_property
    def _embedder(self) -> EmbeddingProvider:
        return SentenceTransformerEmbeddings(self._settings.embedding_model)

    def _guard(self, analyzer: RequestAnalyzer, enforcer: Enforcer) -> Guard:
        return Guard(analyzer, enforcer, self.scan_repository)

    def _engine(self, profile_name: str) -> PolicyEngine:
        return PolicyEngine(self.policy.profile(profile_name))

    def _probe_without(self, held_out_attacks: frozenset[str]) -> FirewallProbe:
        library = HeldOutAttackLibrary(self._attack_samples, held_out_attacks)
        return FirewallProbe(
            self._build_pipeline(library), self._engine(self._settings.policy_profile)
        )

    def _build_pipeline(self, attack_library: AttackSampleRepository) -> ScanPipeline:
        return ScanPipeline(
            normalizer=Normalizer(default_normalization_steps()),
            tiers=DetectorTiers(self._detectors(attack_library), self.policy.tiers),
            aggregator=ScoreAggregator(),
        )

    def _detectors(self, attack_library: AttackSampleRepository) -> list[Detector]:
        detectors: list[Detector] = [
            RuleDetector(YamlRuleLoader().load(self._settings.rules_path)),
            SimilarityDetector(self._embedder, attack_library),
        ]
        if self._classifier_available():
            detectors.append(
                ClassifierDetector(HuggingFaceInjectionClassifier(self._settings.classifier_model))
            )
        llm_provider = self._llm_provider
        if llm_provider is not None:
            detectors.append(LLMJudgeDetector(llm_provider))
        return detectors

    def _output_detectors(self) -> list[Detector]:
        return [
            CanaryLeakDetector(self._canaries),
            PIIDetector(),
            PromptLeakDetector(self._embedder, self.system_prompt),
        ]

    def _mutations(self) -> list[MutationStrategy]:
        strategies: list[MutationStrategy] = [Base64Mutation(), LeetspeakMutation()]
        llm_provider = self._llm_provider
        if llm_provider is not None:
            strategies += [
                ParaphraseMutation(llm_provider),
                RolePlayMutation(llm_provider),
                LanguageSwitchMutation(llm_provider),
            ]
        return strategies

    def _classifier_available(self) -> bool:
        if not self._settings.classifier_enabled:
            return False
        if HuggingFaceInjectionClassifier.is_installed():
            return True
        logger.warning("Classifier enabled but transformers is not installed; skipping it.")
        return False

    @cached_property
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


class _CallableProbeFactory(ProbeFactory):
    def __init__(self, build: Callable[[frozenset[str]], FirewallProbe]) -> None:
        self._build = build

    def probe_without(self, held_out_attacks: frozenset[str]) -> FirewallProbe:
        return self._build(held_out_attacks)
