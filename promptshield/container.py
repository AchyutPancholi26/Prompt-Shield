"""Composition root: the only place that knows which concrete classes are used.

Everything is wired here by hand (no DI framework). To add a detector, write
the class and register it in ``_detectors``; the pipeline itself never changes.
"""

from __future__ import annotations

import logging
import secrets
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
from promptshield.application.examples import ExampleCatalog, ExampleGuards, ExampleRunner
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
from promptshield.application.protected_chat import (
    ChatGuards,
    ProtectedChat,
    SystemPromptBuilder,
)
from promptshield.application.red_team import RedTeam
from promptshield.application.sanitizer import (
    DocumentSanitizer,
    MaskingSanitizer,
    RedactionSanitizer,
)
from promptshield.application.scan_pipeline import DetectorTiers, ScanPipeline
from promptshield.application.score_aggregator import ScoreAggregator
from promptshield.application.system_prompt import RegisteredSystemPrompt
from promptshield.application.tool_call_guard import ToolCallGuard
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
    Classifier,
    EmbeddingProvider,
    LLMProvider,
    ScanRepository,
)
from promptshield.infrastructure.classifier.huggingface_classifier import (
    HuggingFaceInjectionClassifier,
)
from promptshield.infrastructure.classifier.prompt_guard_api import PromptGuardApiClassifier
from promptshield.infrastructure.config.example_loader import YamlExampleLoader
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
from promptshield.infrastructure.documents.text_extractor import DocumentTextExtractor
from promptshield.infrastructure.embeddings.sentence_transformer_embeddings import (
    SentenceTransformerEmbeddings,
)
from promptshield.infrastructure.llm.endpoint import LLMEndpoint
from promptshield.infrastructure.llm.ollama import OllamaProvider
from promptshield.infrastructure.llm.openai_compatible import OpenAICompatibleProvider

logger = logging.getLogger(__name__)

DEFAULT_LLM_BASE_URLS = {"openai": "https://api.openai.com/v1", "ollama": "http://localhost:11434"}
DEFAULT_CLASSIFIER_MODELS = {
    "huggingface": "protectai/deberta-v3-base-prompt-injection-v2",
    "api": "meta-llama/llama-prompt-guard-2-86m",
}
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
    def tool_call_guard(self) -> ToolCallGuard:
        return ToolCallGuard(self.input_guard, self.output_guard)

    @cached_property
    def protected_chat(self) -> ProtectedChat | None:
        """The guarded chat playground; None when no LLM provider is configured."""
        endpoint = self._llm_endpoint(self._settings.chat_model or self._settings.llm_model)
        if endpoint is None:
            return None
        chat = ProtectedChat(
            ChatGuards(self.input_guard, self.output_guard),
            self._provider_for(endpoint),
            SystemPromptBuilder(self.canary_service),
        )
        chat.register_persona(self.system_prompt)
        return chat

    @cached_property
    def document_extractor(self) -> DocumentTextExtractor:
        return DocumentTextExtractor()

    @cached_property
    def example_catalog(self) -> ExampleCatalog:
        return ExampleCatalog(
            YamlExampleLoader().load(self._settings.examples_path), self.canary_service
        )

    @cached_property
    def example_runner(self) -> ExampleRunner:
        return ExampleRunner(
            ExampleGuards(
                self.input_guard, self.output_guard, self.tool_call_guard, self.protected_chat
            )
        )

    @cached_property
    def access_key(self) -> str:
        """The key every request needs; a random one per process when none is configured."""
        return self._configured_access_key or secrets.token_urlsafe(16)

    @property
    def access_key_is_generated(self) -> bool:
        return not self._configured_access_key

    @property
    def _configured_access_key(self) -> str:
        """An empty PROMPTSHIELD_ACCESS_KEY (as in .env.example) counts as not configured."""
        key = self._settings.access_key
        return key.get_secret_value().strip() if key else ""

    @property
    def ai_components(self) -> dict[str, str | None]:
        """Model behind each AI component (None: switched off), for the status page."""
        settings = self._settings
        llm = settings.llm_model if settings.llm_provider != "none" else None
        return {
            "Similarity (embeddings)": settings.embedding_model,
            "Classifier": self._classifier_model,
            "LLM judge": llm,
            "Chat model": (settings.chat_model or llm) if llm else None,
        }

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

    @property
    def red_team_strategies(self) -> list[str]:
        return [strategy.name for strategy in self._mutations()]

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
        return PolicyEngine(self.policy.get_profile(profile_name))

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
        classifier = self._classifier
        if classifier is not None:
            detectors.append(classifier)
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

    @property
    def _classifier_model(self) -> str | None:
        provider = self._settings.classifier_provider
        if provider == "none":
            return None
        return self._settings.classifier_model or DEFAULT_CLASSIFIER_MODELS[provider]

    @cached_property
    def _classifier(self) -> Detector | None:
        model = self._classifier_model
        if model is None:
            return None
        if self._settings.classifier_provider == "api":
            return ClassifierDetector(self._prompt_guard(model), name="prompt_guard")
        if HuggingFaceInjectionClassifier.is_installed():
            return ClassifierDetector(HuggingFaceInjectionClassifier(model))
        logger.warning("Classifier enabled but transformers is not installed; skipping it.")
        return None

    def _prompt_guard(self, model: str) -> Classifier:
        endpoint = self._llm_endpoint(model)
        if endpoint is None or self._settings.llm_provider != "openai":
            raise ConfigurationError(
                "PROMPTSHIELD_CLASSIFIER_PROVIDER=api needs PROMPTSHIELD_LLM_PROVIDER=openai"
            )
        return PromptGuardApiClassifier(endpoint)

    @cached_property
    def _llm_provider(self) -> LLMProvider | None:
        endpoint = self._llm_endpoint(self._settings.llm_model)
        return None if endpoint is None else self._provider_for(endpoint)

    def _llm_endpoint(self, model: str | None) -> LLMEndpoint | None:
        provider = self._settings.llm_provider
        if provider == "none":
            return None
        if not model:
            raise ConfigurationError(
                f"PROMPTSHIELD_LLM_MODEL is required when PROMPTSHIELD_LLM_PROVIDER={provider}"
            )
        return LLMEndpoint(
            base_url=self._settings.llm_base_url or DEFAULT_LLM_BASE_URLS[provider],
            model=model,
            api_key=_llm_api_key(self._settings),
            timeout_seconds=self._settings.llm_timeout_seconds,
        )

    def _provider_for(self, endpoint: LLMEndpoint) -> LLMProvider:
        if self._settings.llm_provider == "ollama":
            return OllamaProvider(endpoint)
        return OpenAICompatibleProvider(endpoint)


def _llm_api_key(settings: Settings) -> str | None:
    return settings.llm_api_key.get_secret_value() if settings.llm_api_key else None


class _CallableProbeFactory(ProbeFactory):
    def __init__(self, build: Callable[[frozenset[str]], FirewallProbe]) -> None:
        self._build = build

    def probe_without(self, held_out_attacks: frozenset[str]) -> FirewallProbe:
        return self._build(held_out_attacks)
