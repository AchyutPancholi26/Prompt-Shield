"""Test doubles shared by unit tests. No I/O, no network, fully deterministic."""

from collections.abc import Iterable, Mapping, Sequence
from datetime import UTC, datetime

from promptshield.domain.benchmark import (
    BenchmarkDetail,
    BenchmarkRun,
    BenchmarkSummary,
    BenignSample,
)
from promptshield.domain.detectors import Detector
from promptshield.domain.errors import DetectorError, ProviderUnavailableError
from promptshield.domain.models import (
    AttackSample,
    CanaryToken,
    ChatPrompt,
    DetectorFinding,
    Embedding,
    KnownAttack,
    RiskScore,
    ScanContent,
    ScanQuery,
    ScanRecord,
    ScanResult,
    Span,
    StoredAttackSample,
    Tier,
    Verdict,
)
from promptshield.domain.ports import (
    AttackSampleRepository,
    BenchmarkRepository,
    BenignSampleRepository,
    CanaryRepository,
    EmbeddingProvider,
    LLMProvider,
    MessageRepository,
    ScanRepository,
)


class StubDetector(Detector):
    """Always reports the same score; records how often it was called."""

    def __init__(self, name: str, tier: Tier, score: float) -> None:
        self._name = name
        self._tier = tier
        self._score = RiskScore(score)
        self.calls = 0

    @property
    def name(self) -> str:
        return self._name

    @property
    def tier(self) -> Tier:
        return self._tier

    def detect(self, content: ScanContent) -> DetectorFinding:
        self.calls += 1
        return DetectorFinding(self._name, self._score, f"stub score {self._score.value}")


class SpanDetector(Detector):
    """Reports a fixed score and flags every occurrence of a keyword."""

    def __init__(self, keyword: str, score: float) -> None:
        self._keyword = keyword
        self._score = RiskScore(score)

    @property
    def name(self) -> str:
        return "keyword"

    @property
    def tier(self) -> Tier:
        return Tier.FAST

    def detect(self, content: ScanContent) -> DetectorFinding:
        start = content.original.find(self._keyword)
        if start < 0:
            return DetectorFinding.clean(self.name)
        span = Span(start, start + len(self._keyword))
        return DetectorFinding(self.name, self._score, "keyword found", spans=(span,))


class FailingDetector(Detector):
    """Always raises ``DetectorError``, simulating a broken dependency."""

    def __init__(self, tier: Tier = Tier.FAST) -> None:
        self._tier = tier

    @property
    def name(self) -> str:
        return "failing"

    @property
    def tier(self) -> Tier:
        return self._tier

    def detect(self, content: ScanContent) -> DetectorFinding:
        raise DetectorError(self.name, "model not available")


class InMemoryScanRepository(ScanRepository):
    """Keeps added results in a list; ``recent`` is not needed by unit tests."""

    def __init__(self) -> None:
        self.results: list[ScanResult] = []

    def add(self, result: ScanResult) -> int:
        self.results.append(result)
        return len(self.results)

    def recent(self, query: ScanQuery) -> list[ScanRecord]:
        raise NotImplementedError

    def get(self, scan_id: int) -> ScanRecord:
        return _record_of(self.results[scan_id - 1], scan_id)

    def verdict_counts(self) -> dict[Verdict, int]:
        return {verdict: sum(r.verdict is verdict for r in self.results) for verdict in Verdict}


class InMemoryMessageRepository(MessageRepository):
    def __init__(self) -> None:
        self._messages: dict[str, list[str]] = {}

    def add_user_message(self, session_id: str, content: str) -> None:
        self._messages.setdefault(session_id, []).append(content)

    def recent_user_messages(self, session_id: str, limit: int) -> list[str]:
        return self._messages.get(session_id, [])[-limit:]


class FakeLLMProvider(LLMProvider):
    """Replies with scripted texts in order (repeating the last); records every prompt.

    With no replies it behaves like an unreachable provider.
    """

    def __init__(self, replies: Sequence[str] = ()) -> None:
        self._replies = list(replies)
        self.prompts: list[ChatPrompt] = []

    def complete(self, prompt: ChatPrompt) -> str:
        self.prompts.append(prompt)
        if not self._replies:
            raise ProviderUnavailableError("fake LLM is offline")
        return self._replies.pop(0) if len(self._replies) > 1 else self._replies[0]


class FakeEmbeddingProvider(EmbeddingProvider):
    """Looks embeddings up in a fixed table; unknown texts embed to ``default``."""

    def __init__(self, table: dict[str, Embedding], default: Embedding = (0.0, 0.0, 1.0)) -> None:
        self._table = table
        self._default = default
        self.calls = 0

    def embed(self, texts: Sequence[str]) -> list[Embedding]:
        self.calls += 1
        return [self._table.get(text, self._default) for text in texts]


class OfflineEmbeddingProvider(EmbeddingProvider):
    """Simulates a model that cannot be loaded."""

    def embed(self, texts: Sequence[str]) -> list[Embedding]:
        raise ProviderUnavailableError("embedding model not installed")


def _record_of(result: ScanResult, scan_id: int) -> ScanRecord:
    return ScanRecord(
        scan_id=scan_id,
        created_at=datetime(2026, 1, 1, tzinfo=UTC),
        session_id=result.request.session_id,
        direction=result.request.direction,
        original_text=result.request.text,
        normalized_text=result.normalized_text,
        score=result.score,
        verdict=result.verdict,
        policy_profile=result.policy_profile,
        tiers_run=result.tiers_run,
        total_latency_ms=result.total_latency_ms,
        findings=result.findings,
    )


class InMemoryAttackSamples(AttackSampleRepository):
    """Keeps attack samples (with source and category) and their embeddings in memory."""

    def __init__(self, *samples: AttackSample) -> None:
        self.stored: list[AttackSample] = list(samples)
        self.embeddings: dict[str, Embedding] = {}

    def add_new(self, samples: Iterable[AttackSample]) -> int:
        known = {sample.text for sample in self.stored}
        added = 0
        for sample in samples:
            if sample.text not in known:
                self.stored.append(sample)
                known.add(sample.text)
                added += 1
        return added

    def texts_without_embedding(self) -> list[str]:
        return [sample.text for sample in self.stored if sample.text not in self.embeddings]

    def store_embeddings(self, embeddings: Mapping[str, Embedding]) -> None:
        self.embeddings.update(embeddings)

    def known_attacks(self) -> list[KnownAttack]:
        return [KnownAttack(text, embedding) for text, embedding in self.embeddings.items()]

    def samples(self) -> list[AttackSample]:
        return list(self.stored)

    def entries(self) -> list[StoredAttackSample]:
        raise NotImplementedError

    def delete(self, sample_id: int) -> None:
        raise NotImplementedError


class InMemoryBenign(BenignSampleRepository):
    def __init__(self, texts: Iterable[str] = ()) -> None:
        self._samples = [BenignSample(text, "general") for text in texts]

    def add_new(self, samples: Iterable[BenignSample]) -> int:
        raise NotImplementedError

    def samples(self) -> list[BenignSample]:
        return list(self._samples)


class InMemoryBenchmarkRuns(BenchmarkRepository):
    def __init__(self) -> None:
        self.runs: list[BenchmarkRun] = []

    def add(self, run: BenchmarkRun) -> int:
        self.runs.append(run)
        return len(self.runs)

    def recent(self, limit: int) -> list[BenchmarkSummary]:
        raise NotImplementedError

    def get(self, run_id: int) -> BenchmarkDetail:
        raise NotImplementedError


class InMemoryCanaryRepository(CanaryRepository):
    def __init__(self) -> None:
        self.tokens: dict[str, CanaryToken] = {}
        self.known_queries = 0

    def add(self, session_id: str, token: CanaryToken) -> None:
        self.tokens[session_id] = token

    def token_for(self, session_id: str) -> CanaryToken | None:
        return self.tokens.get(session_id)

    def known(self, candidates: Iterable[str]) -> set[str]:
        self.known_queries += 1
        issued = {token.value for token in self.tokens.values()}
        return set(candidates) & issued
