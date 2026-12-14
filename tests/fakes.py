"""Test doubles shared by unit tests. No I/O, no network, fully deterministic."""

from collections.abc import Sequence
from datetime import UTC, datetime

from promptshield.domain.detectors import Detector
from promptshield.domain.errors import DetectorError, ProviderUnavailableError
from promptshield.domain.models import (
    ChatPrompt,
    DetectorFinding,
    Embedding,
    RiskScore,
    ScanContent,
    ScanQuery,
    ScanRecord,
    ScanResult,
    Span,
    Tier,
)
from promptshield.domain.ports import (
    EmbeddingProvider,
    LLMProvider,
    MessageRepository,
    ScanRepository,
    TextNormalizer,
)


class PassThroughNormalizer(TextNormalizer):
    """Leaves text unchanged, so tests can reason about exact positions."""

    def normalize(self, text: str) -> ScanContent:
        return ScanContent.unnormalized(text)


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
