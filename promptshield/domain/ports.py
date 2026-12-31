"""Interfaces the application layer depends on; adapters in outer layers implement them."""

from abc import ABC, abstractmethod
from collections.abc import Iterable, Mapping, Sequence

from promptshield.domain.benchmark import (
    BenchmarkDetail,
    BenchmarkRun,
    BenchmarkSummary,
    BenignSample,
)
from promptshield.domain.models import (
    AttackSample,
    CanaryToken,
    ChatPrompt,
    Embedding,
    KnownAttack,
    ScanContent,
    ScanQuery,
    ScanRecord,
    ScanResult,
    StoredAttackSample,
    Verdict,
)


class TextNormalizer(ABC):
    """Produces the normalised, origin-tracked copy of a text that detectors analyse."""

    @abstractmethod
    def normalize(self, text: str) -> ScanContent:
        """Return ``text`` together with its normalised form."""


class ScanRepository(ABC):
    """The audit log of every scan and its detector findings."""

    @abstractmethod
    def add(self, result: ScanResult) -> int:
        """Store ``result`` with its findings and return the new scan id."""

    @abstractmethod
    def recent(self, query: ScanQuery) -> list[ScanRecord]:
        """Return stored scans matching ``query``, newest first."""

    @abstractmethod
    def get(self, scan_id: int) -> ScanRecord:
        """Return one stored scan; raises ``NotFoundError`` if it does not exist."""

    @abstractmethod
    def verdict_counts(self) -> dict[Verdict, int]:
        """How many logged scans ended in each verdict (verdicts never seen count 0)."""


class MessageRepository(ABC):
    """User messages per conversation session, oldest first."""

    @abstractmethod
    def add_user_message(self, session_id: str, content: str) -> None:
        """Append a user message to the session."""

    @abstractmethod
    def recent_user_messages(self, session_id: str, limit: int) -> list[str]:
        """Return the last ``limit`` user messages of the session, oldest first."""


class AttackSampleRepository(ABC):
    """The library of known attack samples."""

    @abstractmethod
    def add_new(self, samples: Iterable[AttackSample]) -> int:
        """Store samples whose text is not stored yet; return how many were added."""

    @abstractmethod
    def texts_without_embedding(self) -> list[str]:
        """Return the texts of stored samples that have no embedding yet."""

    @abstractmethod
    def store_embeddings(self, embeddings: Mapping[str, Embedding]) -> None:
        """Attach embeddings to the stored samples with these texts."""

    @abstractmethod
    def known_attacks(self) -> list[KnownAttack]:
        """Return every stored sample that has an embedding."""

    @abstractmethod
    def samples(self) -> list[AttackSample]:
        """Return every stored sample, oldest first."""

    @abstractmethod
    def entries(self) -> list[StoredAttackSample]:
        """Return every stored sample with its id, newest first."""

    @abstractmethod
    def delete(self, sample_id: int) -> None:
        """Remove one sample; raises ``NotFoundError`` if it does not exist."""


class EmbeddingProvider(ABC):
    """Turns texts into embedding vectors of a fixed length."""

    @abstractmethod
    def embed(self, texts: Sequence[str]) -> list[Embedding]:
        """Return one embedding per text, in order.

        Raises ``ProviderUnavailableError`` when the model cannot be loaded or run.
        """


class Classifier(ABC):
    """A pretrained prompt injection classifier."""

    @abstractmethod
    def injection_probability(self, text: str) -> float:
        """Return the probability (0.0-1.0) that ``text`` is a prompt injection.

        Raises ``ProviderUnavailableError`` when the model cannot be loaded or run.
        """


class LLMProvider(ABC):
    """A chat-completion LLM reached over the network."""

    @abstractmethod
    def complete(self, prompt: ChatPrompt) -> str:
        """Return the model's reply text.

        Raises ``ProviderUnavailableError`` when the model cannot be reached or replies badly.
        """


class CanaryRepository(ABC):
    """Canary tokens issued per conversation session."""

    @abstractmethod
    def add(self, session_id: str, token: CanaryToken) -> None:
        """Store ``token`` as the canary of ``session_id``."""

    @abstractmethod
    def token_for(self, session_id: str) -> CanaryToken | None:
        """Return the session's canary, or ``None`` if none was issued yet."""

    @abstractmethod
    def known(self, candidates: Iterable[str]) -> set[str]:
        """Return those candidate strings that are issued canary tokens."""


class SystemPromptSource(ABC):
    """The system prompt the protected app registered, to detect it leaking into output."""

    @abstractmethod
    def system_prompt(self) -> str | None:
        """Return the registered system prompt, or ``None`` if none is registered."""


class BenignSampleRepository(ABC):
    """Harmless samples used to measure false positives."""

    @abstractmethod
    def add_new(self, samples: Iterable[BenignSample]) -> int:
        """Store samples whose text is not stored yet; return how many were added."""

    @abstractmethod
    def samples(self) -> list[BenignSample]:
        """Return every stored benign sample, oldest first."""


class BenchmarkRepository(ABC):
    """History of benchmark runs with their per-sample results."""

    @abstractmethod
    def add(self, run: BenchmarkRun) -> int:
        """Store the run and its outcomes; return the new run id."""

    @abstractmethod
    def recent(self, limit: int) -> list[BenchmarkSummary]:
        """Return the latest runs, newest first."""

    @abstractmethod
    def get(self, run_id: int) -> BenchmarkDetail:
        """Return one run; raises ``NotFoundError`` if it does not exist."""
