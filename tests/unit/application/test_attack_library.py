from collections.abc import Iterable, Mapping

from promptshield.application.attack_library import AttackLibrary, ImportReport
from promptshield.domain.models import (
    AttackSample,
    Embedding,
    KnownAttack,
    SampleSource,
    StoredAttackSample,
)
from promptshield.domain.ports import AttackSampleRepository
from tests.fakes import FakeEmbeddingProvider, OfflineEmbeddingProvider


class InMemoryAttackSamples(AttackSampleRepository):
    def __init__(self) -> None:
        self.embeddings: dict[str, Embedding | None] = {}

    def add_new(self, samples: Iterable[AttackSample]) -> int:
        new = {s.text for s in samples} - self.embeddings.keys()
        self.embeddings.update(dict.fromkeys(new))
        return len(new)

    def texts_without_embedding(self) -> list[str]:
        return [text for text, embedding in self.embeddings.items() if embedding is None]

    def store_embeddings(self, embeddings: Mapping[str, Embedding]) -> None:
        self.embeddings.update(embeddings)

    def known_attacks(self) -> list[KnownAttack]:
        return [KnownAttack(t, e) for t, e in self.embeddings.items() if e is not None]

    def samples(self) -> list[AttackSample]:
        return [AttackSample(text, "override", SampleSource.SEED) for text in self.embeddings]

    def entries(self) -> list[StoredAttackSample]:
        raise NotImplementedError

    def delete(self, sample_id: int) -> None:
        raise NotImplementedError


def _samples(*texts: str) -> list[AttackSample]:
    return [AttackSample(text, "override", SampleSource.SEED) for text in texts]


def test_stores_and_embeds_new_samples() -> None:
    repository = InMemoryAttackSamples()
    library = AttackLibrary(repository, FakeEmbeddingProvider({"a": (1.0, 0.0)}))

    report = library.import_samples(_samples("a", "b"))

    assert report == ImportReport(added=2, already_present=0, embedded=2, embeddings_pending=0)
    assert repository.embeddings["a"] == (1.0, 0.0)


def test_embeds_samples_stored_earlier_without_embedding() -> None:
    repository = InMemoryAttackSamples()
    AttackLibrary(repository, OfflineEmbeddingProvider()).import_samples(_samples("a"))

    report = AttackLibrary(repository, FakeEmbeddingProvider({})).import_samples(_samples("a"))

    assert report == ImportReport(added=0, already_present=1, embedded=1, embeddings_pending=0)


def test_stores_samples_even_when_embeddings_are_unavailable() -> None:
    repository = InMemoryAttackSamples()

    report = AttackLibrary(repository, OfflineEmbeddingProvider()).import_samples(_samples("a"))

    assert report == ImportReport(added=1, already_present=0, embedded=0, embeddings_pending=1)
    assert repository.texts_without_embedding() == ["a"]


def test_skips_the_model_when_nothing_needs_embedding() -> None:
    embedder = FakeEmbeddingProvider({})
    library = AttackLibrary(InMemoryAttackSamples(), embedder)
    library.import_samples(_samples("a"))

    library.import_samples(_samples("a"))

    assert embedder.calls == 1
