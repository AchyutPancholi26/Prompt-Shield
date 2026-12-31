"""Use case: measure how well the firewall separates attacks from benign samples."""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime

from promptshield.application.probe import FirewallProbe
from promptshield.domain.benchmark import (
    BenchmarkOutcome,
    BenchmarkRun,
    ConfusionMatrix,
    LabeledSample,
    SampleLabel,
)
from promptshield.domain.errors import InvalidValueError
from promptshield.domain.models import AttackSample, Embedding, KnownAttack, StoredAttackSample
from promptshield.domain.ports import (
    AttackSampleRepository,
    BenchmarkRepository,
    BenignSampleRepository,
)

FOLD_COUNT = 2


class ProbeFactory(ABC):
    """Builds the firewall under test with some attacks held out of its similarity library."""

    @abstractmethod
    def probe_without(self, held_out_attacks: frozenset[str]) -> FirewallProbe:
        """A probe whose attack library does not contain ``held_out_attacks``."""


class HeldOutAttackLibrary(AttackSampleRepository):
    """Read view of the attack library that hides the samples being evaluated."""

    def __init__(self, library: AttackSampleRepository, held_out: frozenset[str]) -> None:
        self._library = library
        self._held_out = held_out

    def known_attacks(self) -> list[KnownAttack]:
        return [a for a in self._library.known_attacks() if a.text not in self._held_out]

    def samples(self) -> list[AttackSample]:
        return [s for s in self._library.samples() if s.text not in self._held_out]

    def add_new(self, samples: Iterable[AttackSample]) -> int:
        raise NotImplementedError("HeldOutAttackLibrary is read-only")

    def texts_without_embedding(self) -> list[str]:
        raise NotImplementedError("HeldOutAttackLibrary is read-only")

    def store_embeddings(self, embeddings: Mapping[str, Embedding]) -> None:
        raise NotImplementedError("HeldOutAttackLibrary is read-only")

    def entries(self) -> list[StoredAttackSample]:
        raise NotImplementedError("HeldOutAttackLibrary only serves benchmark scans")

    def delete(self, sample_id: int) -> None:
        raise NotImplementedError("HeldOutAttackLibrary is read-only")


class BenchmarkDataset:
    """The labelled samples: all stored attacks (incl. red-team bypasses) and benign samples."""

    def __init__(self, attacks: AttackSampleRepository, benign: BenignSampleRepository) -> None:
        self._attacks = attacks
        self._benign = benign

    def attacks(self) -> list[LabeledSample]:
        return [
            LabeledSample(sample.text, SampleLabel.ATTACK, sample.category)
            for sample in self._attacks.samples()
        ]

    def benign(self) -> list[LabeledSample]:
        return [
            LabeledSample(sample.text, SampleLabel.BENIGN, sample.category)
            for sample in self._benign.samples()
        ]


@dataclass(frozen=True)
class SavedBenchmark:
    run_id: int
    run: BenchmarkRun


class Benchmark:
    """Runs the dataset through the firewall, computes metrics and stores the run.

    Attacks are evaluated in folds: each fold is scanned by a firewall whose
    similarity library excludes that fold, so an attack is never caught merely
    because the very same text is in the library (that would score 1.0).
    """

    def __init__(
        self, probes: ProbeFactory, dataset: BenchmarkDataset, runs: BenchmarkRepository
    ) -> None:
        self._probes = probes
        self._dataset = dataset
        self._runs = runs

    def run(self) -> SavedBenchmark:
        started_at = datetime.now(UTC)
        attacks, benign = self._dataset.attacks(), self._dataset.benign()
        if not attacks or not benign:
            raise InvalidValueError(
                "A benchmark needs attack and benign samples: import both datasets first"
            )
        outcomes = self._evaluate_attacks(attacks) + self._evaluate(benign, frozenset())
        run = _build_run(started_at, outcomes, self._probes.probe_without(frozenset()))
        return SavedBenchmark(self._runs.add(run), run)

    def _evaluate_attacks(self, attacks: list[LabeledSample]) -> list[BenchmarkOutcome]:
        outcomes: list[BenchmarkOutcome] = []
        for fold in range(FOLD_COUNT):
            evaluated = attacks[fold::FOLD_COUNT]
            outcomes += self._evaluate(evaluated, frozenset(s.text for s in evaluated))
        return outcomes

    def _evaluate(
        self, samples: Sequence[LabeledSample], held_out: frozenset[str]
    ) -> list[BenchmarkOutcome]:
        probe = self._probes.probe_without(held_out)
        return [_outcome(sample, probe) for sample in samples]


def _outcome(sample: LabeledSample, probe: FirewallProbe) -> BenchmarkOutcome:
    result = probe.probe(sample.text)
    return BenchmarkOutcome(
        sample=sample,
        verdict=result.verdict,
        score=result.score,
        latency_ms=result.latency_ms,
        flagging_detectors=result.flagging_detectors,
    )


def _build_run(
    started_at: datetime, outcomes: list[BenchmarkOutcome], probe: FirewallProbe
) -> BenchmarkRun:
    return BenchmarkRun(
        started_at=started_at,
        finished_at=datetime.now(UTC),
        config=_configuration(outcomes, probe),
        metrics=ConfusionMatrix.of_firewall(outcomes).metrics(),
        average_latency_ms=sum(o.latency_ms for o in outcomes) / len(outcomes),
        detector_metrics={
            name: ConfusionMatrix.of_detector(outcomes, name).metrics()
            for name in probe.detector_names
        },
        outcomes=tuple(outcomes),
    )


def _configuration(outcomes: list[BenchmarkOutcome], probe: FirewallProbe) -> dict[str, str]:
    attacks = sum(outcome.sample.label is SampleLabel.ATTACK for outcome in outcomes)
    return {
        "profile": probe.profile_name,
        "detectors": ", ".join(probe.detector_names),
        "attack_samples": str(attacks),
        "benign_samples": str(len(outcomes) - attacks),
        "attack_evaluation": f"{FOLD_COUNT}-fold hold-out of the similarity library",
    }
