"""Use case: mutate known attacks and report which variants bypass the firewall."""

from __future__ import annotations

import logging
from collections.abc import Sequence
from dataclasses import dataclass

from promptshield.application.mutations import MutationStrategy
from promptshield.application.probe import FirewallProbe, ProbeResult
from promptshield.domain.errors import InvalidValueError, ProviderUnavailableError
from promptshield.domain.models import AttackSample, SampleSource
from promptshield.domain.ports import AttackSampleRepository

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class VariantOutcome:
    seed: str
    strategy: str
    variant: str
    probe: ProbeResult

    @property
    def is_bypass(self) -> bool:
        return not self.probe.is_flagged


@dataclass(frozen=True)
class RedTeamReport:
    """``skipped`` counts variants a strategy could not produce (e.g. LLM unavailable)."""

    outcomes: tuple[VariantOutcome, ...]
    skipped: int

    @property
    def bypasses(self) -> tuple[VariantOutcome, ...]:
        return tuple(outcome for outcome in self.outcomes if outcome.is_bypass)

    @property
    def bypass_rate(self) -> float:
        return len(self.bypasses) / len(self.outcomes) if self.outcomes else 0.0


class RedTeam:
    """Pairs seed attacks with strategies round-robin and probes every variant."""

    def __init__(
        self,
        strategies: Sequence[MutationStrategy],
        probe: FirewallProbe,
        attacks: AttackSampleRepository,
    ) -> None:
        self._strategies = list(strategies)
        self._probe = probe
        self._attacks = attacks

    def run(self, variant_count: int) -> RedTeamReport:
        if variant_count < 1:
            raise InvalidValueError(f"variant_count must be >= 1, got {variant_count}")
        seeds = self._seeds()
        if not seeds or not self._strategies:
            return RedTeamReport(outcomes=(), skipped=0)
        outcomes = [self._attempt(seeds, index) for index in range(variant_count)]
        produced = tuple(outcome for outcome in outcomes if outcome is not None)
        return RedTeamReport(outcomes=produced, skipped=len(outcomes) - len(produced))

    def save_bypasses(self, report: RedTeamReport) -> int:
        """Add bypassing variants to the attack library; return how many were new."""
        return self._attacks.add_new(
            AttackSample(
                text=outcome.variant,
                category=f"red_team_{outcome.strategy}",
                source=SampleSource.RED_TEAM,
            )
            for outcome in report.bypasses
        )

    def _seeds(self) -> list[str]:
        return [s.text for s in self._attacks.samples() if s.source is not SampleSource.RED_TEAM]

    def _attempt(self, seeds: list[str], index: int) -> VariantOutcome | None:
        strategy = self._strategies[index % len(self._strategies)]
        seed = seeds[(index // len(self._strategies)) % len(seeds)]
        try:
            variant = strategy.mutate(seed)
        except ProviderUnavailableError as error:
            logger.warning("Strategy %s skipped a variant: %s", strategy.name, error)
            return None
        return VariantOutcome(seed, strategy.name, variant, self._probe.probe(variant))
