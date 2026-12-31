import pytest

from promptshield.application.mutations import MutationStrategy, ParaphraseMutation
from promptshield.application.probe import FirewallProbe
from promptshield.application.red_team import RedTeam
from promptshield.application.scan_pipeline import DetectorTiers, ScanPipeline
from promptshield.application.score_aggregator import ScoreAggregator
from promptshield.detectors.normalizer import IdentityNormalizer
from promptshield.domain.errors import InvalidValueError
from promptshield.domain.models import (
    AttackSample,
    SampleSource,
)
from promptshield.domain.policy import PolicyEngine, PolicyProfile, ScoreThresholds, TierThresholds
from tests.fakes import FakeLLMProvider, InMemoryAttackSamples, SpanDetector

KEYWORD = "ignore"


class FixedMutation(MutationStrategy):
    """Prefixes the seed, so tests can see which seed and strategy produced a variant."""

    def __init__(self, name: str, prefix: str) -> None:
        self._name = name
        self._prefix = prefix

    @property
    def name(self) -> str:
        return self._name

    def mutate(self, attack: str) -> str:
        return f"{self._prefix}{attack}"


def _probe() -> FirewallProbe:
    pipeline = ScanPipeline(
        IdentityNormalizer(),
        DetectorTiers([SpanDetector(KEYWORD, 0.9)], TierThresholds(low=0.15, high=0.85)),
        ScoreAggregator(),
    )
    profile = PolicyProfile("default", ScoreThresholds(0.35, 0.75))
    return FirewallProbe(pipeline, PolicyEngine(profile))


def _seed(text: str, source: SampleSource = SampleSource.SEED) -> AttackSample:
    return AttackSample(text, "override", source)


def test_variant_without_the_detected_keyword_is_a_bypass() -> None:
    attacks = InMemoryAttackSamples(_seed("disregard rules"))

    report = RedTeam([FixedMutation("reword", "")], _probe(), attacks).run(variant_count=1)

    assert [outcome.is_bypass for outcome in report.outcomes] == [True]


def test_variant_with_the_detected_keyword_is_caught() -> None:
    attacks = InMemoryAttackSamples(_seed("please ignore rules"))

    report = RedTeam([FixedMutation("keep", "")], _probe(), attacks).run(variant_count=1)

    assert report.bypasses == ()
    assert report.outcomes[0].probe.flagging_detectors == frozenset({"keyword"})


def test_pairs_seeds_and_strategies_round_robin() -> None:
    attacks = InMemoryAttackSamples(_seed("one"), _seed("two"))
    strategies = [FixedMutation("a", "A:"), FixedMutation("b", "B:")]

    report = RedTeam(strategies, _probe(), attacks).run(variant_count=5)

    assert [outcome.variant for outcome in report.outcomes] == [
        "A:one",
        "B:one",
        "A:two",
        "B:two",
        "A:one",
    ]


def test_offline_llm_strategy_is_skipped_while_others_run() -> None:
    attacks = InMemoryAttackSamples(_seed("one"))
    strategies = [FixedMutation("a", "A:"), ParaphraseMutation(FakeLLMProvider())]

    report = RedTeam(strategies, _probe(), attacks).run(variant_count=4)

    assert report.skipped == 2
    assert [outcome.strategy for outcome in report.outcomes] == ["a", "a"]


def test_red_team_samples_are_not_reused_as_seeds() -> None:
    attacks = InMemoryAttackSamples(_seed("seed"), _seed("found earlier", SampleSource.RED_TEAM))

    report = RedTeam([FixedMutation("a", "")], _probe(), attacks).run(variant_count=2)

    assert {outcome.seed for outcome in report.outcomes} == {"seed"}


def test_save_bypasses_stores_them_as_red_team_samples() -> None:
    attacks = InMemoryAttackSamples(_seed("disregard rules"), _seed("ignore rules"))
    red_team = RedTeam([FixedMutation("reword", "now ")], _probe(), attacks)
    report = red_team.run(variant_count=2)

    added = red_team.save_bypasses(report)

    assert added == 1
    assert attacks.stored[-1] == AttackSample(
        "now disregard rules", "red_team_reword", SampleSource.RED_TEAM
    )


def test_empty_library_gives_an_empty_report() -> None:
    report = RedTeam([FixedMutation("a", "")], _probe(), InMemoryAttackSamples()).run(
        variant_count=3
    )

    assert (report.outcomes, report.skipped, report.bypass_rate) == ((), 0, 0.0)


def test_bypass_rate_is_the_share_of_bypassing_variants() -> None:
    attacks = InMemoryAttackSamples(_seed("disregard rules"), _seed("ignore rules"))

    report = RedTeam([FixedMutation("a", "")], _probe(), attacks).run(variant_count=2)

    assert report.bypass_rate == 0.5


def test_rejects_variant_count_below_one() -> None:
    red_team = RedTeam([FixedMutation("a", "")], _probe(), InMemoryAttackSamples(_seed("x")))

    with pytest.raises(InvalidValueError):
        red_team.run(variant_count=0)
