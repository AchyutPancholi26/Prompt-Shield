"""Policy value objects: the rules that turn scores and findings into verdicts."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import NamedTuple

from promptshield.domain.errors import PolicyConfigError, UnknownPolicyProfileError
from promptshield.domain.models import RiskScore, Tier, Verdict

SAFE_STOP_MINIMUM_TIER = Tier.STANDARD


@dataclass(frozen=True)
class ScoreThresholds:
    """Maps a risk score to a verdict.

    score < allow_below           -> ALLOW
    score > block_above           -> BLOCK
    otherwise (boundaries included) -> SANITIZE
    """

    allow_below: float
    block_above: float

    def __post_init__(self) -> None:
        _validate_bounds(
            lower=_Bound("allow_below", self.allow_below),
            upper=_Bound("block_above", self.block_above),
        )

    def verdict_for(self, score: RiskScore) -> Verdict:
        if score.is_below(self.allow_below):
            return Verdict.ALLOW
        if score.is_above(self.block_above):
            return Verdict.BLOCK
        return Verdict.SANITIZE


@dataclass(frozen=True)
class OutputRules:
    """Maps the names of detectors that matched on a model response to a verdict."""

    block_on: frozenset[str] = field(default_factory=frozenset)
    sanitize_on: frozenset[str] = field(default_factory=frozenset)

    def __post_init__(self) -> None:
        conflicting = self.block_on & self.sanitize_on
        if conflicting:
            raise PolicyConfigError(
                f"detectors listed in both block_on and sanitize_on: {sorted(conflicting)}"
            )

    def verdict_for(self, matched_detectors: Iterable[str]) -> Verdict:
        matched = frozenset(matched_detectors)
        if matched & self.block_on:
            return Verdict.BLOCK
        if matched & self.sanitize_on:
            return Verdict.SANITIZE
        return Verdict.ALLOW


@dataclass(frozen=True)
class TierThresholds:
    """Decides when a score is decisive enough to skip the more expensive tiers.

    A score above ``high`` is decisive after any tier. A score below ``low`` is
    decisive only once a tier of at least ``SAFE_STOP_MINIMUM_TIER`` has run:
    the rule-based tier 1 cannot vouch for safety, because paraphrased attacks
    match no rule and only the semantic tier-2 detectors would catch them.
    """

    low: float
    high: float

    def __post_init__(self) -> None:
        _validate_bounds(
            lower=_Bound("low_threshold", self.low),
            upper=_Bound("high_threshold", self.high),
        )

    def is_decisive_after(self, tier: Tier, score: RiskScore) -> bool:
        if score.is_above(self.high):
            return True
        return tier >= SAFE_STOP_MINIMUM_TIER and score.is_below(self.low)


@dataclass(frozen=True)
class PolicyProfile:
    """A named set of rules, e.g. ``default`` for chat input or ``documents`` for RAG content."""

    name: str
    input_thresholds: ScoreThresholds
    output_rules: OutputRules = field(default_factory=OutputRules)


class Policy:
    """The complete active policy: every profile plus the tiering thresholds."""

    def __init__(self, profiles: Mapping[str, PolicyProfile], tiers: TierThresholds) -> None:
        if not profiles:
            raise PolicyConfigError("a policy must define at least one profile")
        self._profiles = dict(profiles)
        self._tiers = tiers

    @property
    def tiers(self) -> TierThresholds:
        return self._tiers

    @property
    def profile_names(self) -> list[str]:
        return sorted(self._profiles)

    def get_profile(self, name: str) -> PolicyProfile:
        if name not in self._profiles:
            raise UnknownPolicyProfileError(name, self.profile_names)
        return self._profiles[name]


class PolicyEngine:
    """Applies one policy profile to scan outcomes to reach a verdict."""

    def __init__(self, profile: PolicyProfile) -> None:
        self._profile = profile

    @property
    def profile_name(self) -> str:
        return self._profile.name

    def decide_input(self, score: RiskScore) -> Verdict:
        return self._profile.input_thresholds.verdict_for(score)

    def decide_output(self, matched_detectors: Iterable[str]) -> Verdict:
        return self._profile.output_rules.verdict_for(matched_detectors)

    def sanitizes_output_of(self, detector_name: str) -> bool:
        return detector_name in self._profile.output_rules.sanitize_on


class _Bound(NamedTuple):
    name: str
    value: float


def _validate_bounds(lower: _Bound, upper: _Bound) -> None:
    _require_unit_interval(lower)
    _require_unit_interval(upper)
    if lower.value > upper.value:
        raise PolicyConfigError(
            f"{lower.name} ({lower.value}) must not exceed {upper.name} ({upper.value})"
        )


def _require_unit_interval(bound: _Bound) -> None:
    if not 0.0 <= bound.value <= 1.0:
        raise PolicyConfigError(f"{bound.name} must be within [0.0, 1.0], got {bound.value}")
