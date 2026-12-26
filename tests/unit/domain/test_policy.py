import pytest

from promptshield.domain.errors import PolicyConfigError, UnknownPolicyProfileError
from promptshield.domain.models import RiskScore, Tier, Verdict
from promptshield.domain.policy import (
    OutputRules,
    Policy,
    PolicyEngine,
    PolicyProfile,
    ScoreThresholds,
    TierThresholds,
)


class TestScoreThresholds:
    thresholds = ScoreThresholds(allow_below=0.35, block_above=0.75)

    def test_allows_score_below_allow_threshold(self) -> None:
        assert self.thresholds.verdict_for(RiskScore(0.34)) is Verdict.ALLOW

    def test_sanitizes_score_equal_to_allow_threshold(self) -> None:
        assert self.thresholds.verdict_for(RiskScore(0.35)) is Verdict.SANITIZE

    def test_sanitizes_score_equal_to_block_threshold(self) -> None:
        assert self.thresholds.verdict_for(RiskScore(0.75)) is Verdict.SANITIZE

    def test_blocks_score_above_block_threshold(self) -> None:
        assert self.thresholds.verdict_for(RiskScore(0.76)) is Verdict.BLOCK

    def test_rejects_allow_threshold_above_block_threshold(self) -> None:
        with pytest.raises(PolicyConfigError, match="must not exceed"):
            ScoreThresholds(allow_below=0.8, block_above=0.75)

    @pytest.mark.parametrize(("allow", "block"), [(-0.1, 0.5), (0.2, 1.5)])
    def test_rejects_thresholds_outside_unit_interval(self, allow: float, block: float) -> None:
        with pytest.raises(PolicyConfigError, match=r"within \[0.0, 1.0\]"):
            ScoreThresholds(allow_below=allow, block_above=block)


class TestOutputRules:
    rules = OutputRules(block_on=frozenset({"canary_leak"}), sanitize_on=frozenset({"pii"}))

    def test_blocks_when_a_blocking_detector_matched(self) -> None:
        assert self.rules.verdict_for(["pii", "canary_leak"]) is Verdict.BLOCK

    def test_sanitizes_when_only_a_sanitizing_detector_matched(self) -> None:
        assert self.rules.verdict_for(["pii"]) is Verdict.SANITIZE

    def test_allows_when_no_listed_detector_matched(self) -> None:
        assert self.rules.verdict_for(["prompt_leak"]) is Verdict.ALLOW

    def test_empty_rules_allow_everything(self) -> None:
        assert OutputRules().verdict_for(["canary_leak"]) is Verdict.ALLOW

    def test_rejects_detector_listed_in_both_lists(self) -> None:
        with pytest.raises(PolicyConfigError, match="both block_on and sanitize_on"):
            OutputRules(block_on=frozenset({"pii"}), sanitize_on=frozenset({"pii"}))


class TestTierThresholds:
    tiers = TierThresholds(low=0.15, high=0.85)

    @pytest.mark.parametrize("tier", list(Tier))
    def test_clearly_malicious_score_is_decisive_after_any_tier(self, tier: Tier) -> None:
        assert self.tiers.is_decisive_after(tier, RiskScore(0.9))

    def test_clearly_safe_score_is_not_decisive_after_rule_tier(self) -> None:
        assert not self.tiers.is_decisive_after(Tier.FAST, RiskScore(0.1))

    @pytest.mark.parametrize("tier", [Tier.STANDARD, Tier.EXPENSIVE])
    def test_clearly_safe_score_is_decisive_from_standard_tier_on(self, tier: Tier) -> None:
        assert self.tiers.is_decisive_after(tier, RiskScore(0.1))

    @pytest.mark.parametrize("value", [0.15, 0.5, 0.85])
    def test_score_inside_band_is_not_decisive(self, value: float) -> None:
        assert not self.tiers.is_decisive_after(Tier.EXPENSIVE, RiskScore(value))

    def test_rejects_low_threshold_above_high_threshold(self) -> None:
        with pytest.raises(PolicyConfigError, match="low_threshold"):
            TierThresholds(low=0.9, high=0.1)


class TestPolicy:
    default_profile = PolicyProfile(
        name="default", input_thresholds=ScoreThresholds(allow_below=0.35, block_above=0.75)
    )
    tiers = TierThresholds(low=0.15, high=0.85)

    def test_returns_requested_profile(self) -> None:
        policy = Policy({"default": self.default_profile}, self.tiers)

        assert policy.get_profile("default") is self.default_profile

    def test_raises_specific_error_for_unknown_profile(self) -> None:
        policy = Policy({"default": self.default_profile}, self.tiers)

        with pytest.raises(UnknownPolicyProfileError, match=r"'strict'.*default"):
            policy.get_profile("strict")

    def test_rejects_policy_without_profiles(self) -> None:
        with pytest.raises(PolicyConfigError, match="at least one profile"):
            Policy({}, self.tiers)

    def test_profile_without_output_rules_defaults_to_empty_rules(self) -> None:
        assert self.default_profile.output_rules == OutputRules()


class TestPolicyEngine:
    engine = PolicyEngine(PolicyProfile(name="strict", input_thresholds=ScoreThresholds(0.2, 0.5)))

    def test_exposes_profile_name(self) -> None:
        assert self.engine.profile_name == "strict"

    def test_blocks_input_when_score_exceeds_block_threshold(self) -> None:
        assert self.engine.decide_input(RiskScore(0.6)) is Verdict.BLOCK

    def test_allows_input_when_score_is_below_allow_threshold(self) -> None:
        assert self.engine.decide_input(RiskScore(0.1)) is Verdict.ALLOW


class TestPolicyEngineOutput:
    rules = OutputRules(block_on=frozenset({"canary_leak"}), sanitize_on=frozenset({"pii"}))
    engine = PolicyEngine(PolicyProfile("default", ScoreThresholds(0.35, 0.75), rules))

    def test_decides_output_from_matched_detector_names(self) -> None:
        assert self.engine.decide_output(["pii"]) is Verdict.SANITIZE

    def test_knows_which_detectors_output_is_sanitized_on(self) -> None:
        assert self.engine.sanitizes_output_of("pii")
        assert not self.engine.sanitizes_output_of("canary_leak")
