from collections.abc import Callable
from pathlib import Path

import pytest

from promptshield.domain.errors import PolicyConfigError
from promptshield.domain.models import RiskScore, Verdict
from promptshield.domain.policy import OutputRules, TierThresholds
from promptshield.infrastructure.config.policy_loader import YamlPolicyLoader

PolicyWriter = Callable[[str], Path]
PROJECT_ROOT = Path(__file__).parents[4]

VALID_POLICY = """
profiles:
  default:
    input:  { allow_below: 0.35, block_above: 0.75 }
    output: { block_on: [canary_leak], sanitize_on: [pii] }
  documents:
    input:  { allow_below: 0.25, block_above: 0.6 }
tiers:
  low_threshold: 0.15
  high_threshold: 0.85
"""


@pytest.fixture
def write_policy(tmp_path: Path) -> PolicyWriter:
    def _write(content: str) -> Path:
        path = tmp_path / "policy.yaml"
        path.write_text(content, encoding="utf-8")
        return path

    return _write


def _load(path: Path) -> None:
    YamlPolicyLoader().load(path)


def test_loads_shipped_default_policy() -> None:
    policy = YamlPolicyLoader().load(PROJECT_ROOT / "policies" / "default.yaml")

    assert policy.profile_names == ["default", "documents"]


def test_maps_input_thresholds_to_domain(write_policy: PolicyWriter) -> None:
    policy = YamlPolicyLoader().load(write_policy(VALID_POLICY))

    assert policy.get_profile("documents").input_thresholds.verdict_for(RiskScore(0.61)) is (
        Verdict.BLOCK
    )


def test_maps_output_rules_to_domain(write_policy: PolicyWriter) -> None:
    policy = YamlPolicyLoader().load(write_policy(VALID_POLICY))

    assert policy.get_profile("default").output_rules == OutputRules(
        block_on=frozenset({"canary_leak"}), sanitize_on=frozenset({"pii"})
    )


def test_missing_output_section_defaults_to_empty_rules(write_policy: PolicyWriter) -> None:
    policy = YamlPolicyLoader().load(write_policy(VALID_POLICY))

    assert policy.get_profile("documents").output_rules == OutputRules()


def test_maps_tier_thresholds_to_domain(write_policy: PolicyWriter) -> None:
    policy = YamlPolicyLoader().load(write_policy(VALID_POLICY))

    assert policy.tiers == TierThresholds(low=0.15, high=0.85)


def test_reports_missing_file(tmp_path: Path) -> None:
    with pytest.raises(PolicyConfigError, match="cannot read file"):
        _load(tmp_path / "absent.yaml")


def test_reports_malformed_yaml(write_policy: PolicyWriter) -> None:
    with pytest.raises(PolicyConfigError, match="malformed YAML"):
        _load(write_policy("profiles: [unclosed"))


def test_reports_missing_profiles_section(write_policy: PolicyWriter) -> None:
    with pytest.raises(PolicyConfigError, match="profiles: Field required"):
        _load(write_policy("tiers: { low_threshold: 0.1, high_threshold: 0.9 }"))


def test_reports_empty_file(write_policy: PolicyWriter) -> None:
    with pytest.raises(PolicyConfigError, match="<root>"):
        _load(write_policy(""))


def test_reports_wrong_type_with_field_path(write_policy: PolicyWriter) -> None:
    content = VALID_POLICY.replace("allow_below: 0.35", "allow_below: low")

    with pytest.raises(PolicyConfigError, match=r"profiles\.default\.input\.allow_below"):
        _load(write_policy(content))


def test_reports_unknown_key(write_policy: PolicyWriter) -> None:
    content = VALID_POLICY.replace("block_above: 0.75", "block_above: 0.75, block_abve: 0.9")

    with pytest.raises(PolicyConfigError, match="block_abve"):
        _load(write_policy(content))


def test_reports_threshold_out_of_range(write_policy: PolicyWriter) -> None:
    content = VALID_POLICY.replace("block_above: 0.6", "block_above: 1.6")

    with pytest.raises(PolicyConfigError, match=r"profiles\.documents\.input: block_above"):
        _load(write_policy(content))


def test_reports_allow_threshold_above_block_threshold(write_policy: PolicyWriter) -> None:
    content = VALID_POLICY.replace("allow_below: 0.35", "allow_below: 0.8")

    with pytest.raises(PolicyConfigError, match=r"profiles\.default\.input: allow_below \(0.8\)"):
        _load(write_policy(content))


def test_reports_low_tier_threshold_above_high(write_policy: PolicyWriter) -> None:
    content = VALID_POLICY.replace("low_threshold: 0.15", "low_threshold: 0.95")

    with pytest.raises(PolicyConfigError, match="tiers: low_threshold"):
        _load(write_policy(content))


def test_reports_conflicting_output_rules(write_policy: PolicyWriter) -> None:
    content = VALID_POLICY.replace("sanitize_on: [pii]", "sanitize_on: [canary_leak]")

    with pytest.raises(PolicyConfigError, match=r"profiles\.default\.output"):
        _load(write_policy(content))


def test_error_message_names_the_file(write_policy: PolicyWriter) -> None:
    path = write_policy("profiles: {}\ntiers: { low_threshold: 0.1, high_threshold: 0.9 }")

    with pytest.raises(PolicyConfigError, match=r"policy\.yaml"):
        _load(path)
