"""Loads the YAML policy file and turns it into domain ``Policy`` objects.

Responsibilities are split deliberately: the Pydantic schema checks the *shape*
of the file (keys, types), while the domain constructors check the *meaning*
(ranges, ordering). Every failure surfaces as a ``PolicyConfigError`` that
names the file and the offending field.
"""

from __future__ import annotations

from pathlib import Path

from pydantic import Field

from promptshield.domain.errors import PolicyConfigError
from promptshield.domain.policy import (
    OutputRules,
    Policy,
    PolicyProfile,
    ScoreThresholds,
    TierThresholds,
)
from promptshield.infrastructure.config.yaml_config import (
    StrictSchema,
    field_context,
    load_yaml_model,
)


class _InputThresholdsSchema(StrictSchema):
    allow_below: float
    block_above: float


class _OutputRulesSchema(StrictSchema):
    block_on: list[str] = Field(default_factory=list)
    sanitize_on: list[str] = Field(default_factory=list)


class _ProfileSchema(StrictSchema):
    input: _InputThresholdsSchema
    output: _OutputRulesSchema = Field(default_factory=_OutputRulesSchema)


class _TiersSchema(StrictSchema):
    low_threshold: float
    high_threshold: float


class _PolicySchema(StrictSchema):
    profiles: dict[str, _ProfileSchema]
    tiers: _TiersSchema


class YamlPolicyLoader:
    """Reads a policy YAML file and returns a validated domain ``Policy``."""

    def load(self, path: Path) -> Policy:
        try:
            return _to_policy(load_yaml_model(path, _PolicySchema, PolicyConfigError))
        except PolicyConfigError as error:
            raise PolicyConfigError(f"Invalid policy file '{path}': {error}") from error


def _to_policy(schema: _PolicySchema) -> Policy:
    profiles = {
        name: _to_profile(name, profile_schema) for name, profile_schema in schema.profiles.items()
    }
    with field_context("tiers", PolicyConfigError):
        tiers = TierThresholds(low=schema.tiers.low_threshold, high=schema.tiers.high_threshold)
    return Policy(profiles=profiles, tiers=tiers)


def _to_profile(name: str, schema: _ProfileSchema) -> PolicyProfile:
    with field_context(f"profiles.{name}.input", PolicyConfigError):
        thresholds = ScoreThresholds(
            allow_below=schema.input.allow_below, block_above=schema.input.block_above
        )
    with field_context(f"profiles.{name}.output", PolicyConfigError):
        output_rules = OutputRules(
            block_on=frozenset(schema.output.block_on),
            sanitize_on=frozenset(schema.output.sanitize_on),
        )
    return PolicyProfile(name=name, input_thresholds=thresholds, output_rules=output_rules)
