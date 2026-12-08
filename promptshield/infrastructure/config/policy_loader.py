"""Loads the YAML policy file and turns it into domain ``Policy`` objects.

Responsibilities are split deliberately: the Pydantic schema checks the *shape*
of the file (keys, types), while the domain constructors check the *meaning*
(ranges, ordering). Every failure surfaces as a ``PolicyConfigError`` that
names the file and the offending field.
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from promptshield.domain.errors import PolicyConfigError
from promptshield.domain.policy import (
    OutputRules,
    Policy,
    PolicyProfile,
    ScoreThresholds,
    TierThresholds,
)


class _StrictSchema(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)


class _InputThresholdsSchema(_StrictSchema):
    allow_below: float
    block_above: float


class _OutputRulesSchema(_StrictSchema):
    block_on: list[str] = Field(default_factory=list)
    sanitize_on: list[str] = Field(default_factory=list)


class _ProfileSchema(_StrictSchema):
    input: _InputThresholdsSchema
    output: _OutputRulesSchema = Field(default_factory=_OutputRulesSchema)


class _TiersSchema(_StrictSchema):
    low_threshold: float
    high_threshold: float


class _PolicySchema(_StrictSchema):
    profiles: dict[str, _ProfileSchema]
    tiers: _TiersSchema


class YamlPolicyLoader:
    """Reads a policy YAML file and returns a validated domain ``Policy``."""

    def load(self, path: Path) -> Policy:
        try:
            schema = _validate_schema(_read_yaml(path))
            return _to_policy(schema)
        except PolicyConfigError as error:
            raise PolicyConfigError(f"Invalid policy file '{path}': {error}") from error


def _read_yaml(path: Path) -> Any:
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as error:
        raise PolicyConfigError(f"cannot read file ({error.strerror})") from error
    try:
        return yaml.safe_load(text)
    except yaml.YAMLError as error:
        raise PolicyConfigError(f"malformed YAML ({error})") from error


def _validate_schema(raw: Any) -> _PolicySchema:
    try:
        return _PolicySchema.model_validate(raw)
    except ValidationError as error:
        raise PolicyConfigError(_describe_validation_errors(error)) from error


def _describe_validation_errors(error: ValidationError) -> str:
    problems = [
        f"{'.'.join(str(part) for part in detail['loc']) or '<root>'}: {detail['msg']}"
        for detail in error.errors()
    ]
    return "; ".join(problems)


def _to_policy(schema: _PolicySchema) -> Policy:
    profiles = {
        name: _to_profile(name, profile_schema) for name, profile_schema in schema.profiles.items()
    }
    with _field_context("tiers"):
        tiers = TierThresholds(low=schema.tiers.low_threshold, high=schema.tiers.high_threshold)
    return Policy(profiles=profiles, tiers=tiers)


def _to_profile(name: str, schema: _ProfileSchema) -> PolicyProfile:
    with _field_context(f"profiles.{name}.input"):
        thresholds = ScoreThresholds(
            allow_below=schema.input.allow_below, block_above=schema.input.block_above
        )
    with _field_context(f"profiles.{name}.output"):
        output_rules = OutputRules(
            block_on=frozenset(schema.output.block_on),
            sanitize_on=frozenset(schema.output.sanitize_on),
        )
    return PolicyProfile(name=name, input_thresholds=thresholds, output_rules=output_rules)


@contextmanager
def _field_context(location: str) -> Iterator[None]:
    try:
        yield
    except PolicyConfigError as error:
        raise PolicyConfigError(f"{location}: {error}") from error
