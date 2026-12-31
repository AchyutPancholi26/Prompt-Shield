"""Loads the YAML detection-rule file into ``DetectionRule`` objects."""

from __future__ import annotations

import re
from collections import Counter
from pathlib import Path

from pydantic import Field

from promptshield.detectors.rule_detector import DetectionRule
from promptshield.domain.errors import RuleConfigError
from promptshield.infrastructure.config.yaml_config import (
    StrictSchema,
    field_context,
    load_yaml_model,
)


class _RuleSchema(StrictSchema):
    id: str
    pattern: str
    weight: float
    description: str


class _RuleFileSchema(StrictSchema):
    rules: list[_RuleSchema] = Field(min_length=1)


class YamlRuleLoader:
    """Reads a rule YAML file; patterns are compiled case-insensitively."""

    def load(self, path: Path) -> list[DetectionRule]:
        try:
            schema = load_yaml_model(path, _RuleFileSchema, RuleConfigError)
            _reject_duplicate_ids(schema)
            return [_to_rule(index, rule) for index, rule in enumerate(schema.rules)]
        except RuleConfigError as error:
            raise RuleConfigError(f"Invalid rule file '{path}': {error}") from error


def _reject_duplicate_ids(schema: _RuleFileSchema) -> None:
    counts = Counter(rule.id for rule in schema.rules)
    duplicates = sorted(rule_id for rule_id, count in counts.items() if count > 1)
    if duplicates:
        raise RuleConfigError(f"duplicate rule ids: {duplicates}")


def _to_rule(index: int, schema: _RuleSchema) -> DetectionRule:
    with field_context(f"rules[{index}] ({schema.id})", RuleConfigError):
        return DetectionRule(
            rule_id=schema.id,
            pattern=_compile(schema.pattern),
            weight=schema.weight,
            description=schema.description,
        )


def _compile(pattern: str) -> re.Pattern[str]:
    try:
        return re.compile(pattern, re.IGNORECASE)
    except re.error as error:
        raise RuleConfigError(f"invalid regular expression ({error})") from error
