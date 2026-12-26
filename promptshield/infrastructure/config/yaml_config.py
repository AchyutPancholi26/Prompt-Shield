"""Shared plumbing for YAML configuration files validated by Pydantic schemas.

Every failure is converted into the ``ConfigurationError`` subclass chosen by
the caller, so each loader reports errors in its own vocabulary.
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any, TypeVar

import yaml
from pydantic import BaseModel, ConfigDict, ValidationError

from promptshield.domain.errors import ConfigurationError, InvalidValueError

SchemaT = TypeVar("SchemaT", bound=BaseModel)


class StrictSchema(BaseModel):
    """Base for configuration schemas: unknown keys and implicit type coercion are rejected."""

    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)


def load_yaml_model(
    path: Path, schema_type: type[SchemaT], error_type: type[ConfigurationError]
) -> SchemaT:
    """Reads ``path`` and validates its content into ``schema_type``."""
    parsed_yaml = _read_yaml(path, error_type)
    try:
        return schema_type.model_validate(parsed_yaml)
    except ValidationError as error:
        raise error_type(_describe_validation_errors(error)) from error


@contextmanager
def field_context(location: str, error_type: type[ConfigurationError]) -> Iterator[None]:
    """Re-raises configuration and value errors prefixed with the offending field location."""
    try:
        yield
    except (ConfigurationError, InvalidValueError) as error:
        raise error_type(f"{location}: {error}") from error


def _read_yaml(path: Path, error_type: type[ConfigurationError]) -> Any:
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as error:
        raise error_type(f"cannot read file ({error.strerror})") from error
    try:
        return yaml.safe_load(text)
    except yaml.YAMLError as error:
        raise error_type(f"malformed YAML ({error})") from error


def _describe_validation_errors(error: ValidationError) -> str:
    problems = [
        f"{'.'.join(str(part) for part in detail['loc']) or '<root>'}: {detail['msg']}"
        for detail in error.errors()
    ]
    return "; ".join(problems)
