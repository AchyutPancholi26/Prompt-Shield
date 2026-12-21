"""Exception hierarchy for PromptShield.

Every error raised on purpose by PromptShield derives from ``PromptShieldError``
so that callers can catch the whole family with a single ``except`` clause.
"""


class PromptShieldError(Exception):
    """Base class for all PromptShield errors."""


class InvalidValueError(PromptShieldError):
    """A domain value object was created with a value that breaks its invariant."""


class ConfigurationError(PromptShieldError):
    """A configuration file is missing, malformed or semantically invalid."""


class PolicyConfigError(ConfigurationError):
    """The policy configuration is missing, malformed or semantically invalid."""


class RuleConfigError(ConfigurationError):
    """The detection rule file is missing, malformed or contains an invalid pattern."""


class ExampleConfigError(ConfigurationError):
    """The example catalogue file is missing or invalid."""


class UnknownPolicyProfileError(PolicyConfigError):
    """A policy profile was requested that the active policy does not define."""

    def __init__(self, profile_name: str, available: list[str]) -> None:
        super().__init__(
            f"Unknown policy profile '{profile_name}'. Available profiles: {', '.join(available)}"
        )
        self.profile_name = profile_name


class DetectorError(PromptShieldError):
    """A detector failed while analysing text."""

    def __init__(self, detector_name: str, reason: str) -> None:
        super().__init__(f"Detector '{detector_name}' failed: {reason}")
        self.detector_name = detector_name


class ProviderUnavailableError(PromptShieldError):
    """An external provider (LLM, embeddings, classifier) cannot be reached or loaded."""


class StorageError(PromptShieldError):
    """The database could not be read or written."""


class DatasetFormatError(PromptShieldError):
    """A dataset file (e.g. JSONL attack samples) is missing or has an invalid line."""


class NotFoundError(PromptShieldError):
    """A stored record (e.g. a benchmark run) with the requested id does not exist."""
