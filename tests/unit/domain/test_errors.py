import pytest

from promptshield.domain.errors import (
    ConfigurationError,
    DetectorError,
    InvalidValueError,
    PolicyConfigError,
    PromptShieldError,
    ProviderUnavailableError,
    RuleConfigError,
    UnknownPolicyProfileError,
)


@pytest.mark.parametrize(
    "error_type",
    [
        InvalidValueError,
        ConfigurationError,
        PolicyConfigError,
        RuleConfigError,
        UnknownPolicyProfileError,
        DetectorError,
        ProviderUnavailableError,
    ],
)
def test_all_errors_derive_from_promptshield_error(error_type: type[Exception]) -> None:
    assert issubclass(error_type, PromptShieldError)


def test_unknown_profile_error_is_a_policy_config_error() -> None:
    error = UnknownPolicyProfileError("strict", ["default", "documents"])

    assert isinstance(error, PolicyConfigError)
    assert error.profile_name == "strict"
    assert "default, documents" in str(error)


def test_detector_error_names_the_failing_detector() -> None:
    error = DetectorError("similarity", "embedding model not loaded")

    assert isinstance(error, PromptShieldError)
    assert error.detector_name == "similarity"
    assert "similarity" in str(error)
