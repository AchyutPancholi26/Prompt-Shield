from pathlib import Path

import pytest

from promptshield.infrastructure.config.settings import Settings


def _settings_without_env_file() -> Settings:
    return Settings(_env_file=None)


def test_uses_defaults_when_nothing_is_configured(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("PROMPTSHIELD_POLICY_PATH", raising=False)
    monkeypatch.delenv("PROMPTSHIELD_POLICY_PROFILE", raising=False)
    monkeypatch.delenv("PROMPTSHIELD_RULES_PATH", raising=False)

    settings = _settings_without_env_file()

    assert settings.policy_path == Path("policies/default.yaml")
    assert settings.policy_profile == "default"
    assert settings.rules_path == Path("policies/rules.yaml")


def test_reads_prefixed_environment_variables(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PROMPTSHIELD_POLICY_PATH", "custom/policy.yaml")
    monkeypatch.setenv("PROMPTSHIELD_POLICY_PROFILE", "strict")

    settings = _settings_without_env_file()

    assert settings.policy_path == Path("custom/policy.yaml")
    assert settings.policy_profile == "strict"


def test_reads_values_from_env_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("PROMPTSHIELD_POLICY_PROFILE", raising=False)
    env_file = tmp_path / ".env"
    env_file.write_text("PROMPTSHIELD_POLICY_PROFILE=documents\n", encoding="utf-8")

    settings = Settings(_env_file=env_file)

    assert settings.policy_profile == "documents"
