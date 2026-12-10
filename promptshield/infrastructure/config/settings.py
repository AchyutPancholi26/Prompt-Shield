"""Application settings read from environment variables and the ``.env`` file."""

from pathlib import Path

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Runtime configuration. Every field can be overridden with ``PROMPTSHIELD_<FIELD>``."""

    model_config = SettingsConfigDict(
        env_prefix="PROMPTSHIELD_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        frozen=True,
    )

    policy_path: Path = Path("policies/default.yaml")
    policy_profile: str = "default"
    rules_path: Path = Path("policies/rules.yaml")
    database_url: str = "sqlite:///promptshield.db"
    multi_turn_window: int = Field(default=3, ge=1)
