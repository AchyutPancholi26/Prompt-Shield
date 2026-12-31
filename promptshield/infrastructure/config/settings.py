"""Application settings read from environment variables and the ``.env`` file."""

from pathlib import Path
from typing import Literal

from pydantic import Field, SecretStr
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
    examples_path: Path = Path("data/examples.yaml")
    database_url: str = "sqlite:///promptshield.db"
    multi_turn_window: int = Field(default=3, ge=1)
    document_policy_profile: str = "documents"
    embedding_model: str = "sentence-transformers/all-MiniLM-L6-v2"
    # Tier-2 classifier: a local Hugging Face model, or Prompt Guard served by the LLM provider.
    classifier_provider: Literal["none", "huggingface", "api"] = "none"
    classifier_model: str | None = None
    llm_provider: Literal["none", "openai", "ollama"] = "none"
    llm_base_url: str | None = None
    llm_model: str | None = None
    llm_api_key: SecretStr | None = None
    llm_timeout_seconds: float = Field(default=20.0, gt=0)
    # Model answering in the web chat playground; defaults to llm_model.
    chat_model: str | None = None
    # Every API call and web page needs this key; unset means a random key per server start.
    access_key: SecretStr | None = None
