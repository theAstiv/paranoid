"""How the CLI resolves its settings, and where each value came from.

`paranoid run` and `paranoid config show` both resolve settings here, so what
`config show` reports is what a run uses.

Precedence (highest to lowest):
1. Environment variables (os.environ)
2. `.env` in the current directory (read by pydantic-settings)
3. Config file (~/.paranoid/config.json), which only fills a field that
   env/`.env` left at its built-in default (an API key: left empty)
4. Built-in defaults

So an env or `.env` value equal to the built-in default does not beat the
config file: it can't be told apart from "not set" after Settings() loads.
"""

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from dotenv import dotenv_values
from pydantic import ValidationError
from pydantic_settings import SettingsError

from backend.config import Settings
from cli import context
from cli.errors import ConfigurationError


type SettingSource = Literal["env", ".env", "config.json", "default"]

# Same path pydantic-settings reads (Settings.model_config["env_file"]),
# relative to the current directory.
ENV_FILE = Settings.model_config["env_file"]

# Secrets: `config show` reports whether they're set and from where, never the value.
SECRET_FIELDS = ("anthropic_api_key", "openai_api_key")


def config_supplement(
    base_settings: Settings | None,
    config: dict,
    provider_override: str | None = None,
) -> dict:
    """Config file values that supplement (not override) env + `.env` settings.

    Only includes values for fields that are empty or at default in base_settings.
    When base_settings is None (.env failed), includes all config file values.
    A provider_override that differs from the configured provider does override:
    the provider, and the model becomes that provider's (`default_model_for`;
    "" for Bedrock without one, which the run then rejects unless --model is set).

    Args:
        base_settings: Settings from env vars + .env, or None if loading failed
        config: Parsed config file dict
        provider_override: --provider, if given

    Returns:
        Dict of field values to pass as Settings constructor kwargs
    """
    overrides = {}
    defaults = Settings.model_fields

    # General settings — only supplement if base didn't provide a non-default value
    for field_name in ("default_provider", "default_model", "default_iterations"):
        if field_name not in config:
            continue
        if (
            base_settings is None
            or getattr(base_settings, field_name) == defaults[field_name].default
        ):
            overrides[field_name] = config[field_name]

    configured = overrides.get("default_provider") or (
        base_settings.default_provider if base_settings else "anthropic"
    )
    provider = provider_override or configured
    if provider != configured:
        # The configured model belongs to the configured provider.
        overrides["default_provider"] = provider
        overrides["default_model"] = context.default_model_for(provider, config) or ""

    # Provider-specific API keys — only supplement if missing (empty string)
    provider_config = config.get("providers", {}).get(provider, {})

    if provider == "anthropic" and provider_config.get("api_key"):
        if base_settings is None or not base_settings.anthropic_api_key:
            overrides["anthropic_api_key"] = provider_config["api_key"]
    elif provider == "openai" and provider_config.get("api_key"):
        if base_settings is None or not base_settings.openai_api_key:
            overrides["openai_api_key"] = provider_config["api_key"]
    elif provider == "ollama" and provider_config.get("base_url"):
        if (
            base_settings is None
            or base_settings.ollama_base_url == defaults["ollama_base_url"].default
        ):
            overrides["ollama_base_url"] = provider_config["base_url"]

    return overrides


def merge_settings(provider_override: str | None = None) -> tuple[Settings | None, dict]:
    """Settings from env + `.env`, supplemented from the config file.

    Returns the settings (None when env/`.env` don't load and the config file
    adds nothing) and the supplement the config file contributed.

    Raises:
        ConfigurationError: the config file's values don't validate with env/`.env`
    """
    try:
        base_settings: Settings | None = Settings()
    except (ValidationError, SettingsError):
        base_settings = None

    supplement: dict = {}
    if context.config_exists() or provider_override:
        config = context.load_config() if context.config_exists() else {}
        supplement = config_supplement(base_settings, config, provider_override)
        if supplement:
            try:
                base_settings = Settings(**supplement)
            except (ValidationError, SettingsError) as e:
                raise ConfigurationError(
                    "Invalid configuration\n\n"
                    "Check your config file and .env for conflicting values.\n"
                    "Run 'paranoid config init' to reconfigure."
                ) from e
    return base_settings, supplement


def _env_file_keys() -> set[str]:
    """Upper-cased names `.env` sets (pydantic-settings matches case-insensitively)."""
    if not Path(ENV_FILE).is_file():
        return set()
    values = dotenv_values(ENV_FILE, encoding=Settings.model_config["env_file_encoding"])
    return {name.upper() for name, value in values.items() if value is not None}


def setting_source(field: str, supplement: dict, env_file_keys: set[str]) -> SettingSource:
    """Where the effective value of a Settings field came from."""
    if field in supplement:
        return "config.json"
    env_name = field.upper()
    if any(name.upper() == env_name for name in os.environ):
        return "env"
    if env_name in env_file_keys:
        return ".env"
    return "default"


@dataclass(frozen=True)
class ResolvedSetting:
    """One setting as a run sees it; for a secret, `value` is only whether it's set."""

    field: str
    value: Any
    source: SettingSource
    secret: bool


def resolve_sources(fields: tuple[str, ...]) -> list[ResolvedSetting]:
    """The effective value and source of each field, resolved as `paranoid run` does.

    A secret's `value` is only whether it's set (a non-blank value), never the value.

    Raises:
        ConfigurationError: the settings don't load (see merge_settings)
    """
    settings, supplement = merge_settings()
    if settings is None:
        # env/.env don't validate and the config file adds nothing. Name the
        # fields only: a validation error's text quotes the input value.
        try:
            Settings()
        except ValidationError as e:
            bad = ", ".join(
                sorted({"".join(map(str, err["loc"][:1])).upper() or "?" for err in e.errors()})
            )
            raise ConfigurationError(f"Invalid settings in the environment or .env: {bad}") from e
        except SettingsError as e:
            raise ConfigurationError(f"Invalid settings in the environment or .env: {e}") from e
        raise ConfigurationError("Settings could not be loaded from the environment or .env")
    env_file_keys = _env_file_keys()
    resolved = []
    for field in fields:
        value = getattr(settings, field)
        secret = field in SECRET_FIELDS
        if secret:
            value = bool(value.strip())
        resolved.append(
            ResolvedSetting(field, value, setting_source(field, supplement, env_file_keys), secret)
        )
    return resolved
