"""Config command - interactive setup wizard and configuration display.

Provides commands to initialize and view CLI configuration.
"""

import copy
import json

import click

from cli.context import (
    CONFIG_FILE,
    DEFAULT_ANTHROPIC_MODEL,
    DEFAULT_CONFIG,
    DEFAULT_OLLAMA_MODEL,
    DEFAULT_OPENAI_MODEL,
    config_exists,
    load_config,
    save_config,
)
from cli.errors import CLIError
from cli.settings_sources import resolve_sources


_LABELS = {
    "default_provider": "Provider",
    "default_model": "Model",
    "default_iterations": "Iterations",
    "anthropic_api_key": "Anthropic API key",
    "openai_api_key": "OpenAI API key",
    "ollama_base_url": "Ollama base URL",
    "aws_region": "AWS region",
    "aws_profile": "AWS profile",
}
SHOWN_FIELDS = tuple(_LABELS)


@click.group()
def config() -> None:
    """Manage CLI configuration.

    Configure LLM providers, API keys, and default settings.

    Examples:

        \b
        # Interactive setup wizard
        paranoid config init

        \b
        # Display current configuration
        paranoid config show
    """
    pass


@config.command()
@click.option(
    "--force",
    is_flag=True,
    help="Overwrite existing configuration",
)
def init(force: bool) -> None:
    """Interactive setup wizard for CLI configuration.

    Prompts for provider selection, API keys, model names, and default settings.
    Creates configuration file at ~/.paranoid/config.json.

    Examples:

        \b
        # First-time setup
        paranoid config init

        \b
        # Reconfigure (overwrite existing)
        paranoid config init --force
    """
    try:
        # Check if config exists
        if config_exists() and not force:
            click.echo()
            click.secho("Configuration already exists", fg="yellow")
            click.echo(f"Config file: {CONFIG_FILE}")
            click.echo()
            click.echo("To reconfigure, use:")
            click.echo("  paranoid config init --force")
            click.echo()
            click.echo("To view current configuration:")
            click.echo("  paranoid config show")
            click.echo()
            return

        # Load existing config or use defaults
        if config_exists():
            config = load_config()
        else:
            config = copy.deepcopy(DEFAULT_CONFIG)

        # Welcome message
        click.echo()
        click.secho("Paranoid CLI Configuration Wizard", fg="cyan", bold=True)
        click.secho("=" * 80, fg="white")
        click.echo()

        # Provider selection
        click.echo("Select your default LLM provider:")
        click.echo("  1. Anthropic (Claude)")
        click.echo("  2. OpenAI (GPT-4.1)")
        click.echo("  3. Ollama (Local)")
        click.echo()
        # Bedrock needs AWS credentials, not an API key, so it is set up outside the wizard.
        click.echo("  AWS Bedrock: set DEFAULT_PROVIDER=bedrock and AWS_REGION / AWS_PROFILE")
        click.echo("  in the environment (see docs/configuration.md); no wizard step needed.")
        click.echo()

        provider_choice = click.prompt(
            "Choose provider",
            type=click.Choice(["1", "2", "3"]),
            default="1",
        )

        provider_map = {
            "1": "anthropic",
            "2": "openai",
            "3": "ollama",
        }
        provider = provider_map[provider_choice]
        config["default_provider"] = provider

        click.echo()

        # Provider-specific configuration
        if provider == "anthropic":
            click.secho("Anthropic Configuration", fg="cyan", bold=True)
            click.echo("Get your API key at: https://console.anthropic.com/settings/keys")
            click.echo()

            api_key = click.prompt(
                "Anthropic API key",
                type=str,
                default=config["providers"]["anthropic"].get("api_key") or "",
                hide_input=True,
            )
            config["providers"]["anthropic"]["api_key"] = api_key

            model = click.prompt(
                "Model name",
                type=str,
                default=config["providers"]["anthropic"].get("model") or DEFAULT_ANTHROPIC_MODEL,
            )
            config["providers"]["anthropic"]["model"] = model
            config["default_model"] = model

        elif provider == "openai":
            click.secho("OpenAI Configuration", fg="cyan", bold=True)
            click.echo("Get your API key at: https://platform.openai.com/api-keys")
            click.echo()

            api_key = click.prompt(
                "OpenAI API key",
                type=str,
                default=config["providers"]["openai"].get("api_key") or "",
                hide_input=True,
            )
            config["providers"]["openai"]["api_key"] = api_key

            model = click.prompt(
                "Model name",
                type=str,
                default=config["providers"]["openai"].get("model") or DEFAULT_OPENAI_MODEL,
            )
            config["providers"]["openai"]["model"] = model
            config["default_model"] = model

        elif provider == "ollama":
            click.secho("Ollama Configuration", fg="cyan", bold=True)
            click.echo("Make sure Ollama is running locally")
            click.echo()

            base_url = click.prompt(
                "Ollama base URL",
                type=str,
                default=config["providers"]["ollama"].get("base_url") or "http://localhost:11434",
            )
            config["providers"]["ollama"]["base_url"] = base_url

            model = click.prompt(
                "Model name",
                type=str,
                default=config["providers"]["ollama"].get("model") or DEFAULT_OLLAMA_MODEL,
            )
            config["providers"]["ollama"]["model"] = model
            config["default_model"] = model

        click.echo()

        # Default iterations
        iterations = click.prompt(
            "Default iterations (1-15)",
            type=click.IntRange(1, 15),
            default=config.get("default_iterations", 3),
        )
        config["default_iterations"] = iterations

        # Save configuration
        save_config(config)

        # Success message
        click.echo()
        click.secho("=" * 80, fg="white")
        click.secho("✓ Configuration saved successfully", fg="green", bold=True)
        click.echo(f"Config file: {CONFIG_FILE}")
        _warn_about_overrides(config)
        click.echo()
        click.echo("You can now run threat modeling:")
        click.echo("  paranoid run system.md")
        click.echo()
        click.echo("To view your configuration:")
        click.echo("  paranoid config show")
        click.echo()

    except CLIError as e:
        click.echo()
        click.secho(f"✗ Error: {e.message}", fg="red", err=True)
        click.echo()
        raise SystemExit(e.exit_code) from e
    except KeyboardInterrupt:
        click.echo()
        click.secho("✗ Configuration cancelled", fg="yellow")
        raise SystemExit(130) from None
    except Exception as e:
        click.echo()
        click.secho(f"✗ Unexpected error: {e}", fg="red", err=True)
        raise SystemExit(1) from e


def _warn_about_overrides(config: dict) -> None:
    """Warn when env or `.env` overrides a value the wizard just saved.

    `paranoid run` reads env and `.env` before config.json, so such a value
    would silently not be used.
    """
    provider = config["default_provider"]
    saved = {
        "default_provider": provider,
        "default_model": config.get("default_model"),
        "default_iterations": config.get("default_iterations"),
    }
    provider_field = {
        "anthropic": "anthropic_api_key",
        "openai": "openai_api_key",
        "ollama": "ollama_base_url",
    }[provider]
    saved[provider_field] = config["providers"][provider].get(
        "base_url" if provider == "ollama" else "api_key"
    )
    try:
        resolved = resolve_sources(tuple(saved))
    except CLIError:
        return  # `config show` reports why settings don't load
    overridden = [
        r
        for r in resolved
        if r.source in ("env", ".env") and (r.secret or r.value != saved[r.field])
    ]
    if not overridden:
        return
    click.echo()
    click.secho("Warning: these saved values are overridden and won't be used:", fg="yellow")
    for r in overridden:
        click.secho(f"  {_LABELS[r.field]}: {r.field.upper()} from {r.source} wins", fg="yellow")
    click.echo("Remove them from the environment / .env, or see: paranoid config show")


@config.command()
@click.option("--json", "as_json", is_flag=True, default=False, help="Output as JSON")
def show(as_json: bool) -> None:
    """Display the settings `paranoid run` uses, and where each comes from.

    Each setting's source is env (an environment variable), .env (in the
    current directory), config.json (~/.paranoid/config.json) or default.
    API keys show only whether they're set, never their value.

    Examples:

        \b
        paranoid config show
        paranoid config show --json
    """
    try:
        resolved = resolve_sources(SHOWN_FIELDS)
        config = load_config() if config_exists() else None
        provider_models = {
            name: section.get("model")
            for name, section in (config or {}).get("providers", {}).items()
            if section.get("model")
        }

        if as_json:
            settings_out: dict[str, dict] = {}
            for r in resolved:
                key = "set" if r.secret else "value"
                settings_out[r.field] = {key: r.value, "source": r.source}
            payload = {
                "settings": settings_out,
                "precedence": ["env", ".env", "config.json", "default"],
                "config_file": {
                    "path": str(CONFIG_FILE),
                    "exists": config is not None,
                    "schema": config.get("version") if config else None,
                    "provider_models": provider_models,
                },
            }
            click.echo(json.dumps(payload, indent=2))
            return

        click.echo()
        click.secho("Paranoid CLI Configuration", fg="cyan", bold=True)
        click.secho("=" * 80, fg="white")
        click.echo()

        click.secho("Effective settings (what `paranoid run` uses):", fg="cyan")
        for r in resolved:
            if r.secret:
                shown = "set" if r.value else "not set"
            else:
                shown = str(r.value) if r.value != "" else "(empty)"
            click.echo(f"  {_LABELS[r.field] + ':':<19} {shown:<34} [{r.source}]")
        click.echo()
        click.echo("  Precedence: env > .env > config.json > default. An env or .env value")
        click.echo("  equal to the built-in default doesn't override config.json. --provider,")
        click.echo("  --model and -n/--iterations override all of them for one run.")
        click.echo()

        click.secho("Config file:", fg="cyan")
        click.echo(f"  Path:             {CONFIG_FILE}")
        if config is None:
            click.echo("  Not found. Run 'paranoid config init' to create one.")
        else:
            click.echo(f"  Config schema:    {config.get('version', 'unknown')}")
            if provider_models:
                click.echo("  Models used with --provider:")
                for name, model in provider_models.items():
                    click.echo(f"    {name:<10} {model}")
        click.echo()

    except CLIError as e:
        click.echo()
        click.secho(f"✗ Error: {e.message}", fg="red", err=True)
        click.echo()
        raise SystemExit(e.exit_code) from e
    except Exception as e:
        click.echo()
        click.secho(f"✗ Unexpected error: {e}", fg="red", err=True)
        raise SystemExit(1) from e
