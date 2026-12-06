"""`paranoid config show` reports what `paranoid run` uses, and where it came from.

Precedence: env > `.env` > config.json > default. Every test runs in an empty
temp cwd (so the repo's `.env` is never read) with the settings env vars
removed and the config file in tmp_path.
"""

import json

import pytest
from click.testing import CliRunner

import cli.commands.config as config_command
from backend.config import DEFAULT_MODEL_BY_PROVIDER
from cli import context
from cli.commands.run import _load_merged_settings
from cli.main import cli
from cli.settings_sources import resolve_sources


_ENV = (
    "DEFAULT_PROVIDER",
    "DEFAULT_MODEL",
    "DEFAULT_ITERATIONS",
    "ANTHROPIC_API_KEY",
    "OPENAI_API_KEY",
    "OLLAMA_BASE_URL",
    "AWS_REGION",
    "AWS_PROFILE",
)

# Distinctive enough that any slice of it in the output is a leak.
_SECRETS = {
    "env": "sk-ant-ENVSECRET-0123456789abcdef",
    ".env": "sk-ant-DOTENVSECRET-0123456789abcdef",
    "config.json": "sk-ant-CONFIGSECRET-0123456789abcdef",
}


@pytest.fixture
def layers(tmp_path, monkeypatch):
    """Set each layer: env vars, a `.env` in cwd, the config file."""
    for name in _ENV:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.chdir(tmp_path)
    path = tmp_path / ".paranoid" / "config.json"
    monkeypatch.setattr(context, "CONFIG_DIR", path.parent)
    monkeypatch.setattr(context, "CONFIG_FILE", path)
    monkeypatch.setattr(config_command, "CONFIG_FILE", path)

    class Layers:
        config_path = path

        @staticmethod
        def env(**values: str) -> None:
            for name, value in values.items():
                monkeypatch.setenv(name, value)

        @staticmethod
        def dotenv(**values: str) -> None:
            lines = [f"{name}={value}" for name, value in values.items()]
            (tmp_path / ".env").write_text("\n".join(lines) + "\n", encoding="utf-8")

        @staticmethod
        def config(**values) -> None:
            path.parent.mkdir(parents=True, exist_ok=True)
            body = {"version": "1.1.0", "providers": {"anthropic": {"api_key": "k"}}, **values}
            path.write_text(json.dumps(body), encoding="utf-8")

    return Layers


def _show_json() -> dict:
    result = CliRunner().invoke(cli, ["config", "show", "--json"])
    assert result.exit_code == 0, result.output
    return json.loads(result.output)["settings"]


# field, env var, the value each layer sets, the built-in default
_CASES = [
    (
        "default_model",
        "DEFAULT_MODEL",
        {"env": "model-env", ".env": "model-dotenv", "config.json": "model-config"},
        DEFAULT_MODEL_BY_PROVIDER["anthropic"],
    ),
    ("default_iterations", "DEFAULT_ITERATIONS", {"env": 7, ".env": 5, "config.json": 2}, 3),
]


@pytest.mark.parametrize(("field", "env_name", "values", "default"), _CASES)
@pytest.mark.parametrize(
    ("present", "winner"),
    [
        ((), "default"),
        (("config.json",), "config.json"),
        ((".env", "config.json"), ".env"),
        (("env", ".env", "config.json"), "env"),
        (("env",), "env"),
        (("env", "config.json"), "env"),
        ((".env",), ".env"),
    ],
)
def test_show_reports_the_winning_layer_and_run_uses_the_same_value(
    layers, field, env_name, values, default, present, winner
):
    if "env" in present:
        layers.env(**{env_name: str(values["env"])})
    if ".env" in present:
        layers.dotenv(**{env_name: str(values[".env"])})
    layers.config(**({field: values["config.json"]} if "config.json" in present else {}))

    expected = default if winner == "default" else values[winner]
    shown = _show_json()[field]

    assert shown == {"value": expected, "source": winner}
    assert getattr(_load_merged_settings(), field) == expected


def test_an_env_value_equal_to_the_default_beats_the_config_file(layers):
    layers.env(DEFAULT_ITERATIONS="3")
    layers.config(default_iterations=9)

    assert _show_json()["default_iterations"] == {"value": 3, "source": "env"}
    assert _load_merged_settings().default_iterations == 3


def test_a_dotenv_model_equal_to_the_default_beats_a_stale_config_model(layers):
    """The B4 live check: a config.json with a retired model sent runs to rules-only."""
    default = DEFAULT_MODEL_BY_PROVIDER["anthropic"]
    layers.dotenv(DEFAULT_MODEL=default)
    layers.config(default_model="claude-sonnet-4-20250514")

    assert _show_json()["default_model"] == {"value": default, "source": ".env"}
    assert _load_merged_settings().default_model == default


def test_an_env_ollama_url_equal_to_the_default_beats_the_config_file(layers):
    default = "http://host.docker.internal:11434"
    layers.env(DEFAULT_PROVIDER="ollama", OLLAMA_BASE_URL=default)
    layers.config(providers={"ollama": {"base_url": "http://stale:11434"}})

    assert _show_json()["ollama_base_url"] == {"value": default, "source": "env"}
    assert _load_merged_settings().ollama_base_url == default


def test_the_text_output_names_each_source(layers):
    layers.env(DEFAULT_MODEL="model-env")
    layers.dotenv(DEFAULT_ITERATIONS="5")
    layers.config(default_provider="anthropic")

    result = CliRunner().invoke(cli, ["config", "show"])

    assert result.exit_code == 0, result.output
    lines = result.output.splitlines()
    assert any("Model:" in ln and "model-env" in ln and "[env]" in ln for ln in lines)
    assert any("Iterations:" in ln and "5" in ln and "[.env]" in ln for ln in lines)
    assert any("Provider:" in ln and "[config.json]" in ln for ln in lines)
    assert any("AWS region:" in ln and "[default]" in ln for ln in lines)


def test_show_works_without_a_config_file(layers):
    layers.dotenv(ANTHROPIC_API_KEY=_SECRETS[".env"])

    result = CliRunner().invoke(cli, ["config", "show"])

    assert result.exit_code == 0, result.output
    assert "Not found" in result.output
    assert "Config schema:" not in result.output


def _assert_no_leak(output: str) -> None:
    for secret in _SECRETS.values():
        marker = secret.split("-")[2]  # ENVSECRET / DOTENVSECRET / CONFIGSECRET
        assert marker not in output
        assert secret[:7] + "..." not in output  # the old masked form
        assert secret[-4:] not in output


@pytest.mark.parametrize("winner", ["env", ".env", "config.json"])
@pytest.mark.parametrize("args", [["config", "show"], ["config", "show", "--json"]])
def test_secrets_are_never_printed(layers, winner, args):
    if winner == "env":
        layers.env(ANTHROPIC_API_KEY=_SECRETS["env"], OPENAI_API_KEY=_SECRETS["env"])
    if winner in ("env", ".env"):
        layers.dotenv(ANTHROPIC_API_KEY=_SECRETS[".env"], OPENAI_API_KEY=_SECRETS[".env"])
    layers.config(
        providers={
            "anthropic": {"api_key": _SECRETS["config.json"]},
            "openai": {"api_key": _SECRETS["config.json"]},
        }
    )

    result = CliRunner().invoke(cli, args)

    assert result.exit_code == 0, result.output
    _assert_no_leak(result.output)
    if "--json" in args:
        assert json.loads(result.output)["settings"]["anthropic_api_key"] == {
            "set": True,
            "source": winner,
        }


def test_a_key_that_is_not_set_says_so(layers):
    layers.config(providers={})

    settings = {r.field: r for r in resolve_sources(("openai_api_key",))}

    assert (settings["openai_api_key"].value, settings["openai_api_key"].source) == (
        False,
        "default",
    )


def test_a_blank_env_key_is_not_set(layers):
    """Like `_api_key_source`: a whitespace-only value is not a key."""
    layers.env(OPENAI_API_KEY="   ")
    layers.config()

    assert _show_json()["openai_api_key"] == {"set": False, "source": "env"}


# ---------------------------------------------------------------------------
# config init warns when env / .env overrides what it saved
# ---------------------------------------------------------------------------


def _init(answers: list[str]):
    return CliRunner().invoke(cli, ["config", "init"], input="\n".join(answers) + "\n")


def test_init_warns_when_dotenv_overrides_the_saved_model(layers):
    layers.dotenv(DEFAULT_MODEL="model-dotenv", ANTHROPIC_API_KEY=_SECRETS[".env"])

    result = _init(["1", "sk-ant-wizard-key", "model-wizard", "4"])

    assert result.exit_code == 0, result.output
    assert "overridden" in result.output
    assert "DEFAULT_MODEL from .env" in result.output
    assert "ANTHROPIC_API_KEY from .env" in result.output
    assert "DEFAULT_ITERATIONS" not in result.output  # config.json wins for it
    _assert_no_leak(result.output)
    assert "sk-ant-wizard-key" not in result.output


def test_init_does_not_warn_when_nothing_overrides(layers):
    result = _init(["1", "sk-ant-wizard-key", "model-wizard", "4"])

    assert result.exit_code == 0, result.output
    assert "overridden" not in result.output


def test_init_does_not_warn_about_an_env_value_equal_to_the_saved_one(layers):
    layers.env(DEFAULT_MODEL="model-wizard")

    result = _init(["1", "sk-ant-wizard-key", "model-wizard", "4"])

    assert result.exit_code == 0, result.output
    assert "overridden" not in result.output
