"""Tests for /api/config GET + PATCH (Phase 15 Task 1)."""

import pytest
from httpx import ASGITransport, AsyncClient

from backend import config as config_module
from backend.config import settings
from backend.db.crud import get_config_value, set_config_value
from backend.main import app
from backend.security import source_key


@pytest.fixture
async def client(test_db, tmp_path, monkeypatch):
    # Route the source-key file fallback into the per-test tmp dir so tests
    # never touch the user's real ./data directory and each test starts with
    # a fresh key.
    monkeypatch.setattr(settings, "db_path", str(tmp_path / "paranoid.db"))
    monkeypatch.setattr(settings, "config_secret", "")
    monkeypatch.delenv("CONFIG_SECRET", raising=False)
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.setattr(settings, "anthropic_api_key", "")
    monkeypatch.setattr(settings, "openai_api_key", "")
    monkeypatch.setattr(settings, "default_provider", "anthropic")
    # Never read the developer's real .env: a key there makes every key read-only.
    monkeypatch.setattr(config_module, "ENV_FILE", str(tmp_path / "absent.env"))
    source_key._reset_cache_for_tests()
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as c:
        yield c
    source_key._reset_cache_for_tests()


@pytest.mark.asyncio
async def test_config_returns_200(client):
    resp = await client.get("/api/config/")
    assert resp.status_code == 200


@pytest.mark.asyncio
async def test_config_requires_a_user_when_auth_is_on(client, monkeypatch):
    """S2: provider, model, AWS profile and key sources aren't public."""
    monkeypatch.setattr(settings, "paranoid_require_auth", True)
    resp = await client.get("/api/config/")
    assert resp.status_code == 401
    assert "default_provider" not in resp.text


@pytest.mark.asyncio
async def test_config_returns_200_with_a_token_when_auth_is_on(client, monkeypatch):
    from backend.auth.passwords import hash_password
    from backend.auth.tokens import create_access_token
    from backend.db import crud_auth

    monkeypatch.setattr(settings, "paranoid_require_auth", True)
    user = await crud_auth.create_user(
        username="cfg-reader",
        email="cfg-reader@test.local",
        password_hash=hash_password("password123"),
        is_admin=False,
    )
    token = create_access_token(user["id"], "cfg-reader", False)
    resp = await client.get("/api/config/", headers={"Authorization": f"Bearer {token}"})
    assert resp.status_code == 200
    assert "default_provider" in resp.json()


@pytest.mark.asyncio
async def test_config_contains_expected_keys(client):
    resp = await client.get("/api/config/")
    data = resp.json()
    for key in (
        "version",
        "provider",
        "model",
        "default_iterations",
        "log_level",
        "anthropic_api_key_set",
        "anthropic_api_key_source",
        "first_run",
    ):
        assert key in data, f"Missing key: {key}"


_FAST_MODEL_FIELDS = ("fast_model", "fast_model_openai", "fast_model_bedrock", "fast_model_ollama")


@pytest.mark.asyncio
@pytest.mark.parametrize("field", _FAST_MODEL_FIELDS)
async def test_fast_model_fields_round_trip(client, monkeypatch, field):
    monkeypatch.setattr(settings, field, "original-fast")
    resp = await client.get("/api/config/")
    assert resp.json()[field] == "original-fast"

    resp = await client.patch("/api/config/", json={field: "new-fast"})
    assert resp.status_code == 200
    assert resp.json()[field] == "new-fast"
    assert getattr(settings, field) == "new-fast"


@pytest.mark.asyncio
@pytest.mark.parametrize("field", _FAST_MODEL_FIELDS)
async def test_empty_fast_model_disables_routing_for_that_provider(client, monkeypatch, field):
    monkeypatch.setattr(settings, field, "original-fast")
    resp = await client.patch("/api/config/", json={field: ""})
    assert resp.status_code == 200
    assert resp.json()[field] == ""
    assert getattr(settings, field) == ""


@pytest.mark.asyncio
async def test_omitted_fast_model_fields_are_unchanged(client, monkeypatch):
    for field in _FAST_MODEL_FIELDS:
        monkeypatch.setattr(settings, field, f"{field}-kept")
    resp = await client.patch("/api/config/", json={"default_iterations": 4})
    data = resp.json()
    for field in _FAST_MODEL_FIELDS:
        assert data[field] == f"{field}-kept"


@pytest.mark.asyncio
async def test_get_never_leaks_key_values(client, monkeypatch):
    """GET must expose only presence+source booleans, never the raw value."""
    # Store a value via PATCH so we can verify a later GET doesn't echo it.
    secret_value = "sk-ant-supersecret123"  # noqa: S105 — test fixture, not a real credential
    resp = await client.patch("/api/config/", json={"anthropic_api_key": secret_value})
    assert resp.status_code == 200

    resp = await client.get("/api/config/")
    body = resp.text
    assert secret_value not in body
    data = resp.json()
    assert data["anthropic_api_key_set"] is True
    assert data["anthropic_api_key_source"] == "db"


@pytest.mark.asyncio
async def test_env_sourced_field_rejects_patch(client, monkeypatch):
    """When the env var is set, PATCH to the same key returns 400."""
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-fromenv")
    resp = await client.patch("/api/config/", json={"anthropic_api_key": "sk-ant-other"})
    assert resp.status_code == 400
    assert "environment variable" in resp.json()["detail"].lower()


@pytest.mark.asyncio
async def test_db_sourced_field_accepts_patch(client):
    """No env → PATCH persists the value (encrypted) and updates settings live."""
    resp = await client.patch("/api/config/", json={"anthropic_api_key": "sk-ant-live"})
    assert resp.status_code == 200

    stored = await get_config_value("anthropic_api_key")
    assert stored == "sk-ant-live"
    assert settings.anthropic_api_key == "sk-ant-live"


@pytest.mark.asyncio
async def test_patch_response_includes_recomputed_first_run(client):
    """PATCH that saves a key must flip first_run → False in the same response."""
    resp = await client.get("/api/config/")
    assert resp.json()["first_run"] is True

    resp = await client.patch("/api/config/", json={"anthropic_api_key": "sk-ant-abc"})
    assert resp.status_code == 200
    assert resp.json()["first_run"] is False

    # Switching default provider to one without a key flips it back.
    resp = await client.patch("/api/config/", json={"default_provider": "openai"})
    assert resp.status_code == 200
    assert resp.json()["first_run"] is True


@pytest.mark.asyncio
async def test_empty_string_rejected(client):
    """Empty string key value → 400 with the documented message."""
    resp = await client.patch("/api/config/", json={"anthropic_api_key": ""})
    assert resp.status_code == 400
    assert "use null to clear" in resp.json()["detail"].lower()


@pytest.mark.asyncio
async def test_whitespace_only_key_rejected(client):
    """Whitespace-only value collapses to empty after trim → 400."""
    resp = await client.patch("/api/config/", json={"anthropic_api_key": "   \n\t"})
    assert resp.status_code == 400


@pytest.mark.asyncio
async def test_key_stored_value_is_trimmed(client):
    """Trailing newlines from a pasted key are stripped before storage."""
    resp = await client.patch("/api/config/", json={"anthropic_api_key": "  sk-ant-trimmed\n"})
    assert resp.status_code == 200
    assert await get_config_value("anthropic_api_key") == "sk-ant-trimmed"


@pytest.mark.asyncio
async def test_explicit_null_clears_key(client):
    """Explicit null in the request body deletes the DB row."""
    await client.patch("/api/config/", json={"anthropic_api_key": "sk-ant-zzz"})
    assert await get_config_value("anthropic_api_key") == "sk-ant-zzz"

    resp = await client.patch("/api/config/", json={"anthropic_api_key": None})
    assert resp.status_code == 200
    assert await get_config_value("anthropic_api_key") is None
    assert resp.json()["anthropic_api_key_set"] is False


@pytest.mark.asyncio
async def test_omitted_field_is_noop(client):
    """Field absent from the body leaves the stored value alone."""
    await client.patch("/api/config/", json={"anthropic_api_key": "sk-ant-stable"})
    resp = await client.patch("/api/config/", json={"default_iterations": 5})
    assert resp.status_code == 200
    assert await get_config_value("anthropic_api_key") == "sk-ant-stable"


@pytest.mark.asyncio
async def test_first_run_true_when_no_anthropic_key(client):
    resp = await client.get("/api/config/")
    assert resp.json()["first_run"] is True


@pytest.mark.asyncio
async def test_first_run_false_after_key_set(client):
    await client.patch("/api/config/", json={"anthropic_api_key": "sk-ant-val"})
    resp = await client.get("/api/config/")
    assert resp.json()["first_run"] is False


def _write_dotenv(monkeypatch, tmp_path, text: str) -> None:
    path = tmp_path / "test.env"
    path.write_text(text, encoding="utf-8")
    monkeypatch.setattr(config_module, "ENV_FILE", str(path))


@pytest.mark.asyncio
async def test_first_run_false_when_key_loaded_from_dotenv(client, monkeypatch, tmp_path):
    """A key set only in `.env` (not exported to the process environment)
    counts as configured, with the source reported as `env`."""
    _write_dotenv(monkeypatch, tmp_path, "anthropic_api_key=sk-ant-from-dotenv\n")
    monkeypatch.setattr(settings, "anthropic_api_key", "sk-ant-from-dotenv")
    resp = await client.get("/api/config/")
    data = resp.json()
    assert data["first_run"] is False
    assert data["anthropic_api_key_set"] is True
    assert data["anthropic_api_key_source"] == "env"


# ---------------------------------------------------------------------------
# BB-77 (D12): a key from the process env or from `.env` is read-only, and the
# config routes and the startup hydration agree on where a key comes from.
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_a_dotenv_key_rejects_patch_and_beats_a_db_copy(client, monkeypatch, tmp_path):
    """BB-77: a `.env` key could be replaced through the API, and the DB copy
    then won. Now it is read-only like an env var, and a DB row saved before
    the fix doesn't change the reported source."""
    _write_dotenv(monkeypatch, tmp_path, "ANTHROPIC_API_KEY=sk-ant-from-dotenv\n")
    monkeypatch.setattr(settings, "anthropic_api_key", "sk-ant-from-dotenv")
    await set_config_value("anthropic_api_key", "sk-ant-old-db-copy", encrypted=True)

    resp = await client.patch("/api/config/", json={"anthropic_api_key": "sk-ant-other"})
    assert resp.status_code == 400
    assert ".env" in resp.json()["detail"]
    resp = await client.patch("/api/config/", json={"anthropic_api_key": None})
    assert resp.status_code == 400

    assert settings.anthropic_api_key == "sk-ant-from-dotenv"
    assert (await client.get("/api/config/")).json()["anthropic_api_key_source"] == "env"


@pytest.mark.asyncio
async def test_a_blank_dotenv_key_is_not_a_source(client, monkeypatch, tmp_path):
    _write_dotenv(monkeypatch, tmp_path, "ANTHROPIC_API_KEY=\nOTHER=x\n")
    resp = await client.patch("/api/config/", json={"anthropic_api_key": "sk-ant-db"})
    assert resp.status_code == 200
    assert (await client.get("/api/config/")).json()["anthropic_api_key_source"] == "db"


@pytest.mark.asyncio
async def test_a_settings_value_with_no_source_is_not_reported_as_env(client, monkeypatch):
    """The old fallback called any in-memory value `env` while PATCH still
    accepted it. Without env, `.env` or a DB row there is no source."""
    monkeypatch.setattr(settings, "anthropic_api_key", "sk-ant-in-memory")
    assert (await client.get("/api/config/")).json()["anthropic_api_key_source"] is None
    resp = await client.patch("/api/config/", json={"anthropic_api_key": "sk-ant-db"})
    assert resp.status_code == 200
    assert (await client.get("/api/config/")).json()["anthropic_api_key_source"] == "db"


@pytest.mark.parametrize(
    ("where", "source", "patch_status", "hydrated"),
    [
        ("env", "env", 400, "sk-ant-from-env"),
        (".env", "env", 400, "sk-ant-from-dotenv"),
        ("db", "db", 200, "sk-ant-from-db"),
    ],
)
@pytest.mark.asyncio
async def test_source_patch_and_startup_hydration_agree(
    client, monkeypatch, tmp_path, where, source, patch_status, hydrated
):
    from backend.main import _hydrate_api_keys

    await set_config_value("anthropic_api_key", "sk-ant-from-db", encrypted=True)
    if where == "env":
        monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-from-env")
        monkeypatch.setattr(settings, "anthropic_api_key", "sk-ant-from-env")
    elif where == ".env":
        _write_dotenv(monkeypatch, tmp_path, "ANTHROPIC_API_KEY=sk-ant-from-dotenv\n")
        monkeypatch.setattr(settings, "anthropic_api_key", "sk-ant-from-dotenv")

    await _hydrate_api_keys()
    assert settings.anthropic_api_key == hydrated
    assert (await client.get("/api/config/")).json()["anthropic_api_key_source"] == source
    resp = await client.patch("/api/config/", json={"anthropic_api_key": "sk-ant-new"})
    assert resp.status_code == patch_status


@pytest.mark.asyncio
async def test_first_run_false_for_ollama(client, monkeypatch):
    """Ollama is exempt from first-run because it has no API key concept."""
    monkeypatch.setattr(settings, "default_provider", "ollama")
    resp = await client.get("/api/config/")
    assert resp.json()["first_run"] is False


@pytest.mark.asyncio
async def test_config_version_is_string(client):
    resp = await client.get("/api/config/")
    assert isinstance(resp.json()["version"], str)


@pytest.mark.asyncio
async def test_config_iterations_are_integers(client):
    resp = await client.get("/api/config/")
    data = resp.json()
    assert isinstance(data["default_iterations"], int)
    assert isinstance(data["max_iteration_count"], int)
    assert data["max_iteration_count"] >= data["default_iterations"]


@pytest.mark.asyncio
async def test_config_exposes_deps_analysis_enabled(client):
    """The wizard's Dependencies step needs to know the kill switch state
    before offering an upload that the run endpoint would then reject."""
    resp = await client.get("/api/config/")
    assert isinstance(resp.json()["deps_analysis_enabled"], bool)


def test_api_key_fields_in_sync_with_request_model():
    """API_KEY_FIELDS and UpdateConfigRequest must declare the same providers.

    Catches the drift case where someone adds a provider to the hydration
    map but forgets the matching PATCH body field (or vice versa).
    """
    from backend.config import API_KEY_FIELDS
    from backend.routes.config import UpdateConfigRequest

    map_keys = {db_key for _env, db_key in API_KEY_FIELDS.values()}
    model_keys = {name for name in UpdateConfigRequest.model_fields if name.endswith("_api_key")}
    assert map_keys == model_keys, (
        f"API_KEY_FIELDS and UpdateConfigRequest diverged: "
        f"only in map={map_keys - model_keys}, only in model={model_keys - map_keys}"
    )


@pytest.mark.asyncio
async def test_config_exposes_aws_fields(client, monkeypatch):
    """GET /api/config/ must include aws_region and aws_profile."""
    monkeypatch.setattr(settings, "aws_region", "eu-west-1")
    monkeypatch.setattr(settings, "aws_profile", "myprofile")
    resp = await client.get("/api/config/")
    data = resp.json()
    assert data["aws_region"] == "eu-west-1"
    assert data["aws_profile"] == "myprofile"


@pytest.mark.asyncio
async def test_config_patch_aws_region_and_profile(client, monkeypatch):
    """PATCH updates aws_region and aws_profile in settings."""
    monkeypatch.setattr(settings, "aws_region", "")
    monkeypatch.setattr(settings, "aws_profile", "")
    resp = await client.patch(
        "/api/config/",
        json={"aws_region": "us-west-2", "aws_profile": "prod"},
    )
    assert resp.status_code == 200
    assert settings.aws_region == "us-west-2"
    assert settings.aws_profile == "prod"


# ---------------------------------------------------------------------------
# BB-133: PATCH /api/config validates what it stores
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("model", ["", "   "])
@pytest.mark.asyncio
async def test_config_patch_rejects_a_blank_model(client, monkeypatch, model):
    monkeypatch.setattr(settings, "default_model", "claude-keep")

    resp = await client.patch("/api/config/", json={"model": model})

    assert resp.status_code == 422
    assert settings.default_model == "claude-keep"


@pytest.mark.parametrize("url", ["file:///etc/passwd", "localhost:11434", "http://", "ftp://x"])
@pytest.mark.asyncio
async def test_config_patch_rejects_a_non_http_ollama_url_and_changes_nothing(
    client, monkeypatch, url
):
    monkeypatch.setattr(settings, "ollama_base_url", "http://localhost:11434")
    monkeypatch.setattr(settings, "default_iterations", 3)

    resp = await client.patch(
        "/api/config/", json={"ollama_base_url": url, "default_iterations": 7}
    )

    assert resp.status_code == 422
    assert settings.ollama_base_url == "http://localhost:11434"
    assert settings.default_iterations == 3


@pytest.mark.asyncio
async def test_config_patch_accepts_the_current_ollama_url_even_without_a_scheme(
    client, monkeypatch
):
    """Settings re-sends the GET value on every save; an env value without a
    scheme must not make every save fail."""
    monkeypatch.setattr(settings, "ollama_base_url", "ollama:11434")

    resp = await client.patch(
        "/api/config/", json={"ollama_base_url": "ollama:11434", "default_iterations": 4}
    )

    assert resp.status_code == 200
    assert settings.default_iterations == 4


@pytest.mark.asyncio
async def test_config_patch_accepts_a_new_https_ollama_url(client, monkeypatch):
    monkeypatch.setattr(settings, "ollama_base_url", "http://localhost:11434")

    resp = await client.patch("/api/config/", json={"ollama_base_url": " https://ollama.lan "})

    assert resp.status_code == 200
    assert settings.ollama_base_url == "https://ollama.lan"


@pytest.mark.parametrize("region", ["../etc", "us-east-1/evil", "US-EAST-1", "east"])
@pytest.mark.asyncio
async def test_config_patch_rejects_a_path_like_aws_region(client, monkeypatch, region):
    monkeypatch.setattr(settings, "aws_region", "")

    resp = await client.patch("/api/config/", json={"aws_region": region})

    assert resp.status_code == 422
    assert settings.aws_region == ""


@pytest.mark.parametrize("region", ["", "us-gov-west-1", "ap-southeast-2"])
@pytest.mark.asyncio
async def test_config_patch_accepts_region_names_and_blank(client, monkeypatch, region):
    monkeypatch.setattr(settings, "aws_region", "eu-west-1")

    resp = await client.patch("/api/config/", json={"aws_region": region})

    assert resp.status_code == 200
    assert settings.aws_region == region


@pytest.mark.asyncio
async def test_test_provider_rejects_a_non_http_ollama_url(client, monkeypatch):
    monkeypatch.setattr(settings, "ollama_base_url", "http://localhost:11434")

    resp = await client.post(
        "/api/config/test-provider", json={"provider": "ollama", "ollama_base_url": "file:///x"}
    )

    assert resp.status_code == 422
