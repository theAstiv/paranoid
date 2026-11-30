"""Config read/write endpoint — returns and optionally updates a safe subset of settings."""

import hmac
import logging
import re
from typing import Annotated, Literal
from urllib.parse import urlparse

from fastapi import APIRouter, Depends, Header, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field, SecretStr, field_validator

from backend.auth.dependencies import get_current_user
from backend.config import API_KEY_FIELDS, VERSION, env_key_source, settings
from backend.db.crud import (
    delete_config_value,
    get_config_value,
    set_config_value,
)
from backend.providers.healthcheck import (
    ProbeResult,
    ping_anthropic,
    ping_bedrock,
    ping_ollama,
    ping_openai,
    rate_limit_check,
)
from backend.routes._helpers import FAST_MODEL_FIELDS, get_api_key
from backend.security.rate_limit import _get_client_ip
from backend.security.source_key import PATDecryptionError


logger = logging.getLogger(__name__)

router = APIRouter(prefix="/config", tags=["config"])


# Shared across UpdateConfigRequest.default_provider and
# TestProviderRequest.provider — keep as one source of truth so a new
# provider lands in both places at once.
ProviderName = Literal["anthropic", "openai", "ollama", "bedrock"]


async def _api_key_source(provider: str) -> str | None:
    """Return ``"env"``, ``"db"``, or ``None`` for a provider's current key source.

    ``"env"`` covers a key set only in `.env` too: like a real env var it is
    read-only and beats a DB copy (D12, BB-77). The DB copy, if any, is unused.
    """
    if provider not in API_KEY_FIELDS:
        return None  # bedrock and ollama have no API key concept
    env_name, db_key = API_KEY_FIELDS[provider]
    if env_key_source(env_name) is not None:
        return "env"
    try:
        value = await get_config_value(db_key)
    except PATDecryptionError:
        # Stored ciphertext cannot be decrypted under the active key. Treat
        # as unset so the UI surfaces the first-run state rather than a
        # silent half-broken config.
        logger.warning(f"Decryption failed for config key {db_key!r} — returning unset.")
        return None
    if value:
        return "db"
    return None


async def _is_first_run() -> bool:
    """True when the default provider has no usable API key (live-read).

    Ollama is exempt — it has no API key concept and its base URL may point
    at a server not yet running. Users can verify via test-connection.

    Delegates to `_api_key_source` rather than re-deriving the same
    env/db/settings precedence, so the two can't drift out of sync.
    """
    if settings.default_provider in ("ollama", "bedrock"):
        return False
    return await _api_key_source(settings.default_provider) is None


async def _config_payload() -> dict:
    """Serialise the current settings into the public config shape."""
    anthropic_source = await _api_key_source("anthropic")
    openai_source = await _api_key_source("openai")
    return {
        "version": VERSION,
        "default_provider": settings.default_provider,
        # Kept for backwards-compat with older frontend code that reads `provider`
        "provider": settings.default_provider,
        "model": settings.default_model,
        "fast_model": settings.fast_model,
        "fast_model_openai": settings.fast_model_openai,
        "fast_model_bedrock": settings.fast_model_bedrock,
        "fast_model_ollama": settings.fast_model_ollama,
        "default_iterations": settings.default_iterations,
        "max_iteration_count": settings.max_iteration_count,
        "min_iteration_count": settings.min_iteration_count,
        "ollama_base_url": settings.ollama_base_url,
        "aws_region": settings.aws_region,
        "aws_profile": settings.aws_profile,
        "log_level": settings.log_level,
        "similarity_threshold": settings.similarity_threshold,
        "dedup_saturation_threshold": settings.dedup_saturation_threshold,
        "min_iterations": settings.min_iterations,
        "deps_analysis_enabled": settings.deps_analysis_enabled,
        "registration": settings.paranoid_registration,
        # Presence + source of each provider key (never the value itself).
        "anthropic_api_key_set": anthropic_source is not None,
        "anthropic_api_key_source": anthropic_source,
        "openai_api_key_set": openai_source is not None,
        "openai_api_key_source": openai_source,
        "first_run": await _is_first_run(),
        # Indicates whether callers need X-Config-Secret to use PATCH /config.
        # Never exposes the secret value itself.
        "config_secret_required": bool(settings.config_secret),
    }


@router.get("/")
async def get_config(_user: Annotated[dict, Depends(get_current_user)]) -> JSONResponse:
    """Return current application configuration.

    API keys are never included in the response. Needs a signed-in user when
    auth is on (provider, model, AWS profile and key sources aren't public).
    """
    return JSONResponse(content=await _config_payload())


# AWS region names: "us-east-1", "eu-central-1", "us-gov-west-1", ... A value
# like "../x" or "us-east-1/evil" ends up in the Bedrock endpoint host (BB-133).
_AWS_REGION_RE = re.compile(r"^[a-z]{2}(-[a-z]+)+-\d+$")


def _check_aws_region(value: str | None) -> str | None:
    """None/"" pass (boto3 resolves the region itself); else a region name."""
    if value is None:
        return None
    value = value.strip()
    if value and not _AWS_REGION_RE.match(value):
        raise ValueError(f"'{value}' is not an AWS region name (e.g. us-east-1)")
    return value


def _check_http_url(value: str, field: str) -> str:
    """422 unless `value` is an http(s) URL with a host (BB-133: file:// was accepted)."""
    value = value.strip()
    parsed = urlparse(value)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise HTTPException(
            status_code=422, detail=f"{field} must be an http:// or https:// URL with a host"
        )
    return value


class UpdateConfigRequest(BaseModel):
    """Mutable runtime settings. Non-key fields are in-memory only (reset on
    restart). API keys are persisted to the ``config`` DB table (encrypted)
    and survive restarts.

    Field semantics for key fields (``anthropic_api_key`` / ``openai_api_key``):
    - Omitted from body → no change.
    - Explicit ``null`` → clear the stored value.
    - Non-empty string → upsert.
    - Empty string ``""`` → rejected with 400.
    """

    default_provider: ProviderName | None = None
    model: str | None = Field(None, description="Main model identifier")
    # Fast model per provider; "" means no fast model (every step on main).
    fast_model: str | None = Field(None, description="Anthropic fast model")
    fast_model_openai: str | None = Field(None, description="OpenAI fast model")
    fast_model_bedrock: str | None = Field(None, description="Bedrock fast model")
    fast_model_ollama: str | None = Field(None, description="Ollama fast model")
    default_iterations: int | None = Field(None, ge=1, le=15)
    similarity_threshold: float | None = Field(None, ge=0.0, le=1.0)
    ollama_base_url: str | None = None
    aws_region: str | None = None
    aws_profile: str | None = None
    anthropic_api_key: SecretStr | None = None
    openai_api_key: SecretStr | None = None

    @field_validator("model")
    @classmethod
    def model_not_blank(cls, v: str | None) -> str | None:
        if v is not None and not v.strip():
            raise ValueError("model must not be blank; omit it for no change")
        return v.strip() if v is not None else None

    @field_validator("aws_region")
    @classmethod
    def region_name(cls, v: str | None) -> str | None:
        return _check_aws_region(v)


def _check_key_update(provider: str, secret: SecretStr | None) -> None:
    """400 if a PATCH to one API-key field would be refused. Runs for every key
    field before anything is applied, so a refused request changes nothing."""
    env_name, key = API_KEY_FIELDS[provider]
    source = env_key_source(env_name)
    if source == "env":
        raise HTTPException(
            status_code=400,
            detail=f"{key} is managed by environment variable {env_name}",
        )
    if source == ".env":
        raise HTTPException(
            status_code=400,
            detail=f"{key} is managed by {env_name} in the .env file",
        )
    if secret is not None and secret.get_secret_value().strip() == "":
        raise HTTPException(
            status_code=400,
            detail=f"Use null to clear {key}, or omit the field for no change.",
        )


async def _apply_key_update(provider: str, secret: SecretStr | None) -> None:
    """Apply a PATCH to one API-key field already passed by _check_key_update."""
    _, key = API_KEY_FIELDS[provider]
    if secret is None:
        await delete_config_value(key)
        setattr(settings, key, "")
        return
    # Strip so a user who pastes "sk-ant-xyz\n" gets a clean stored value.
    raw = secret.get_secret_value().strip()
    await set_config_value(key, raw, encrypted=True)
    setattr(settings, key, raw)


def _check_config_secret(x_config_secret: str | None) -> None:
    """403 unless CONFIG_SECRET is unset or the caller supplied it."""
    if settings.config_secret and not hmac.compare_digest(
        x_config_secret or "", settings.config_secret
    ):
        raise HTTPException(
            status_code=403,
            detail="X-Config-Secret header is missing or incorrect.",
        )


def _require_config_writer(user: dict, x_config_secret: str | None, what: str) -> None:
    """403 unless the caller could set this value through PATCH /config: the
    CONFIG_SECRET holder and, with auth on, an unscoped instance admin."""
    _check_config_secret(x_config_secret)
    if settings.paranoid_require_auth and (not user.get("is_admin") or user.get("pat_project_id")):
        raise HTTPException(
            status_code=403,
            detail=f"{what} requires an instance admin.",
        )


@router.patch("/")
async def update_config(
    body: UpdateConfigRequest,
    user: Annotated[dict, Depends(get_current_user)],
    x_config_secret: str | None = Header(default=None),
) -> JSONResponse:
    """Mutate a subset of runtime settings without restarting the backend.

    Non-key fields are in-memory only (they reset on next restart). API keys
    are persisted to the ``config`` table (encrypted) and survive restarts.

    Security: with PARANOID_REQUIRE_AUTH=false every caller is the instance
    admin, suitable for local and single-user Docker deployments. With auth on
    the caller must be an unscoped instance admin. Independently, setting
    CONFIG_SECRET requires a matching X-Config-Secret header (403 otherwise).

    Cross-origin write protection is enforced by the CSRFMiddleware — see
    ``ALLOWED_ORIGINS``.
    """
    _require_config_writer(user, x_config_secret, "Changing the instance configuration")
    # model_fields_set — not `is not None` — because key fields need three
    # distinct outcomes: omitted (no change), explicit null (clear), and
    # non-empty string (upsert). The is-not-None pattern used for other
    # fields collapses omitted and null into one branch.
    fields_set = body.model_fields_set
    key_updates = [
        (provider, getattr(body, key))
        for provider, (_, key) in API_KEY_FIELDS.items()
        if key in fields_set
    ]
    for provider, secret in key_updates:
        _check_key_update(provider, secret)
    ollama_url = body.ollama_base_url.strip() if body.ollama_base_url is not None else None
    # Settings re-sends the current value on every save; only a change is
    # checked, so a value set through the environment never blocks a save.
    if ollama_url is not None and ollama_url != settings.ollama_base_url:
        ollama_url = _check_http_url(ollama_url, "ollama_base_url")

    if body.default_provider is not None:
        settings.default_provider = body.default_provider  # type: ignore[assignment]
    if body.model is not None:
        settings.default_model = body.model
    for field in FAST_MODEL_FIELDS.values():
        value = getattr(body, field)
        if value is not None:
            setattr(settings, field, value.strip())
    if body.default_iterations is not None:
        settings.default_iterations = body.default_iterations
    if body.similarity_threshold is not None:
        settings.similarity_threshold = body.similarity_threshold
    if ollama_url is not None:
        settings.ollama_base_url = ollama_url
    if body.aws_region is not None:
        settings.aws_region = body.aws_region
    if body.aws_profile is not None:
        settings.aws_profile = body.aws_profile

    for provider, secret in key_updates:
        await _apply_key_update(provider, secret)

    return JSONResponse(content=await _config_payload())


class TestProviderRequest(BaseModel):
    """One-shot provider liveness probe. Body key overrides stored key."""

    provider: ProviderName
    api_key: SecretStr | None = None
    model: str | None = None
    # Only used when provider == "ollama"; falls back to settings if absent.
    ollama_base_url: str | None = None
    # Only used when provider == "bedrock"; fall back to settings if absent.
    aws_region: str | None = None
    aws_profile: str | None = None

    @field_validator("aws_region")
    @classmethod
    def region_name(cls, v: str | None) -> str | None:
        return _check_aws_region(v)


def _resolve_probe_key(provider: str, body_key: SecretStr | None) -> str:
    """Body > settings (env → DB hydrated at boot + kept live by PATCH).

    Returns an empty string when no key is available so callers can do a
    single ``if not key`` check. Ollama is exempt and never reaches here.
    """
    if body_key is not None:
        return body_key.get_secret_value().strip()
    return (get_api_key(provider) or "").strip()


@router.post("/test-provider")
async def test_provider(
    body: TestProviderRequest,
    request: Request,
    user: Annotated[dict, Depends(get_current_user)],
    x_config_secret: Annotated[str | None, Header()] = None,  # noqa: PT028 - route, not a test
) -> JSONResponse:
    """Liveness probe for a provider. Always returns 200 with ``ok`` bool
    (unless rate-limited → 429). Never logs or echoes the supplied key.

    Requires a login when auth is on. Probing an Ollama URL other than the
    configured one makes the server fetch an address the caller chose, and a
    different AWS profile or region makes it load credentials the operator
    didn't pick (BB-20), so either is allowed only for a caller who could set it
    anyway: the CONFIG_SECRET holder and, with auth on, an unscoped instance
    admin. Checked before the rate limiter so a refused request costs nothing
    and contacts nothing.
    """
    if (
        body.provider == "ollama"
        and body.ollama_base_url
        and body.ollama_base_url != settings.ollama_base_url
    ):
        _require_config_writer(user, x_config_secret, "Testing a different Ollama URL")
        _check_http_url(body.ollama_base_url, "ollama_base_url")
    if body.provider == "bedrock" and (
        (body.aws_region is not None and body.aws_region != settings.aws_region)
        or (body.aws_profile is not None and body.aws_profile != settings.aws_profile)
    ):
        _require_config_writer(user, x_config_secret, "Testing a different AWS profile or region")

    # With auth off every caller resolves to the same anonymous admin, so the
    # user id can't tell them apart; fall back to the client IP.
    limit_key = (
        f"user:{user['id']}" if settings.paranoid_require_auth else f"ip:{_get_client_ip(request)}"
    )
    retry_after = await rate_limit_check(limit_key)
    if retry_after is not None:
        retry_s = max(1, int(retry_after))
        raise HTTPException(
            status_code=429,
            detail=f"Too many test-connection requests. Try again in {retry_s}s.",
        )

    if body.provider == "ollama":
        base_url = body.ollama_base_url or settings.ollama_base_url
        result = await ping_ollama(base_url)
    elif body.provider == "bedrock":
        model = body.model or settings.default_model
        region = body.aws_region if body.aws_region is not None else settings.aws_region
        profile = body.aws_profile if body.aws_profile is not None else settings.aws_profile
        result = await ping_bedrock(model, region, profile)
    else:
        key = _resolve_probe_key(body.provider, body.api_key)
        if not key:
            result = ProbeResult(
                ok=False,
                latency_ms=0,
                error="config_error",
                message=f"No {body.provider.title()} API key available (body, env, or DB).",
            )
        elif body.provider == "anthropic":
            model = body.model or settings.default_model
            result = await ping_anthropic(key, model)
        else:  # openai
            result = await ping_openai(key, body.model)

    return JSONResponse(
        content={
            "ok": result.ok,
            "latency_ms": result.latency_ms,
            "provider": body.provider,
            "error": result.error,
            "message": result.message,
        }
    )
