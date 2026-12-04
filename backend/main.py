"""FastAPI application entry point."""

import asyncio
import ipaddress
import logging
import os
import secrets
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from urllib.parse import urlparse

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from backend.config import API_KEY_FIELDS, VERSION, env_key_source, settings
from backend.db.connection import DatabaseDirectoryError, db
from backend.db.crud import delete_config_value, fail_interrupted_runs, get_config_value
from backend.db.crud_activity import notify_users
from backend.db.crud_live_runs import fail_interrupted_sources, sweep_stale_runs
from backend.db.crud_projects import list_members as list_project_members
from backend.db.crud_staleness import (
    claim_stale_notification,
    find_stale_models,
    release_stale_notification,
)
from backend.db.seed import load_all_seeds
from backend.routes.analyze import router as analyze_router
from backend.routes.auth import router as auth_router
from backend.routes.comments import router as comments_router
from backend.routes.config import router as config_router
from backend.routes.context_diagram import router as context_diagram_router
from backend.routes.dashboard import router as dashboard_router
from backend.routes.diff import router as diff_router
from backend.routes.export import router as export_router
from backend.routes.models import router as models_router
from backend.routes.notifications import router as notifications_router
from backend.routes.projects import router as projects_router
from backend.routes.scoring import router as scoring_router
from backend.routes.sources import router as sources_router
from backend.routes.threats import router as threats_router
from backend.routes.versions import router as versions_router
from backend.security.cors import parse_cors_origins
from backend.security.csrf import CSRFMiddleware, parse_allowed_origins
from backend.security.headers import SecurityHeadersMiddleware
from backend.security.source_key import PATDecryptionError


# Configure logging
logging.basicConfig(
    level=settings.log_level.upper(),
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
)
logger = logging.getLogger(__name__)


async def _bootstrap_admin_if_needed() -> None:
    """Create the initial admin user when the users table is empty.

    Guards:
    - Runs only if user_count() == 0 (no users in DB yet).
    - If PARANOID_ADMIN_PASSWORD is set, uses that password; otherwise
      generates a random password and logs it once with a rotate reminder.
    - Never overwrites an existing user on subsequent restarts.
    """
    from backend.auth.passwords import hash_password
    from backend.db.crud_auth import create_user, user_count

    if await user_count() > 0:
        return

    password = settings.paranoid_admin_password or secrets.token_urlsafe(16)
    if not settings.paranoid_admin_password:
        logger.warning(
            f"PARANOID_ADMIN_PASSWORD not set — generated admin password: {password!r}. "
            "Rotate this via Settings UI after first login."
        )

    await create_user(
        username="admin",
        email="admin@paranoid.local",
        password_hash=hash_password(password),
        display_name="Administrator",
        is_admin=True,
    )
    logger.info("Created initial admin user (username: admin)")


async def _hydrate_api_keys() -> None:
    """Load API keys saved through Settings from the config table into settings.

    Only for keys the environment doesn't set: a key from the process env or
    from `.env` wins, by the same test the config routes use (env_key_source,
    D12). A decryption failure (rotated CONFIG_SECRET, corrupt row) is logged
    and the field is left empty, so the user sees the first-run banner rather
    than a silent half-broken state.
    """
    for env_name, key in API_KEY_FIELDS.values():
        if env_key_source(env_name) is not None:
            continue
        try:
            stored = await get_config_value(key)
        except PATDecryptionError:
            logger.warning(
                f"Decryption failed for DB config key {key!r} — "
                "leaving field unset. Re-enter the credential in Settings."
            )
            try:
                await delete_config_value(key)
                logger.info(f"Removed stale ciphertext for {key!r} from config table.")
            except Exception as del_exc:
                logger.warning(f"Could not remove stale ciphertext for {key!r}: {del_exc}")
            continue
        if stored:
            setattr(settings, key, stored)
            logger.info(f"Loaded {key} from DB (env unset).")


def _non_tls_origins(origins: list[str]) -> list[str]:
    """Return the ``http://`` origins whose host isn't loopback.

    The refresh cookie is ``Secure``. Browsers drop it on plain HTTP, except
    that Chrome and Firefox treat localhost and loopback addresses as secure.
    """
    found = []
    for origin in origins:
        parsed = urlparse(origin)
        if parsed.scheme != "http":
            continue
        host = (parsed.hostname or "").lower()
        if host == "localhost" or host.endswith(".localhost"):
            continue
        try:
            if ipaddress.ip_address(host).is_loopback:
                continue
        except ValueError:
            pass
        found.append(origin)
    return found


def _warn_if_refresh_cookie_is_dropped(origins: list[str]) -> None:
    """With auth on, warn when users would be signed out every 15 minutes."""
    if not settings.paranoid_require_auth:
        return
    plain = _non_tls_origins(origins)
    if plain:
        logger.warning(
            "PARANOID_REQUIRE_AUTH=true but ALLOWED_ORIGINS has plain-HTTP origin(s) "
            f"{', '.join(plain)}. The refresh cookie is Secure, so browsers drop it there "
            "and users are signed out when their 15-minute access token expires. "
            "Serve Paranoid over HTTPS (or use localhost). See docs/authentication.md."
        )


def _warn_if_rate_limits_share_one_ip() -> None:
    """With auth on behind a proxy and no TRUSTED_PROXIES, everyone is one IP."""
    if not settings.paranoid_require_auth or settings.trusted_proxies.strip():
        return
    logger.warning(
        "PARANOID_REQUIRE_AUTH=true and TRUSTED_PROXIES is empty. If Paranoid is "
        "behind a reverse proxy, every user's requests come from the proxy's address "
        "and share one rate-limit bucket (10 logins and 5 pipeline runs a minute for "
        "the whole team). Set TRUSTED_PROXIES to the proxy's IP or CIDR. See "
        "docs/configuration.md."
    )


async def _run_staleness_check() -> None:
    """Find stale threat models and notify project members."""
    stale = await find_stale_models()
    if not stale:
        return
    notified = 0
    for model in stale:
        members = await list_project_members(model["project_id"])
        user_ids = [m["user_id"] for m in members]
        if not user_ids:
            continue
        # Another loop (a second worker, or an overlapping check) may have
        # announced this episode since the SELECT: the claim is the arbiter.
        claimed_at = await claim_stale_notification(model["id"], model["updated_at"])
        if claimed_at is None:
            continue
        try:
            await notify_users(
                user_ids,
                notification_type="model_stale",
                title=f'Threat model "{model["title"]}" hasn\'t been updated in {model["days_stale"]} days',
                entity_type="model",
                entity_id=model["id"],
            )
        except Exception as exc:
            logger.warning(f"Failed to send staleness notifications for {model['id']}: {exc}")
            await release_stale_notification(model["id"], claimed_at)
            continue
        notified += 1
    logger.info(
        f"Staleness check: {len(stale)} stale models not yet announced, notified for {notified}"
    )


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    """Application lifespan context manager."""
    logger.info("Starting Paranoid application")
    logger.info(f"Database path: {settings.db_path}")
    logger.info(f"Default provider: {settings.default_provider}")
    logger.info(f"Default model: {settings.default_model}")

    # Initialize database connection and schema (creates the data directory)
    try:
        await db.initialize(settings.db_path)
    except DatabaseDirectoryError:
        # connection.py has logged why and how to fix it. Raising here would
        # bury that line under Starlette's ~100-line startup traceback on every
        # Docker restart (BB-141); exit with a status instead.
        for handler in logging.getLogger().handlers:
            handler.flush()
        os._exit(1)

    # Run rows whose heartbeat stopped are leftovers of a stop or crash (their
    # task is gone): fail them and their models. A run of another live server on
    # this database keeps its heartbeat and is left alone, and so is its model.
    # The fallback below covers models left 'in_progress' with no run row at all
    # (a database from before 0019).
    stale_runs = await sweep_stale_runs()
    if stale_runs:
        logger.warning("Marked %d run(s) interrupted: the server stopped under them", stale_runs)
    interrupted = await fail_interrupted_runs()
    if interrupted:
        logger.warning(
            "Marked %d model(s) failed: their run was still in progress when the server stopped",
            interrupted,
        )
    # The same for code sources left queued/cloning/indexing (review A5).
    stuck_sources = await fail_interrupted_sources()
    if stuck_sources:
        logger.warning(
            "Marked %d code source(s) failed: indexing was in progress when the server stopped",
            stuck_sources,
        )

    await _hydrate_api_keys()

    # Load seed patterns
    await load_all_seeds()

    # Link flows/boundaries/threats saved before migration 0013 to their assets.
    from backend.db.component_links import backfill_component_links

    await backfill_component_links()

    from backend.db.maestro_tags import backfill_maestro_tags

    await backfill_maestro_tags()

    # Bootstrap the initial admin user (runs only when users table is empty).
    await _bootstrap_admin_if_needed()

    # Clean up expired / revoked sessions from previous runs.
    from backend.db.crud_auth import cleanup_expired_sessions

    await cleanup_expired_sessions()

    # Warn loudly when authentication is disabled so operators are aware.
    if not settings.paranoid_require_auth:
        logger.warning(
            "PARANOID_REQUIRE_AUTH is not set — authentication is DISABLED. "
            "All requests are treated as instance admin. "
            "Set PARANOID_REQUIRE_AUTH=true to enforce login."
        )
    _warn_if_refresh_cookie_is_dropped(_allowed_origins)
    _warn_if_rate_limits_share_one_ip()

    # Background task: clean up sessions every 24 h.
    async def _session_gc_loop() -> None:
        while True:
            await asyncio.sleep(86_400)
            try:
                await cleanup_expired_sessions()
                logger.debug("Session GC completed")
            except Exception as exc:
                logger.warning(f"Session GC error: {exc}")

    _gc_task = asyncio.create_task(_session_gc_loop())

    # Background task: check for stale threat models daily.
    async def _staleness_check_loop() -> None:
        await asyncio.sleep(60)  # let startup finish
        while True:
            try:
                await _run_staleness_check()
            except Exception as exc:
                logger.warning(f"Staleness check error: {exc}")
            await asyncio.sleep(86_400)

    _staleness_task = asyncio.create_task(_staleness_check_loop())

    from backend.pipeline.live_runs import sweep_loop

    _sweep_task = asyncio.create_task(sweep_loop())

    yield

    _sweep_task.cancel()
    try:
        await _sweep_task
    except asyncio.CancelledError:
        pass
    _staleness_task.cancel()
    try:
        await _staleness_task
    except asyncio.CancelledError:
        pass
    _gc_task.cancel()
    try:
        await _gc_task
    except asyncio.CancelledError:
        pass

    # Runs are background tasks now; stop them while the DB is still open so
    # each can mark its model failed instead of leaving it 'in_progress'.
    from backend.pipeline.live_runs import cancel_all_runs

    await cancel_all_runs()

    # Close database connection
    await db.close()
    logger.info("Shutting down Paranoid application")


# Create FastAPI application
app = FastAPI(
    title="Paranoid",
    description="Open-source, self-hosted, iterative threat modeling powered by LLMs",
    version=VERSION,
    lifespan=lifespan,
)

# Middleware stack. FastAPI/Starlette runs the LAST-added middleware outermost,
# so we add security headers first, CSRF second, and CORS last — CORS runs on
# the way out of every response (including CSRF 403s), keeping cross-origin
# errors visible as structured JSON rather than blank "CORS error" messages.

# Security headers — injected on every response regardless of status code.
app.add_middleware(SecurityHeadersMiddleware)

# CSRF — rejects mutating requests whose Origin/Referer is not in
# ALLOWED_ORIGINS. Pure ASGI so it doesn't buffer SSE bodies. Validation
# errors surface at startup rather than on the first blocked request.
_allowed_origins = parse_allowed_origins(settings.allowed_origins)
app.add_middleware(CSRFMiddleware, allowed_origins=_allowed_origins)
if not _allowed_origins:
    logger.warning(
        "ALLOWED_ORIGINS is empty — CSRF protection is DISABLED. "
        "Safe only for CLI-only / non-browser deployments."
    )

# CORS — configure via CORS_ORIGINS env var: "*" (default) or comma-separated
# origins, e.g. CORS_ORIGINS="https://app.example.com,https://staging.example.com".
# "*" never allows credentials (see backend/security/cors.py).
_cors_origins, _cors_credentials = parse_cors_origins(settings.cors_origins)
app.add_middleware(
    CORSMiddleware,
    allow_origins=_cors_origins,
    allow_credentials=_cors_credentials,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/health")
async def health_check() -> JSONResponse:
    """Health check endpoint."""
    return JSONResponse(
        content={
            "status": "healthy",
            "version": VERSION,
            "provider": settings.default_provider,
            "model": settings.default_model,
        }
    )


# API routers
app.include_router(auth_router, prefix="/api")
app.include_router(analyze_router, prefix="/api")
app.include_router(models_router, prefix="/api")
app.include_router(context_diagram_router, prefix="/api")
app.include_router(diff_router, prefix="/api")
app.include_router(versions_router, prefix="/api")
app.include_router(threats_router, prefix="/api")
app.include_router(export_router, prefix="/api")
app.include_router(config_router, prefix="/api")
app.include_router(sources_router, prefix="/api")
app.include_router(projects_router, prefix="/api")
app.include_router(dashboard_router, prefix="/api")
app.include_router(comments_router, prefix="/api")
app.include_router(notifications_router, prefix="/api")
app.include_router(scoring_router, prefix="/api")


@app.get("/")
async def root() -> JSONResponse:
    """Root endpoint."""
    return JSONResponse(
        content={
            "message": "Paranoid - Open-source iterative threat modeling",
            "docs": "/docs",
            "health": "/health",
        }
    )


# Mount frontend static files.
# Two-tier strategy:
#   /app/assets/*  → content-hashed filenames, cache forever (immutable)
#   /app           → index.html with Cache-Control: no-cache so browsers always
#                    revalidate after a deploy. Without this, a stale index.html
#                    references old chunk hashes that no longer exist on the server
#                    and Vite's dynamic import fails with "Failed to fetch
#                    dynamically imported module".
def resolve_frontend_dist() -> Path:
    """FRONTEND_DIST_DIR if set, else frontend/dist in the source checkout."""
    if settings.frontend_dist_dir.strip():
        return Path(settings.frontend_dist_dir.strip())
    return Path(__file__).parent.parent / "frontend" / "dist"


frontend_dist = resolve_frontend_dist()
if frontend_dist.exists():
    # Serve content-hashed assets with long-lived cache
    app.mount(
        "/app/assets",
        StaticFiles(directory=str(frontend_dist / "assets")),
        name="app-assets",
    )

    # Serve index.html with no-cache for all /app and /app/* routes so the
    # browser always revalidates after a deploy.
    # Two routes are needed:
    #   /app          — bare entry point (no trailing slash, path param is "")
    #   /app/{...}    — all nested SPA routes
    # A single {full_path:path} pattern only matches when there IS a path
    # segment after /app/, so /app itself (empty suffix) falls through to a 404
    # without the explicit second route.
    _index_response_kwargs = {
        "path": str(frontend_dist / "index.html"),
        "headers": {"Cache-Control": "no-cache, no-store, must-revalidate"},
    }

    @app.get("/app", include_in_schema=False)
    async def serve_spa_root(request: Request) -> FileResponse:
        return FileResponse(**_index_response_kwargs)

    @app.get("/app/{full_path:path}", include_in_schema=False)
    async def serve_spa(full_path: str, request: Request) -> FileResponse:
        return FileResponse(**_index_response_kwargs)

    logger.info(f"Serving frontend from {frontend_dist}")
else:
    logger.warning(f"Frontend dist not found at {frontend_dist}")
