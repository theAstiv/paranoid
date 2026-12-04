# syntax=docker/dockerfile:1
#
# Multi-stage Dockerfile for Paranoid
#
# Stages
# ──────
#   context-link-fetcher   Downloads the context-link binary from GitHub releases
#   frontend-builder       Svelte + Tailwind SPA
#   wheel-builder          Builds the paranoid-cli wheel from the source tree
#   final                  Python 3.12 runtime — serves API + static frontend
#
# Build arguments
# ───────────────
#   CONTEXT_LINK_VERSION   context-link release to download (default: 1.5.0)
#   EMBEDDING_MODEL        fastembed model to pre-bake (default: BAAI/bge-small-en-v1.5)
#
# Building without context-link (offline)
# ────────────────────────────────────────
# 1. Comment out the context-link-fetcher stage below.
# 2. Remove the COPY --from=context-link-fetcher line in the final stage.
# 3. Mount your own binary at runtime:
#      docker run -v /path/to/context-link:/app/bin/context-link:ro ...
#    or set CONTEXT_LINK_BINARY to a PATH-accessible binary.

# ─────────────────────────────────────────────────────────────────────────────
# Stage 1 — context-link binary (downloaded from GitHub releases)
# Indexes code sources and runs `context-link extract` for code context
# (web code sources and the CLI --code flag). 1.5.0 or later: Paranoid reads
# extract's schema_version 2 output.
# Release page: https://github.com/context-link-mcp/context-link/releases
# TARGETARCH is set automatically by Docker (amd64 | arm64).
# ─────────────────────────────────────────────────────────────────────────────
FROM alpine:3.20 AS context-link-fetcher

ARG CONTEXT_LINK_VERSION=1.5.0
ARG TARGETARCH

RUN apk add --no-cache curl tar && \
    curl -fsSL --retry 3 --retry-delay 5 --retry-all-errors \
        "https://github.com/context-link-mcp/context-link/releases/download/v${CONTEXT_LINK_VERSION}/context-link_${CONTEXT_LINK_VERSION}_linux_${TARGETARCH}.tar.gz" \
        -o /tmp/cl.tar.gz && \
    tar -xzf /tmp/cl.tar.gz -C /tmp && \
    install -m 755 /tmp/context-link /usr/local/bin/context-link

# ─────────────────────────────────────────────────────────────────────────────
# Stage 2 — Svelte + Tailwind frontend
# ─────────────────────────────────────────────────────────────────────────────
FROM node:20-alpine AS frontend-builder

WORKDIR /app/frontend
COPY frontend/package*.json ./
RUN npm ci
COPY frontend/ ./
RUN VITE_BASE=/app/ npm run build

# ─────────────────────────────────────────────────────────────────────────────
# Stage 3 — paranoid-cli wheel
# The final image installs this wheel (a plain, non-editable install), so it
# carries no source tree: the code runs from site-packages, as from PyPI.
# ─────────────────────────────────────────────────────────────────────────────
FROM python:3.12-slim AS wheel-builder

WORKDIR /src

# Source must be copied BEFORE building the wheel. With our
# [tool.setuptools.packages.find] config, setuptools scans the project
# directory at build time — if backend/, cli/, and seeds/ aren't present
# yet, zero packages get registered and `paranoid` (entry point) fails with
# ModuleNotFoundError at runtime.
COPY pyproject.toml README.md LICENSE ./
COPY backend/ ./backend/
COPY seeds/   ./seeds/
COPY cli/     ./cli/
RUN pip wheel --no-cache-dir --no-deps --wheel-dir /wheels .

# ─────────────────────────────────────────────────────────────────────────────
# Stage 4 — Python backend (final image)
# ─────────────────────────────────────────────────────────────────────────────
FROM python:3.12-slim AS final

# curl is required for the HEALTHCHECK
RUN apt-get update && apt-get install -y --no-install-recommends \
        curl \
        git \
    && rm -rf /var/lib/apt/lists/*

# Non-root user (uid 1000)
RUN useradd -m -u 1000 -s /bin/bash app

WORKDIR /app

# ── Application install ──────────────────────────────────────────────────────
# Non-editable (review I3): the wheel and constraints are bind-mounted, so
# neither stays in a layer. Seeds and the Semgrep rules ship as package data.
# constraints.txt pins every runtime dependency to the versions CI tested (BB-86).
RUN --mount=type=bind,from=wheel-builder,source=/wheels,target=/tmp/wheels \
    --mount=type=bind,source=constraints.txt,target=/tmp/constraints.txt \
    pip install --no-cache-dir -c /tmp/constraints.txt /tmp/wheels/paranoid_cli-*.whl

# Semgrep powers the dependency capability scanner (backend/deps/scanner.py).
# Not a pyproject.toml dependency (see SEMGREP_BINARY in config.py) so it can
# be swapped or omitted outside Docker; here it's installed unconditionally
# so server-side dependency analysis (POST /{model_id}/run with a manifest)
# works out of the box. Installed pinned, into its own venv rather than
# alongside paranoid-cli in the app's environment: semgrep pins a lot of shared
# transitive deps (click, jsonschema, requests, opentelemetry, ...) that a
# plain `pip install semgrep` after paranoid-cli could silently bump or downgrade
# for the app itself. SEMGREP_BINARY then points resolve_semgrep_binary() at
# it directly — no PATH search needed. Image-size impact is not yet measured
# locally (no Linux Docker daemon in dev — see .claude/rules/ci-checklist.md);
# if it's too large, this becomes an optional `paranoid:full` build variant.
ARG SEMGREP_VERSION=1.178.0
RUN python3 -m venv /opt/semgrep-venv && \
    /opt/semgrep-venv/bin/pip install --no-cache-dir "semgrep==${SEMGREP_VERSION}"
ENV SEMGREP_BINARY=/opt/semgrep-venv/bin/semgrep

# ── Built artifacts ───────────────────────────────────────────────────────────
COPY --from=frontend-builder     /app/frontend/dist ./frontend/dist
COPY --from=context-link-fetcher /usr/local/bin/context-link ./bin/context-link

# ── fastembed model pre-download ──────────────────────────────────────────────
# Bakes the embedding model (~130 MB) into the image so the first
# container startup doesn't require network access or a long wait.
# On failure (air-gapped build) the model is downloaded at first startup.
# Must match config.py's embedding_model default and the EMBEDDING_MODEL env var.
ARG EMBEDDING_MODEL=BAAI/bge-small-en-v1.5
RUN python3 -c "\
from fastembed import TextEmbedding; \
TextEmbedding('${EMBEDDING_MODEL}', cache_dir='/app/.cache/fastembed')" \
    || echo "[warn] fastembed pre-download failed — model will be fetched on first startup"

# ── Permissions ───────────────────────────────────────────────────────────────
RUN mkdir -p /app/data && \
    chown -R app:app /app/data /app/.cache /app/bin /app/frontend && \
    chmod +x /app/bin/context-link

USER app

EXPOSE 8000

# The package lives in site-packages, so its "beside the source" defaults
# (frontend/dist, bin/) don't exist: point at the copies above. context-link is
# found on PATH rather than via CONTEXT_LINK_BINARY, because docker-compose.yml
# passes CONTEXT_LINK_BINARY through (empty by default), which would mask an
# ENV set here.
ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    FASTEMBED_CACHE_PATH=/app/.cache/fastembed \
    DB_PATH=/app/data/paranoid.db \
    FRONTEND_DIST_DIR=/app/frontend/dist \
    PATH=/app/bin:${PATH}

# Extra start_period to allow DB init + seed loading on first boot.
# Exec form avoids a /bin/sh dependency — future base-image hardening
# (e.g. distroless) won't silently break the healthcheck.
# curl -f already exits non-zero on HTTP error, so || exit 1 is redundant.
HEALTHCHECK --interval=30s --timeout=10s --start-period=60s --retries=3 \
    CMD ["curl", "-f", "http://localhost:8000/health"]

CMD ["uvicorn", "backend.main:app", "--host", "0.0.0.0", "--port", "8000"]
