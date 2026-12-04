"""Threat model CRUD routes and pipeline SSE streaming."""

import asyncio
import base64
import binascii
import json
import logging
from collections.abc import AsyncGenerator
from contextlib import AsyncExitStack, asynccontextmanager
from pathlib import Path
from typing import Annotated

import aiosqlite
from fastapi import APIRouter, Depends, File, Form, Header, HTTPException, Query, UploadFile
from fastapi.responses import JSONResponse, StreamingResponse
from pydantic import ValidationError

from backend.auth.dependencies import (
    check_project_role,
    get_current_user,
    require_active_project,
    require_no_active_run,
    require_role,
    visible_project_ids,
)
from backend.code.context_link import (
    CodeContextUnavailable,
    ContextLinkNotFoundError,
    extract_code_context,
)
from backend.config import settings
from backend.db import (
    context_inputs,
    crud,
    crud_activity,
    crud_live_runs,
    crud_projects,
    kept_context,
    review_carry,
    vectors,
    versions,
)
from backend.db.component_links import (
    relink_boundary,
    relink_flow,
    try_link_model_components,
)
from backend.db.connection import db
from backend.db.gap_utils import decode_gap_summaries
from backend.db.maestro_tags import get_model_coverage, parse_categories, try_tag_model_assets
from backend.deps.analyze import (
    DEFAULT_MAX_DIRECT_DEPENDENCIES,
    count_resolvable_direct_dependencies,
    dependency_context_from_scans,
    dependency_scan_rows,
)
from backend.export.context_diagram import stored_routes
from backend.image import (
    MAX_DIAGRAMS,
    MAX_IMAGE_SIZE_BYTES,
    MAX_MERMAID_SIZE_BYTES,
    MAX_TOTAL_IMAGE_BYTES,
    MAX_TOTAL_MERMAID_BYTES,
    format_for_extension,
    image_byte_length,
    sanitize_diagram_name,
    validate_diagram_bytes,
    validate_diagram_set,
)
from backend.image.errors import DiagramValidationError
from backend.models.api import (
    AnalyzeDescriptionResponse,
    CreateAssetRequest,
    CreateFlowRequest,
    CreateModelRequest,
    CreateTrustBoundaryRequest,
    UpdateAssetRequest,
    UpdateFlowRequest,
    UpdateModelRequest,
    UpdateTrustBoundaryRequest,
)
from backend.models.dependencies import DependencyContext
from backend.models.enums import (
    DiagramFormat,
    Framework,
    ModelStatus,
    ThreatStatus,
    is_valid_model_status_transition,
)
from backend.models.extended import (
    CodeContext,
    DiagramData,
    ReusableOutputs,
    SnapshotRunConfig,
    VersionKind,
)
from backend.models.state import (
    Asset,
    AssetsList,
    DataFlow,
    FlowsList,
    ThreatsList,
    TrustBoundary,
)
from backend.pipeline import live_runs
from backend.pipeline.confidence import score_threat_confidence
from backend.pipeline.pre_flight import analyze_description_gaps
from backend.pipeline.runner import PipelineEvent, PipelineStep, run_pipeline_for_model
from backend.providers.usage import merge_run_usage
from backend.routes._helpers import (
    build_fast_provider,
    build_provider_from_record,
    model_assignee_ids,
    plural,
    resolve_provider,
)
from backend.scoring.cvss31 import to_vector_string
from backend.security.rate_limit import (
    enrichment_rate_limit,
    pipeline_rate_limit,
    write_rate_limit,
)
from backend.sources.paths import clone_dir_for, index_db_for


logger = logging.getLogger(__name__)


def _decode_json_field(value: str | None) -> dict | None:
    """Parse a JSON-encoded DB column; return None on missing or invalid input."""
    if not value:
        return None
    try:
        return json.loads(value)
    except (ValueError, TypeError):
        return None


router = APIRouter(prefix="/models", tags=["models"])

_MAX_MANIFEST_BYTES = 1024 * 1024  # 1 MB — package.json itself is never large
_MAX_LOCKFILE_BYTES = 20 * 1024 * 1024  # 20 MB — real package-lock.json files
# from large monorepos routinely exceed 1 MB
_VALID_DEPS_SOURCE_MODES = frozenset({"npm", "both"})


async def _build_diagram_data(upload: UploadFile, *, name_hint: str | None = None) -> DiagramData:
    """Build DiagramData from one uploaded file: a bounded read, then full
    content validation (Pillow for images; size/UTF-8 for Mermaid).

    The bounded read (`upload.read(cap + 1)`) protects this handler's own
    memory use — Starlette has already received the whole request and
    spooled it to a temp file before this handler runs, so it doesn't stop
    an oversize request early, only how much of it this function holds at
    once. `validate_diagram_bytes` is CPU-bound (Pillow decode), so it runs
    via `asyncio.to_thread` rather than blocking the event loop.
    """
    filename = upload.filename or "diagram"
    try:
        diagram_format = format_for_extension(filename)
    except DiagramValidationError as e:
        raise HTTPException(status_code=422, detail=str(e)) from e

    cap = (
        MAX_MERMAID_SIZE_BYTES if diagram_format == DiagramFormat.MERMAID else MAX_IMAGE_SIZE_BYTES
    )
    raw = await upload.read(cap + 1)
    if len(raw) > cap:
        raise HTTPException(
            status_code=413,
            detail=f"'{filename}' exceeds the {cap} byte limit for its type",
        )

    try:
        await asyncio.to_thread(validate_diagram_bytes, filename, raw)
    except DiagramValidationError as e:
        raise HTTPException(status_code=422, detail=str(e)) from e

    name = sanitize_diagram_name(name_hint or Path(filename).stem)

    if diagram_format == DiagramFormat.MERMAID:
        return DiagramData(
            format=DiagramFormat.MERMAID,
            source_path=filename,
            mermaid_source=raw.decode("utf-8"),
            name=name,
        )

    media_type = "image/jpeg" if diagram_format == DiagramFormat.JPEG else "image/png"
    return DiagramData(
        format=diagram_format,
        source_path=filename,
        base64_data=base64.b64encode(raw).decode("ascii"),
        media_type=media_type,
        size_bytes=len(raw),
        name=name,
    )


async def _build_diagrams_from_request(
    diagram: UploadFile | None,
    diagrams: list[UploadFile] | None,
    diagram_names: str | None,
) -> list[DiagramData]:
    """Build the full diagram set for a run from the request's upload fields.

    `diagram` is the deprecated singular field (kept for one release); when
    present it's merged in first (position 0). `diagrams` is the current
    multi-file field; `diagram_names` optionally labels those files (not the
    deprecated `diagram` field) — a JSON array of strings the same length as
    `diagrams`, empty strings falling back to the file's own stem.

    Returns an empty list when nothing was uploaded (the caller then
    decides whether to reuse stored diagrams). Raises HTTPException (422/413)
    for any malformed or over-limit upload, before any SSE stream opens.
    """
    diagram_files = [f for f in (diagrams or []) if f.filename]
    shim_file = diagram if diagram is not None and diagram.filename else None

    names: list[str | None] = [None] * len(diagram_files)
    if diagram_names is not None:
        try:
            parsed_names = json.loads(diagram_names)
        except json.JSONDecodeError:
            raise HTTPException(
                status_code=422, detail="'diagram_names' must be a JSON array string"
            )
        if not isinstance(parsed_names, list) or not all(isinstance(n, str) for n in parsed_names):
            raise HTTPException(
                status_code=422, detail="'diagram_names' must be a JSON array of strings"
            )
        if len(parsed_names) != len(diagram_files):
            raise HTTPException(
                status_code=422,
                detail=(
                    f"diagram_names has {len(parsed_names)} entries for {len(diagram_files)} files"
                ),
            )
        names = [n or None for n in parsed_names]

    total_uploaded = len(diagram_files) + (1 if shim_file else 0)
    if total_uploaded > MAX_DIAGRAMS:
        detail = f"Too many diagrams: {total_uploaded} uploaded"
        if shim_file:
            detail += " (including the deprecated `diagram` field)"
        detail += f"; the limit is {MAX_DIAGRAMS}."
        raise HTTPException(status_code=422, detail=detail)

    built: list[DiagramData] = []
    if shim_file:
        built.append(await _build_diagram_data(shim_file))
    for upload, name in zip(diagram_files, names, strict=True):
        built.append(await _build_diagram_data(upload, name_hint=name))

    if not built:
        return []

    try:
        return validate_diagram_set(built)
    except DiagramValidationError as e:
        raise HTTPException(status_code=422, detail=str(e)) from e


async def _persist_diagram_data(model_id: str, diagrams: list[DiagramData]) -> None:
    """Store an uploaded diagram set so it survives a page reload (Results tab).

    Unlike dependency_scans, diagrams are user input, not pipeline output —
    they're replaced here only because a new set was actually uploaded,
    never wiped by clear_model_data() on a re-run that didn't upload one
    (see crud.replace_model_diagrams's docstring). The delete-old +
    insert-new sequence is atomic (one commit) so a failed insert can't
    leave the model with no diagrams at all.
    """
    await crud.replace_model_diagrams(model_id, [crud.diagram_data_to_row(d) for d in diagrams])


async def _load_stored_diagrams_for_reuse(
    model_id: str,
) -> tuple[list[DiagramData], list[dict[str, str]]]:
    """Reconstruct a model's stored diagrams for a re-run/re-extract that
    didn't upload a new set.

    Stored rows are re-checked against today's limits — a row saved under a
    looser cap in an earlier release can now exceed a lowered one, and the
    4b-1 upload route did no content check at all (any file up to 5MB,
    unknown extensions treated as PNG), so a stored row can also be a
    corrupt file or a non-image that would otherwise get resent to a
    vision API on every re-run. A row that fails any check is skipped, not
    fatal: the rest of the set still runs. Caps and the count limit are
    applied in stored order, so earlier diagrams are kept over later ones.

    Returns (kept, skipped) — `skipped` entries have "name" and "reason",
    meant to be sent as the SSE stream's first info event.
    """
    rows = await crud.list_model_diagrams(model_id, include_image_content=True)
    if not rows:
        return [], []

    kept: list[DiagramData] = []
    skipped: list[dict[str, str]] = []
    image_total = 0
    mermaid_total = 0

    for row in rows:
        if len(kept) >= MAX_DIAGRAMS:
            skipped.append(
                {"name": row.get("name") or "diagram", "reason": "too many stored diagrams"}
            )
            continue

        try:
            diagram = crud.diagram_data_from_row(row)
        except (ValidationError, ValueError, KeyError):
            skipped.append(
                {"name": row.get("name") or "diagram", "reason": "stored row is malformed"}
            )
            continue

        if diagram.format == DiagramFormat.MERMAID:
            size = len((diagram.mermaid_source or "").encode("utf-8"))
            if size > MAX_MERMAID_SIZE_BYTES:
                skipped.append(
                    {"name": diagram.name, "reason": "exceeds the current Mermaid size limit"}
                )
                continue
            if mermaid_total + size > MAX_TOTAL_MERMAID_BYTES:
                skipped.append(
                    {"name": diagram.name, "reason": "exceeds the total Mermaid size budget"}
                )
                continue
            mermaid_total += size
        else:
            size = image_byte_length(diagram)
            if size > MAX_IMAGE_SIZE_BYTES:
                skipped.append(
                    {"name": diagram.name, "reason": "exceeds the current image size limit"}
                )
                continue
            if image_total + size > MAX_TOTAL_IMAGE_BYTES:
                skipped.append(
                    {"name": diagram.name, "reason": "exceeds the total image size budget"}
                )
                continue
            try:
                await asyncio.to_thread(
                    validate_diagram_bytes,
                    f"{diagram.name}.{diagram.format.value}",
                    base64.b64decode(diagram.base64_data or ""),
                )
            except (DiagramValidationError, ValueError, binascii.Error):
                skipped.append(
                    {"name": diagram.name, "reason": "stored image content is no longer valid"}
                )
                continue
            image_total += size

        kept.append(diagram)

    return kept, skipped


async def _parse_dependency_json_upload(
    upload: UploadFile, field_name: str, max_bytes: int
) -> dict:
    """Read and parse an uploaded package.json / package-lock.json file into
    a dict, raising 422 on anything that isn't a well-formed, size-bounded
    JSON object. Used only for user-submitted manifests — a code-source
    auto-detected manifest degrades silently instead (see
    `_detect_manifest_from_code_source`), since a malformed file in someone
    else's repo shouldn't fail the whole run.

    Accepted as a file upload (multipart File, not a plain Form field)
    deliberately: Starlette's multipart parser caps plain non-file form
    fields at 1 MB (its own 400, raised before this function ever runs) —
    a limit real package-lock.json files from large monorepos routinely
    exceed. File parts aren't subject to that per-field text cap, so this
    function enforces its own size limit instead, consistently as a 422.

    Reads at most `max_bytes + 1` rather than `upload.read()` with no
    argument: Starlette spools an oversized file part to disk during
    multipart parsing (bounded there), but an unbounded `.read()` still
    pulls the whole spooled file into one in-memory `bytes` object before
    any size check runs — an arbitrarily large upload would be fully
    buffered in RAM first. Capping the read itself means memory use stays
    bounded by `max_bytes` regardless of how large the actual upload is.
    """
    raw = await upload.read(max_bytes + 1)
    if len(raw) > max_bytes:
        raise HTTPException(
            status_code=422,
            detail=f"'{field_name}' exceeds the {max_bytes // (1024 * 1024)} MB limit "
            f"({len(raw)} bytes)",
        )
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise HTTPException(status_code=422, detail=f"'{field_name}' must be UTF-8 text")
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError:
        raise HTTPException(status_code=422, detail=f"'{field_name}' must be valid JSON")
    if not isinstance(parsed, dict):
        raise HTTPException(
            status_code=422,
            detail=f"'{field_name}' must be a JSON object, not {type(parsed).__name__}",
        )
    return parsed


def _validate_direct_dependency_count(manifest: dict, lockfile: dict | None) -> None:
    """Fail fast with a clear 422 instead of letting analyze_manifest() silently
    truncate to DEFAULT_MAX_DIRECT_DEPENDENCIES — a truncated scan run without
    warning would under-report dependency threats without the user knowing."""
    count = count_resolvable_direct_dependencies(manifest, lockfile)
    if count > DEFAULT_MAX_DIRECT_DEPENDENCIES:
        raise HTTPException(
            status_code=422,
            detail=(
                f"'dependency_manifest' resolves {count} direct dependencies; "
                f"the limit is {DEFAULT_MAX_DIRECT_DEPENDENCIES}."
            ),
        )


async def _detect_manifest_from_code_source(code_source_id: str) -> tuple[dict | None, dict | None]:
    """Offer the code source's own root package.json (+ lockfile) as the
    dependency manifest when the user didn't upload one explicitly. Reuses
    the existing clone — nothing new is fetched. Degrades to (None, None) on
    any read/parse failure (missing file, malformed JSON, oversized file):
    this is best-effort convenience, not a user-submitted input, so it must
    never fail the run the way an explicit bad upload does."""
    manifest_path = clone_dir_for(code_source_id) / "package.json"
    if not manifest_path.is_file():
        return None, None
    try:
        if manifest_path.stat().st_size > _MAX_MANIFEST_BYTES:
            return None, None
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        if not isinstance(manifest, dict):
            return None, None
    except (OSError, ValueError):
        return None, None

    lockfile: dict | None = None
    lockfile_path = clone_dir_for(code_source_id) / "package-lock.json"
    try:
        if lockfile_path.is_file() and lockfile_path.stat().st_size <= _MAX_LOCKFILE_BYTES:
            candidate = json.loads(lockfile_path.read_text(encoding="utf-8"))
            if isinstance(candidate, dict):
                lockfile = candidate
    except (OSError, ValueError):
        lockfile = None

    # Same "never fail the run" contract as above: an auto-detected manifest
    # over the direct-dependency cap doesn't get the explicit-upload 422
    # (_validate_direct_dependency_count) — it's dropped, same as a missing
    # or malformed file, rather than silently truncated deep inside
    # analyze_manifest() with no signal at all that it happened.
    if count_resolvable_direct_dependencies(manifest, lockfile) > DEFAULT_MAX_DIRECT_DEPENDENCIES:
        return None, None

    return manifest, lockfile


# ---------------------------------------------------------------------------
# CRUD endpoints
# ---------------------------------------------------------------------------


@router.post("/", status_code=201)
async def create_model(
    body: CreateModelRequest,
    user: Annotated[dict, Depends(get_current_user)],
    _rate: None = Depends(write_rate_limit),
) -> JSONResponse:
    """Create a new threat model record."""
    target_project_id = body.project_id or crud_projects.DEFAULT_PROJECT_ID
    if settings.paranoid_require_auth:
        await check_project_role(user, target_project_id, "editor")
    project = await crud_projects.get_project(target_project_id)
    require_active_project(project)

    provider_type, model_id_str = resolve_provider(
        body.provider.value if body.provider else None, body.model, project
    )
    iteration_count = (
        body.iteration_count
        or (project or {}).get("default_iterations")
        or settings.default_iterations
    )

    model_id = await crud.create_threat_model(
        title=body.title,
        description=body.description,
        provider=provider_type,
        model=model_id_str,
        framework=body.framework.value,
        iteration_count=iteration_count,
        project_id=body.project_id,
        scoring_method=body.scoring_method,
    )

    record = await crud.get_threat_model(model_id)
    await crud_activity.safe_log_activity(
        project_id=record.get("project_id") if record else None,
        user_id=user["id"],
        entity_type="model",
        entity_id=model_id,
        action="created",
        details={"title": body.title},
    )
    return JSONResponse(status_code=201, content=record)


@router.get("/")
async def list_models(
    limit: Annotated[int, Query(ge=1, le=500)] = 50,
    framework: str | None = None,
    status: str | None = None,
    project_id: str | None = None,
    *,
    user: Annotated[dict, Depends(get_current_user)],
) -> JSONResponse:
    """List threat models, optionally filtered by framework, status, or project.

    Non-admin callers only see models from projects they belong to (the same
    membership query as GET /projects). Auth off resolves to the instance admin.
    """
    project_ids = await visible_project_ids(user, project_id)
    rows = await crud.list_threat_models(
        limit=limit,
        framework=framework,
        status=status,
        project_id=project_id,
        project_ids=project_ids,
    )
    for row in rows:
        row["gap_summaries"] = decode_gap_summaries(row.get("gap_summaries"))
        row["code_summary"] = _decode_json_field(row.get("code_summary"))
    return JSONResponse(content=rows)


def _active_run_summary(active: dict | None) -> dict | None:
    return {"kind": active["kind"], "started_at": active["started_at"]} if active else None


@router.get("/{model_id}/active-run")
async def get_model_active_run(
    model_id: str,
    _authz: None = Depends(require_role("viewer", "model_id", "model")),
) -> JSONResponse:
    """The model's run or extraction in progress, if any (BB-129).

    Polled every few seconds by pages that show the model, so it returns the
    same summary as ``GET /models/{id}`` without the threat list.
    """
    if await crud.get_threat_model(model_id) is None:
        raise HTTPException(status_code=404, detail=f"Model '{model_id}' not found")
    active = await crud_live_runs.get_active_run("model", model_id)
    return JSONResponse(content={"active_run": _active_run_summary(active)})


@router.get("/{model_id}")
async def get_model(
    model_id: str,
    _authz: None = Depends(require_role("viewer", "model_id", "model")),
) -> JSONResponse:
    """Get a single threat model with its threats."""
    record = await crud.get_threat_model(model_id)
    if record is None:
        raise HTTPException(status_code=404, detail=f"Model '{model_id}' not found")

    threats = await crud.list_threats(model_id)
    record["threats"] = threats
    record["gap_summaries"] = decode_gap_summaries(record.get("gap_summaries"))
    record["code_summary"] = _decode_json_field(record.get("code_summary"))
    # Exposed as "usage" (not the raw usage_summary column name) so the
    # frontend reads the same shape here as from the live SSE event's
    # data.usage — see Results.svelte's runUsage fallback.
    record["usage"] = _decode_json_field(record.get("usage_summary"))
    active = await crud_live_runs.get_active_run("model", model_id)
    record["active_run"] = _active_run_summary(active)
    # Why a failed model failed, for a page opened after the run ended (the
    # run's final event carries it; the model row doesn't).
    record["last_run_failure"] = None
    if active is None and record.get("status") == ModelStatus.FAILED.value:
        latest = await crud_live_runs.get_latest_run("model", model_id)
        if latest is not None and latest["status"] in ("failed", "interrupted"):
            record["last_run_failure"] = await crud_live_runs.get_last_failure_message(latest["id"])
    # Results' Re-run asks "Re-extract?" first when this is true (A7).
    record["context_stale"] = await context_inputs.try_is_context_stale(record)
    return JSONResponse(content=record)


@router.patch("/{model_id}")
async def update_model(
    model_id: str,
    body: UpdateModelRequest,
    user: Annotated[dict, Depends(get_current_user)],
    _authz: None = Depends(require_role("editor", "model_id", "model")),
) -> JSONResponse:
    """Update threat model metadata."""
    record = await crud.get_threat_model(model_id)
    if record is None:
        raise HTTPException(status_code=404, detail=f"Model '{model_id}' not found")

    if body.status is not None and not is_valid_model_status_transition(
        record.get("status"), body.status.value
    ):
        raise HTTPException(
            status_code=422,
            detail=f"Cannot transition from '{record.get('status')}' to '{body.status.value}'",
        )

    await crud.update_threat_model(
        model_id,
        title=body.title,
        description=body.description,
        framework=body.framework.value if body.framework else None,
        status=body.status.value if body.status else None,
    )

    updated = await crud.get_threat_model(model_id)

    if body.status is not None and body.status.value != record.get("status"):
        await crud_activity.safe_log_activity(
            project_id=record.get("project_id"),
            user_id=user["id"],
            entity_type="model",
            entity_id=model_id,
            action="status_changed",
            details={"from": record.get("status"), "to": body.status.value},
        )
        await crud_activity.safe_notify_users(
            await model_assignee_ids(model_id, exclude=user["id"]),
            notification_type="threat_status_changed",
            title=f'Model "{(updated or {}).get("title", model_id)}" status changed to {body.status.value}',
            entity_type="model",
            entity_id=model_id,
        )

    return JSONResponse(content=updated)


@router.delete("/{model_id}", status_code=204)
async def delete_model(
    model_id: str,
    user: Annotated[dict, Depends(get_current_user)],
    _authz: None = Depends(require_role("owner", "model_id", "model")),
) -> None:
    """Delete a threat model and all associated data."""
    record = await crud.get_threat_model(model_id)
    if record is None:
        raise HTTPException(status_code=404, detail=f"Model '{model_id}' not found")
    # The delete itself refuses a model with a run in progress (atomically):
    # deleting under a live run would drop its row while the task keeps writing.
    if not await crud.delete_threat_model(model_id):
        raise HTTPException(
            status_code=409, detail="This model has a run in progress. Wait for it to finish."
        )
    await crud_activity.safe_log_activity(
        project_id=record.get("project_id"),
        user_id=user["id"],
        entity_type="model",
        entity_id=model_id,
        action="deleted",
        details={"title": record.get("title")},
    )


# ---------------------------------------------------------------------------
# Pipeline persistence helpers
# ---------------------------------------------------------------------------


async def _run_temperature(record: dict) -> float:
    """The project's default temperature, else the instance default."""
    project = await crud_projects.get_project(record.get("project_id"))
    project_temperature = (project or {}).get("default_temperature")
    return project_temperature if project_temperature is not None else settings.default_temperature


async def _stored_context(model_id: str) -> tuple[AssetsList | None, FlowsList | None]:
    """The model's saved assets and flows/boundaries, as a Re-run's seeded input.

    (None, None) when the model has no assets yet (first run, or one that
    failed before extraction): the run then extracts as usual. Threat sources
    aren't stored by the web path and no prompt reads them.
    """
    asset_rows = await crud.list_assets(model_id)
    if not asset_rows:
        return None, None
    assets = AssetsList(
        assets=[
            Asset(type=a["type"], name=a["name"], description=a["description"] or "")
            for a in asset_rows
        ]
    )
    flow_rows = await crud.list_flows(model_id)
    boundary_rows = await crud.list_trust_boundaries(model_id)
    if not flow_rows and not boundary_rows:
        return assets, None
    flows = FlowsList(
        data_flows=[
            DataFlow(
                flow_description=f["flow_description"] or "",
                source_entity=f["source_entity"],
                target_entity=f["target_entity"],
            )
            for f in flow_rows
        ],
        trust_boundaries=[
            TrustBoundary(
                purpose=b["purpose"] or "",
                source_entity=b["source_entity"],
                target_entity=b["target_entity"],
            )
            for b in boundary_rows
        ],
        threat_sources=[],
    )
    return assets, flows


STALE_CONTEXT_MESSAGE = (
    "Description, diagrams or code changed since the context was extracted. This run "
    "uses the stored context; Re-extract (Edit Context) to regenerate it."
)


async def _stored_code_source(record: dict) -> tuple[str, dict | None, str | None]:
    """The code source a model's context was extracted from, for a Re-run that names none.

    Returns (source id, its row, None) when it can be used again. When it
    can't (moved to another project, or not indexed right now), returns
    ("", None, a message): the run goes on without code and says why,
    rather than failing a Re-run the user didn't send a source with.
    """
    source_id = record["code_source_id"]
    row = await crud.get_code_source(source_id)
    if row is None:
        # The FK is ON DELETE SET NULL, so this is only a race with a delete.
        return "", None, "The model's code source was deleted; running without code context."
    if row.get("project_id") != record.get("project_id"):
        return (
            "",
            None,
            "The model's code source now belongs to another project; running without code context.",
        )
    if row["last_index_status"] != "ready":
        return (
            "",
            None,
            (
                f"The model's code source '{row['name']}' is not indexed right now "
                f"(status: {row['last_index_status']}); running without code context."
            ),
        )
    return source_id, row, None


async def _try_reusable_outputs(model_id: str) -> ReusableOutputs | None:
    """The latest version's reusable summaries (A7); None, logged, if they can't be read."""
    try:
        return await versions.latest_reusable_outputs(model_id)
    except aiosqlite.Error:
        logger.warning(
            "Could not read the reusable outputs of model %s; recomputing them",
            model_id,
            exc_info=True,
        )
        return None


@asynccontextmanager
async def _batch(what: str, model_id: str) -> AsyncGenerator[aiosqlite.Connection | None, None]:
    """One db.writer() transaction for saving an event's rows.

    Yields the connection for the CRUD helpers' `conn=`. If the transaction
    can't be opened (the write lock stayed busy past busy_timeout), yields
    None so each row is saved and committed on its own, as before. A failed
    commit is logged, not raised: a DB error must not stop the SSE stream.
    """
    writer = db.writer()
    try:
        conn = await writer.__aenter__()
    except aiosqlite.Error:
        logger.warning(
            "No transaction for the %s of model %s; saving them one by one",
            what,
            model_id,
            exc_info=True,
        )
        yield None
        return
    try:
        yield conn
    except BaseException as exc:
        if not await writer.__aexit__(type(exc), exc, exc.__traceback__):
            raise
    else:
        try:
            await writer.__aexit__(None, None, None)
        except aiosqlite.Error:
            logger.error("Failed to save the %s of model %s", what, model_id, exc_info=True)


def _snapshot_run_config(
    record: dict,
    iterations: int | None,
    temperature: float | None,
    has_ai: bool | None,
    event: PipelineEvent,
) -> SnapshotRunConfig:
    """The configuration a run or extract ran with, as its version records it."""
    completed = (event.data or {}).get("iterations_completed")
    return SnapshotRunConfig(
        provider=record.get("provider"),
        model=record.get("model"),
        framework=record.get("framework"),
        iterations=iterations,
        iterations_completed=completed if isinstance(completed, int) else None,
        temperature=temperature,
        scoring_method=record.get("scoring_method") or "dread",
        has_ai_components=has_ai,
    )


def _current_run_id(model_id: str) -> str | None:
    run = live_runs.get_run(model_id)
    return run.run_id if run is not None else None


async def _persist_pipeline_event(
    model_id: str,
    event: PipelineEvent,
    *,
    save_dependency_scans: bool = True,
    version_kind: VersionKind = "run",
    run_config: SnapshotRunConfig | None = None,
    created_by: str | None = None,
) -> None:
    """Persist data from a pipeline event to the database.

    Called for every event; only completed extract_assets, extract_flows, and
    complete events trigger DB writes. Failures are logged and swallowed so
    that a DB error never interrupts the SSE stream.

    Seeded extraction events carry the model's own stored context back, so
    they are not saved again. save_dependency_scans=False when the run reused
    the stored scans, which are still in place.

    A completed COMPLETE event also writes the model's next version
    (backend/db/versions.py), of version_kind, in the same transaction as the
    threats: a run whose threats fail to commit leaves no version, and a
    failed run never reaches here (its COMPLETE is not "completed").

    A run's COMPLETE also carries the review decisions of the version it
    replaces (backend/db/review_carry.py) and adds ``carried_review`` to the
    event's data.
    """
    if not event.data or event.status != "completed" or event.data.get("seeded"):
        return

    if event.step == PipelineStep.EXTRACT_ASSETS:
        assets_list: AssetsList | None = event.data.get("assets")
        if assets_list and hasattr(assets_list, "assets"):
            # Re-extract keeps the user's rows; don't save the extractor's copy of them.
            kept_assets = kept_context.kept_asset_keys(await crud.list_assets(model_id))
            new_assets = [
                a
                for a in assets_list.assets
                if kept_context.normalize_key(a.name) not in kept_assets
            ]
            async with _batch("assets", model_id) as conn:
                for asset in new_assets:
                    try:
                        await crud.create_asset(
                            model_id=model_id,
                            asset_type=asset.type.value,
                            name=asset.name,
                            description=asset.description,
                            conn=conn,
                        )
                    except Exception:
                        logger.warning("Failed to persist asset '%s'", asset.name, exc_info=True)
            await try_tag_model_assets(model_id)

    elif event.step == PipelineStep.EXTRACT_FLOWS:
        flows_list: FlowsList | None = event.data.get("flows")
        if flows_list and hasattr(flows_list, "data_flows"):
            renames = kept_context.asset_renames(await crud.list_assets(model_id))
            kept_flows = kept_context.kept_endpoint_keys(await crud.list_flows(model_id))
            kept_boundaries = kept_context.kept_endpoint_keys(
                await crud.list_trust_boundaries(model_id)
            )
            async with _batch("flows", model_id) as conn:
                for flow in flows_list.data_flows:
                    source = kept_context.rename_endpoint(flow.source_entity, renames)
                    target = kept_context.rename_endpoint(flow.target_entity, renames)
                    key = kept_context.endpoint_key(source, target)
                    if kept_context.normalize_key(key) in kept_flows:
                        continue
                    try:
                        await crud.create_flow(
                            model_id=model_id,
                            flow_type="data",
                            flow_description=flow.flow_description,
                            source_entity=source,
                            target_entity=target,
                            conn=conn,
                        )
                    except Exception:
                        logger.warning(
                            "Failed to persist flow '%s → %s'",
                            flow.source_entity,
                            flow.target_entity,
                            exc_info=True,
                        )
                for boundary in flows_list.trust_boundaries:
                    source = kept_context.rename_endpoint(boundary.source_entity, renames)
                    target = kept_context.rename_endpoint(boundary.target_entity, renames)
                    key = kept_context.endpoint_key(source, target)
                    if kept_context.normalize_key(key) in kept_boundaries:
                        continue
                    try:
                        await crud.create_trust_boundary(
                            model_id=model_id,
                            purpose=boundary.purpose,
                            source_entity=source,
                            target_entity=target,
                            conn=conn,
                        )
                    except Exception:
                        logger.warning(
                            "Failed to persist trust boundary '%s → %s'",
                            boundary.source_entity,
                            boundary.target_entity,
                            exc_info=True,
                        )
            # After the commit: linking reads the rows back.
            await try_link_model_components(model_id)

    elif event.step == PipelineStep.COMPLETE:
        threats_list: ThreatsList | None = event.data.get("threats")
        has_threats = bool(threats_list and hasattr(threats_list, "threats"))
        if has_threats:
            model_record = await crud.get_threat_model(model_id)
            sys_description = (model_record or {}).get("description", "")
            assets = await crud.list_assets(model_id)
            flows = await crud.list_flows(model_id)

        # The system summary and its cache keys, for the next Re-run to reuse (A7).
        reusable_summary = event.data.get("summary")
        cache_keys = event.data.get("cache_keys") or {}
        if version_kind == "extract":
            # An extract clears the threats; the old gaps and summaries describe them.
            outputs = versions.RunOutputs(summary=reusable_summary, cache_keys=cache_keys)
        else:
            cs = event.data.get("code_summary")
            outputs = versions.RunOutputs(
                gap_summaries=[str(g) for g in event.data.get("gaps") or []],
                code_summary=cs.model_dump(mode="json") if hasattr(cs, "model_dump") else cs,
                usage_summary=event.data.get("usage"),
                summary=reusable_summary,
                cache_keys=cache_keys,
            )

        # A run carries the review decisions of the version it replaces (A6).
        # Matched before the transaction: it embeds every threat.
        new_threats = list(threats_list.threats) if has_threats else []
        carry_plan = (
            await review_carry.try_plan_carry(model_id, new_threats)
            if version_kind == "run"
            else None
        )
        carried: review_carry.CarryResult | None = None
        new_ids: dict[int, str] = {}

        # One transaction for the whole list: it was a commit (an fsync) per
        # threat while the SSE stream waited (review P1). The version and the
        # carried decisions go in the same one.
        async with _batch("threats", model_id) as conn:
            for index, threat in enumerate(new_threats):
                try:
                    confidence = score_threat_confidence(threat, assets, flows, sys_description)
                    dread = threat.dread
                    cvss_vector = to_vector_string(threat.cvss) if threat.cvss else None
                    new_ids[index] = await crud.create_threat(
                        model_id=model_id,
                        name=threat.name,
                        description=threat.description,
                        target=threat.target,
                        impact=threat.impact,
                        likelihood=threat.likelihood,
                        mitigations=threat.mitigations,
                        stride_category=(
                            threat.stride_category.value if threat.stride_category else None
                        ),
                        maestro_category=(
                            threat.maestro_category.value if threat.maestro_category else None
                        ),
                        dread_score=dread.score if dread else None,
                        dread_damage=dread.damage if dread else None,
                        dread_reproducibility=dread.reproducibility if dread else None,
                        dread_exploitability=dread.exploitability if dread else None,
                        dread_affected_users=dread.affected_users if dread else None,
                        dread_discoverability=dread.discoverability if dread else None,
                        iteration_number=threat.iteration_number or 1,
                        source=threat.source,
                        confidence=confidence,
                        dependency_ref=(
                            threat.dependency_ref.model_dump() if threat.dependency_ref else None
                        ),
                        attack_techniques=(
                            [t.model_dump() for t in threat.attack_techniques]
                            if threat.attack_techniques
                            else None
                        ),
                        cvss_vector=cvss_vector,
                        cvss_score=threat.cvss_score,
                        cvss_severity=threat.cvss_severity,
                        conn=conn,
                    )
                except Exception:
                    logger.warning(
                        "Failed to persist threat '%s'",
                        getattr(threat, "name", "unknown"),
                        exc_info=True,
                    )
            if carry_plan is not None:
                # Before the version, so its snapshot holds the carried statuses.
                carried = await review_carry.try_apply_carry(
                    conn, model_id, carry_plan, new_ids, new_threats
                )
                if carried is not None and carried.base_version is not None:
                    outputs.carried_review = carried.event_data()
            await versions.try_create_version(
                model_id,
                version_kind,
                conn=conn,
                run_id=_current_run_id(model_id),
                created_by=created_by,
                run_config=run_config,
                outputs=outputs,
            )
        if has_threats:
            await try_link_model_components(model_id)
        if carried is not None and carried.base_version is not None:
            await review_carry.reindex_confirmed(model_id, carried)
            # The event is yielded after this returns: followers see the count.
            event.data["carried_review"] = carried.event_data()
            if carried.decisions:
                event.message = (
                    f"{event.message} · carried {plural(carried.decisions, 'review decision')} "
                    f"from v{carried.base_version}"
                )

        dependency_context = event.data.get("dependency_context")
        if save_dependency_scans and dependency_context and hasattr(dependency_context, "packages"):
            for package, version, analysis in dependency_scan_rows(dependency_context):
                try:
                    await crud.create_dependency_scan(
                        model_id=model_id,
                        package=package,
                        version=version,
                        source_mode=dependency_context.source_mode,
                        analysis=analysis,
                    )
                except Exception:
                    logger.warning(
                        "Failed to persist dependency scan for '%s'", package, exc_info=True
                    )

        gap_list = event.data.get("gaps")
        if gap_list:
            try:
                await crud.update_threat_model(model_id, gap_summaries=json.dumps(gap_list))
            except Exception:
                logger.warning(
                    "Failed to persist gap_summaries for model %s",
                    model_id,
                    exc_info=True,
                )

        cs = event.data.get("code_summary")
        if cs is not None:
            try:
                cs_dict = cs.model_dump(mode="json") if hasattr(cs, "model_dump") else cs
                routes = event.data.get("routes")
                if routes is not None and isinstance(cs_dict, dict):
                    # The context diagram's entry points (B2); no column holds them.
                    cs_dict = {**cs_dict, **stored_routes(routes)}
                await crud.update_threat_model(model_id, code_summary=json.dumps(cs_dict))
            except Exception:
                logger.warning(
                    "Failed to persist code_summary for model %s",
                    model_id,
                    exc_info=True,
                )

        usage = event.data.get("usage")
        if usage is not None:
            try:
                # Merged, not replaced: Generate usage added since the last run stays (E3).
                await crud.update_usage_summary(
                    model_id, lambda current: merge_run_usage(current, usage)
                )
            except Exception:
                logger.warning(
                    "Failed to persist usage_summary for model %s",
                    model_id,
                    exc_info=True,
                )


# ---------------------------------------------------------------------------
# Pipeline SSE stream
# ---------------------------------------------------------------------------


_FORM_TRUE = frozenset({"true", "1", "yes", "on"})
_FORM_FALSE = frozenset({"false", "0", "no", "off"})


@router.post("/{model_id}/run")
async def run_pipeline(
    model_id: str,
    assumptions: Annotated[str, Form()] = "[]",
    # A string, not `bool | None`: "" (the default) must mean "not sent", and
    # FastAPI versions differ on what an omitted optional bool form field becomes.
    has_ai_components: Annotated[str, Form()] = "",
    diagram: Annotated[UploadFile | None, File()] = None,
    diagrams: Annotated[list[UploadFile] | None, File()] = None,
    diagram_names: Annotated[str | None, Form()] = None,
    code_source_id: Annotated[str, Form()] = "",
    dependency_manifest: Annotated[UploadFile | None, File()] = None,
    dependency_lockfile: Annotated[UploadFile | None, File()] = None,
    deps_source_mode: Annotated[str, Form()] = "npm",
    use_code_source_manifest: Annotated[bool, Form()] = False,
    discard_model_on_reject: Annotated[bool, Form()] = False,
    _rate: None = Depends(pipeline_rate_limit),
    _authz: None = Depends(require_role("editor", "model_id", "model")),
    # Defaulted so a direct call (tests) needs no user; FastAPI always resolves it.
    user: Annotated[dict | None, Depends(get_current_user)] = None,
) -> StreamingResponse:
    """Run the threat modeling pipeline, streaming SSE progress events.

    Accepts multipart/form-data:
    - assumptions: JSON array string, e.g. '["TLS is enforced","Auth is OAuth2"]'
    - has_ai_components: bool, enables MAESTRO alongside STRIDE. Omit it to
      reuse the value the model's last run stored (false if none did), as
      Results' Re-run does.
    - diagram: DEPRECATED — optional single PNG/JPG/Mermaid file upload, kept
      for one release. Merged first (position 0) if `diagrams` is also sent.
    - diagrams: optional 1-5 PNG/JPG/Mermaid file uploads. Replaces the
      model's entire stored diagram set. Omit entirely (with no `diagram`
      either) to reuse the diagrams already stored from a previous run.
    - diagram_names: optional JSON array of strings, same length as
      `diagrams`, labeling each file (not the deprecated `diagram` field).
      An empty string falls back to that file's own name.
    - code_source_id: optional ID of a ready code source for code context.
      Sending one re-extracts the context from it. Omit it to reuse the
      source the stored context was extracted from (as Results' Re-run does);
      a model with no stored source then runs without code.
    - dependency_manifest: optional package.json file upload (<= 1 MB,
      <= 50 resolvable direct dependencies). A file upload, not a plain form
      field: Starlette caps plain multipart text fields at 1 MB with its own
      400 before our validation ever runs, and real package-lock.json files
      routinely need more room than that (see dependency_lockfile).
    - dependency_lockfile: optional package-lock.json file upload (<= 20 MB;
      requires dependency_manifest)
    - deps_source_mode: "npm" (fast, default) or "both" (adds GitHub drift)
    - use_code_source_manifest: opt-in — when true, no dependency_manifest was
      uploaded, and code_source_id is a ready source, its root package.json
      (+ lockfile) is auto-detected from the existing clone and analyzed.
      Off by default: dependency analysis does registry/codeload fetches and
      a Semgrep scan (up to deps_analysis_timeout_seconds), so it must not
      silently turn on for every code-source run.
    - discard_model_on_reject: the wizard's first run of a model it just
      created. If this request is rejected (a 4xx from its own validation),
      the model is deleted too, provided it never held data
      (crud.delete_unrun_threat_model), so a bad upload doesn't leave an empty
      model behind (BB-122). Rejections raised before the handler runs (rate
      limit, auth, Starlette's multipart limits) can't do this.

    The run itself is a background task (backend/pipeline/live_runs.py): this
    response only follows it, so closing the stream doesn't stop the run, and
    GET /{model_id}/run/events picks it up again. 409 if the model is already
    running.
    """
    code_source_id = code_source_id.strip() or ""

    record = await crud.get_threat_model(model_id)
    if record is None:
        raise HTTPException(status_code=404, detail=f"Model '{model_id}' not found")

    # A rejected wizard run must not leave an empty model behind (BB-122).
    try:
        # Parse assumptions JSON array
        try:
            parsed_assumptions: list[str] = json.loads(assumptions) if assumptions.strip() else []
        except json.JSONDecodeError:
            raise HTTPException(
                status_code=422,
                detail="'assumptions' must be a JSON array string, e.g. '[\"assumption 1\"]'",
            )

        # Build the diagram set if any files were uploaded. An empty list means
        # nothing was uploaded — the event_generator below then falls back to
        # whatever is already stored, rather than wiping it.
        uploaded_diagrams = await _build_diagrams_from_request(diagram, diagrams, diagram_names)

        # Validate code source — fast fail before opening the SSE stream.
        source_row: dict | None = None
        # A source named in the request is new input: the context is extracted
        # again. With none named (Results' Re-run), the source the stored
        # context was extracted from is used again, or the Re-run would
        # summarize and threat-model without the code.
        source_requested = bool(code_source_id)
        stored_source_note: str | None = None
        if not source_requested and record.get("code_source_id"):
            code_source_id, source_row, stored_source_note = await _stored_code_source(record)
        if source_requested:
            source_row = await crud.get_code_source(code_source_id)
            if source_row is None:
                raise HTTPException(
                    status_code=422, detail=f"Code source '{code_source_id}' not found."
                )
            # Otherwise an editor of project B could feed project A's code into a B model.
            if source_row.get("project_id") != record.get("project_id"):
                raise HTTPException(
                    status_code=403, detail="Code source belongs to a different project."
                )
            if source_row["last_index_status"] != "ready":
                raise HTTPException(
                    status_code=422,
                    detail=(
                        f"Code source is not indexed yet (status: {source_row['last_index_status']}). "
                        "Wait for status 'ready'."
                    ),
                )

        # Dependency manifest — explicit upload, or (opt-in) auto-detected from the
        # code source's own clone. DEPS_ANALYSIS_ENABLED is a hard kill switch:
        # when false, neither path is used and ANALYZE_DEPENDENCIES never runs.
        has_manifest_upload = dependency_manifest is not None and bool(dependency_manifest.filename)
        has_lockfile_upload = dependency_lockfile is not None and bool(dependency_lockfile.filename)

        dependency_manifest_dict: dict | None = None
        dependency_lockfile_dict: dict | None = None
        if not settings.deps_analysis_enabled:
            if has_manifest_upload:
                raise HTTPException(
                    status_code=422,
                    detail="Dependency analysis is disabled on this instance (DEPS_ANALYSIS_ENABLED=false).",
                )
        else:
            if deps_source_mode not in _VALID_DEPS_SOURCE_MODES:
                raise HTTPException(
                    status_code=422,
                    detail=f"'deps_source_mode' must be one of {sorted(_VALID_DEPS_SOURCE_MODES)}",
                )
            if has_manifest_upload:
                dependency_manifest_dict = await _parse_dependency_json_upload(
                    dependency_manifest, "dependency_manifest", _MAX_MANIFEST_BYTES
                )
                if has_lockfile_upload:
                    dependency_lockfile_dict = await _parse_dependency_json_upload(
                        dependency_lockfile, "dependency_lockfile", _MAX_LOCKFILE_BYTES
                    )
                _validate_direct_dependency_count(
                    dependency_manifest_dict, dependency_lockfile_dict
                )
            elif has_lockfile_upload:
                raise HTTPException(
                    status_code=422,
                    detail="'dependency_lockfile' requires 'dependency_manifest'",
                )
            elif use_code_source_manifest and source_row is not None:
                (
                    dependency_manifest_dict,
                    dependency_lockfile_dict,
                ) = await _detect_manifest_from_code_source(code_source_id)

        provider = build_provider_from_record(record)
        fast_provider = build_fast_provider(record)
        framework = Framework(record.get("framework", "STRIDE"))
        ai_flag = has_ai_components.strip().lower()
        if not ai_flag:
            has_ai = bool(record.get("has_ai_components"))
        elif ai_flag in _FORM_TRUE:
            has_ai = True
        elif ai_flag in _FORM_FALSE:
            has_ai = False
        else:
            raise HTTPException(status_code=422, detail="'has_ai_components' must be true or false")
    except HTTPException as exc:
        if discard_model_on_reject and 400 <= exc.status_code < 500:
            await crud.delete_unrun_threat_model(model_id)
        raise
    max_iterations = record.get("iteration_count", settings.default_iterations)
    temperature = await _run_temperature(record)
    created_by = (user or {}).get("id")

    async def run_events() -> AsyncGenerator[str, None]:
        seeded_assets: AssetsList | None = None
        seeded_flows: FlowsList | None = None
        reused_scans: DependencyContext | None = None
        context_stale = False
        # The latest version's summary and code summary, reused by the runner
        # where their cache keys still match (A7).
        reusable = await _try_reusable_outputs(model_id)
        # Inside a guard: a failure here used to leave the model 'pending' or
        # 'in_progress' with no task behind it.
        try:
            # A Re-run reuses the model's context (as edited on the Context
            # page) instead of extracting it again, unless this request brings
            # new input for the extraction. Re-extract regenerates it.
            if not uploaded_diagrams and not source_requested:
                seeded_assets, seeded_flows = await _stored_context(model_id)
            if seeded_assets is not None:
                # Warn when that context came from other inputs (A7).
                context_stale = await context_inputs.try_is_context_stale(
                    record, parsed_assumptions
                )
            # No manifest sent: reuse the scans the last run saved (BB-82).
            if settings.deps_analysis_enabled and dependency_manifest_dict is None:
                scans = await crud.list_dependency_scans(model_id)
                try:
                    reused_scans = dependency_context_from_scans(scans)
                except (ValidationError, KeyError):
                    logger.warning(
                        "Stored dependency scans of model %s don't parse; not reusing them",
                        model_id,
                        exc_info=True,
                    )
            keep_scans = reused_scans is not None
            # The review state goes into the outgoing version in the clear's
            # own transaction: the threats are never deleted without it (A6).
            async with db.writer() as conn:
                await review_carry.try_save_review_state(conn, model_id)
                old_vectors = await vectors.model_vector_rowids(conn, model_id)
                if seeded_assets is not None:
                    await crud.clear_model_threats(
                        model_id, keep_dependency_scans=keep_scans, conn=conn
                    )
                else:
                    await crud.clear_model_data(
                        model_id,
                        preserve_user_edits=True,
                        keep_dependency_scans=keep_scans,
                        conn=conn,
                    )
            await review_carry.try_delete_vector_rows(model_id, old_vectors)
            await crud.update_threat_model_status(model_id, ModelStatus.IN_PROGRESS.value)
            # Persist assumptions unconditionally — clears stale data from prior runs
            await crud.update_threat_model(
                model_id,
                assumptions=json.dumps(parsed_assumptions),
                has_ai_components=has_ai,
            )
        except aiosqlite.Error:
            logger.exception("Failed to start the run of model %s", model_id)
            try:
                await crud.update_threat_model_status(model_id, ModelStatus.FAILED.value)
            except aiosqlite.Error:
                logger.exception("Could not mark model %s failed", model_id)
            yield PipelineEvent(
                step=PipelineStep.COMPLETE,
                status="failed",
                message="Failed to start the run; see server logs.",
            ).to_sse_format()
            return

        if reused_scans is not None:
            yield PipelineEvent(
                step=PipelineStep.ANALYZE_DEPENDENCIES,
                status="info",
                message=(
                    f"Reusing the last run's dependency analysis "
                    f"({len(reused_scans.packages)} package(s)); send a manifest to re-scan."
                ),
            ).to_sse_format()

        if context_stale:
            yield PipelineEvent(
                step=PipelineStep.EXTRACT_ASSETS,
                status="warning",
                message=STALE_CONTEXT_MESSAGE,
                data={"warning": "stale_context"},
            ).to_sse_format()

        skipped_stored_diagrams: list[dict[str, str]] = []
        if uploaded_diagrams:
            run_diagrams = uploaded_diagrams
            try:
                await _persist_diagram_data(model_id, uploaded_diagrams)
            except aiosqlite.Error:
                logger.warning(
                    "Failed to persist uploaded diagrams for model %s", model_id, exc_info=True
                )
        else:
            try:
                run_diagrams, skipped_stored_diagrams = await _load_stored_diagrams_for_reuse(
                    model_id
                )
            except aiosqlite.Error:
                logger.exception("Failed to load stored diagrams for model %s", model_id)
                await crud.update_threat_model_status(model_id, ModelStatus.FAILED.value)
                yield PipelineEvent(
                    step=PipelineStep.COMPLETE,
                    status="failed",
                    message="Failed to load stored diagrams; see server logs.",
                ).to_sse_format()
                return

        if skipped_stored_diagrams:
            yield PipelineEvent(
                step=PipelineStep.SUMMARIZE,
                status="info",
                message=(
                    f"{len(skipped_stored_diagrams)} stored diagram(s) no longer fit current "
                    "limits and were skipped; the rest of the set still runs."
                ),
                data={"warning": "stored_diagram_skipped", "skipped": skipped_stored_diagrams},
            ).to_sse_format()

        # Extract code context from the indexed clone directory (if requested).
        # This runs inside the SSE stream so the user sees extraction progress.
        # Any failure degrades gracefully — the pipeline continues without code context.
        code_context: CodeContext | None = None
        if stored_source_note is not None:
            yield PipelineEvent(
                step=PipelineStep.SUMMARIZE_CODE,
                status="warning",
                message=stored_source_note,
                data={"warning": "stored_code_source_unavailable"},
            ).to_sse_format()
        if source_row is not None:
            yield PipelineEvent(
                step=PipelineStep.SUMMARIZE_CODE,
                status="started",
                message=f"Extracting code context from '{source_row['name']}'...",
            ).to_sse_format()
            try:
                # Not --no-index: extract's incremental index is a no-op on an
                # unchanged clone, rebuilds an index the temp dir lost on a
                # restart, and re-parses what a context-link upgrade's
                # migrations marked stale (route tables).
                code_context = await extract_code_context(
                    clone_dir_for(code_source_id),
                    db_path=index_db_for(code_source_id),
                    query=record["description"],
                    repository=source_row["name"],
                )
                yield PipelineEvent(
                    step=PipelineStep.SUMMARIZE_CODE,
                    status="completed",
                    message=(
                        f"Extracted {len(code_context.files)} code files and "
                        f"{len(code_context.routes)} routes from '{source_row['name']}'"
                    ),
                ).to_sse_format()
            except ContextLinkNotFoundError as exc:
                logger.warning("context-link binary not found, skipping code context: %s", exc)
                yield PipelineEvent(
                    step=PipelineStep.SUMMARIZE_CODE,
                    status="failed",
                    message="context-link binary not found — continuing without code context.",
                ).to_sse_format()
            except CodeContextUnavailable as exc:
                logger.warning("Code context unavailable for source %s: %s", code_source_id, exc)
                yield PipelineEvent(
                    step=PipelineStep.SUMMARIZE_CODE,
                    status="failed",
                    message=f"Code context unavailable — continuing without: {str(exc)[:200]}",
                ).to_sse_format()
            except Exception as exc:
                logger.warning(
                    "Code context extraction failed for source %s: %s", code_source_id, exc
                )
                yield PipelineEvent(
                    step=PipelineStep.SUMMARIZE_CODE,
                    status="failed",
                    message=f"Code context unavailable — continuing without: {str(exc)[:200]}",
                ).to_sse_format()

        try:
            async with AsyncExitStack() as stack:
                await stack.enter_async_context(provider)
                if fast_provider is not None and fast_provider is not provider:
                    await stack.enter_async_context(fast_provider)
                async for event in run_pipeline_for_model(
                    model_id=model_id,
                    description=record["description"],
                    framework=framework,
                    provider=provider,
                    fast_provider=fast_provider,
                    assumptions=parsed_assumptions or None,
                    diagrams=run_diagrams or None,
                    code_context=code_context,
                    max_iterations=max_iterations,
                    has_ai_components=has_ai,
                    temperature=temperature,
                    similarity_threshold=settings.similarity_threshold,
                    seeded_assets=seeded_assets,
                    seeded_flows=seeded_flows,
                    dependency_context=reused_scans,
                    dependency_manifest=dependency_manifest_dict,
                    dependency_lockfile=dependency_lockfile_dict,
                    dependency_source_mode=deps_source_mode,
                    persist_usage=True,  # model_id already names a saved threat_models row
                    scoring_method=record.get("scoring_method") or "dread",
                    reusable=reusable,
                ):
                    await _persist_pipeline_event(
                        model_id,
                        event,
                        save_dependency_scans=reused_scans is None,
                        run_config=_snapshot_run_config(
                            record, max_iterations, temperature, has_ai, event
                        ),
                        created_by=created_by,
                    )
                    if (
                        seeded_assets is None
                        and event.step == PipelineStep.EXTRACT_FLOWS
                        and event.status == "completed"
                    ):
                        # This run extracted the context: remember from what (A7).
                        await context_inputs.try_record_extraction_inputs(
                            model_id,
                            record["description"],
                            parsed_assumptions,
                            code_source_id if code_context is not None else None,
                        )
                    yield event.to_sse_format()

            await crud.update_threat_model_status(model_id, ModelStatus.COMPLETED.value)
        except Exception as exc:
            await crud.update_threat_model_status(model_id, ModelStatus.FAILED.value)
            yield PipelineEvent(
                step=PipelineStep.COMPLETE,
                status="failed",
                message=str(exc),
            ).to_sse_format()
            raise

    async def mark_interrupted() -> str:
        await crud.update_threat_model_status(model_id, ModelStatus.FAILED.value)
        return PipelineEvent(
            step=PipelineStep.COMPLETE,
            status="failed",
            message="Run interrupted: the server shut down before it finished.",
        ).to_sse_format()

    try:
        run = await live_runs.start_run(model_id, run_events(), mark_interrupted)
    except live_runs.RunAlreadyActiveError:
        raise HTTPException(status_code=409, detail="This model already has a run in progress.")

    return _follow_run_response(run.run_id)


@router.get("/{model_id}/run/events")
async def follow_run(
    model_id: str,
    after: Annotated[int, Query(ge=0)] = 0,
    last_event_id: Annotated[int | None, Header(alias="Last-Event-ID", ge=0)] = None,
    _authz: None = Depends(require_role("viewer", "model_id", "model")),
) -> StreamingResponse:
    """Stream the model's run as SSE, replaying its events after ``after``.

    Serves the run in progress, or else the latest finished one (events and
    final status), so a page opened just after the end still sees how it
    ended. 404 only when the model has never run since the last cleanup.
    """
    row = await crud_live_runs.get_latest_run("model", model_id)
    if row is None:
        raise HTTPException(status_code=404, detail="This model has no run to follow.")
    return _follow_run_response(row["id"], max(after, last_event_id or 0))


def _follow_run_response(run_id: str, after_seq: int = 0) -> StreamingResponse:
    return StreamingResponse(
        live_runs.follow_run(run_id, after_seq),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "X-Accel-Buffering": "no",
        },
    )


# ---------------------------------------------------------------------------
# Sub-resource read endpoints
# ---------------------------------------------------------------------------


@router.get("/{model_id}/threats")
async def list_model_threats(
    model_id: str,
    status: str | None = None,
    _authz: None = Depends(require_role("viewer", "model_id", "model")),
) -> JSONResponse:
    """List threats for a model, optionally filtered by status."""
    record = await crud.get_threat_model(model_id)
    if record is None:
        raise HTTPException(status_code=404, detail=f"Model '{model_id}' not found")

    # Validate status value if provided
    if status is not None:
        try:
            ThreatStatus(status)
        except ValueError:
            raise HTTPException(
                status_code=422,
                detail=f"Invalid status '{status}'. Valid values: {[s.value for s in ThreatStatus]}",
            )

    threats = await crud.list_threats(model_id, status=status)
    return JSONResponse(content=threats)


def _decode_asset(asset: dict | None) -> dict | None:
    """Return an asset row with `maestro_categories` as a list (None = not tagged)."""
    if asset is None:
        return None
    return {**asset, "maestro_categories": parse_categories(asset.get("maestro_categories"))}


@router.get("/{model_id}/assets")
async def list_model_assets(
    model_id: str,
    _authz: None = Depends(require_role("viewer", "model_id", "model")),
) -> JSONResponse:
    """List extracted assets for a model."""
    record = await crud.get_threat_model(model_id)
    if record is None:
        raise HTTPException(status_code=404, detail=f"Model '{model_id}' not found")
    assets = await crud.list_assets(model_id)
    return JSONResponse(content=[_decode_asset(a) for a in assets])


@router.get("/{model_id}/flows")
async def list_model_flows(
    model_id: str,
    _authz: None = Depends(require_role("viewer", "model_id", "model")),
) -> JSONResponse:
    """List extracted data flows for a model."""
    record = await crud.get_threat_model(model_id)
    if record is None:
        raise HTTPException(status_code=404, detail=f"Model '{model_id}' not found")
    flows = await crud.list_flows(model_id)
    return JSONResponse(content=flows)


@router.get("/{model_id}/trust-boundaries")
async def list_model_trust_boundaries(
    model_id: str,
    _authz: None = Depends(require_role("viewer", "model_id", "model")),
) -> JSONResponse:
    """List extracted trust boundaries for a model."""
    record = await crud.get_threat_model(model_id)
    if record is None:
        raise HTTPException(status_code=404, detail=f"Model '{model_id}' not found")
    boundaries = await crud.list_trust_boundaries(model_id)
    return JSONResponse(content=boundaries)


@router.get("/{model_id}/stats")
async def get_model_stats(
    model_id: str,
    _authz: None = Depends(require_role("viewer", "model_id", "model")),
) -> JSONResponse:
    """Get pipeline execution statistics for a model."""
    record = await crud.get_threat_model(model_id)
    if record is None:
        raise HTTPException(status_code=404, detail=f"Model '{model_id}' not found")
    stats = await crud.get_pipeline_stats(model_id)
    return JSONResponse(content=stats)


@router.get("/{model_id}/maestro-coverage")
async def get_maestro_coverage(
    model_id: str,
    _authz: None = Depends(require_role("viewer", "model_id", "model")),
) -> JSONResponse:
    """Per-category MAESTRO coverage: covered, not covered, N/A or not assessed."""
    record = await crud.get_threat_model(model_id)
    if record is None:
        raise HTTPException(status_code=404, detail=f"Model '{model_id}' not found")
    return JSONResponse(content=await get_model_coverage(model_id))


@router.get("/{model_id}/dependencies")
async def list_model_dependencies(
    model_id: str,
    _authz: None = Depends(require_role("viewer", "model_id", "model")),
) -> JSONResponse:
    """List persisted dependency capability scans for a model, most recent first."""
    record = await crud.get_threat_model(model_id)
    if record is None:
        raise HTTPException(status_code=404, detail=f"Model '{model_id}' not found")
    scans = await crud.list_dependency_scans(model_id)
    return JSONResponse(content=scans)


@router.get("/{model_id}/diagrams")
async def list_model_diagrams(
    model_id: str,
    _authz: None = Depends(require_role("viewer", "model_id", "model")),
) -> JSONResponse:
    """List persisted architecture diagrams for a model, most recently uploaded first.

    Image content is omitted here (``has_content: false``); fetch a single
    diagram's bytes via ``GET /{model_id}/diagrams/{diagram_id}``.
    """
    record = await crud.get_threat_model(model_id)
    if record is None:
        raise HTTPException(status_code=404, detail=f"Model '{model_id}' not found")
    diagrams = await crud.list_model_diagrams(model_id, include_image_content=False)
    return JSONResponse(content=diagrams)


@router.get("/{model_id}/diagrams/{diagram_id}")
async def get_model_diagram(
    model_id: str,
    diagram_id: str,
    _authz: None = Depends(require_role("viewer", "model_id", "model")),
) -> JSONResponse:
    """Get one persisted diagram's content for a model."""
    record = await crud.get_threat_model(model_id)
    if record is None:
        raise HTTPException(status_code=404, detail=f"Model '{model_id}' not found")
    diagram = await crud.get_model_diagram(diagram_id)
    if diagram is None or diagram["model_id"] != model_id:
        raise HTTPException(status_code=404, detail=f"Diagram '{diagram_id}' not found")
    return JSONResponse(content=diagram)


# ---------------------------------------------------------------------------
# Asset write routes
# ---------------------------------------------------------------------------


@router.post("/{model_id}/assets", status_code=201)
async def create_asset(
    model_id: str,
    body: CreateAssetRequest,
    _authz: None = Depends(require_role("editor", "model_id", "model")),
) -> JSONResponse:
    """Add an asset to a model."""
    await require_no_active_run(model_id)
    record = await crud.get_threat_model(model_id)
    if record is None:
        raise HTTPException(status_code=404, detail=f"Model '{model_id}' not found")
    asset_id = await crud.create_asset(
        model_id=model_id,
        asset_type=body.type,
        name=body.name,
        description=body.description,
        user_edited=True,
    )
    # A new asset can resolve flows/threats that had no match before.
    await try_link_model_components(model_id)
    await try_tag_model_assets(model_id)
    asset = await crud.get_asset(asset_id)
    return JSONResponse(status_code=201, content=_decode_asset(asset))


@router.patch("/{model_id}/assets/{asset_id}")
async def update_asset(
    model_id: str,
    asset_id: str,
    body: UpdateAssetRequest,
    _authz: None = Depends(require_role("editor", "model_id", "model")),
) -> JSONResponse:
    """Update an asset."""
    await require_no_active_run(model_id)
    asset = await crud.get_asset(asset_id)
    if asset is None or asset.get("model_id") != model_id:
        raise HTTPException(status_code=404, detail=f"Asset '{asset_id}' not found")
    await crud.update_asset(
        asset_id,
        name=body.name,
        description=body.description,
        asset_type=body.type,
    )
    # A rename can make previously unmatched text resolve; existing links are kept.
    await try_link_model_components(model_id)
    await try_tag_model_assets(model_id)
    updated = await crud.get_asset(asset_id)
    return JSONResponse(content=_decode_asset(updated))


@router.delete("/{model_id}/assets/{asset_id}", status_code=204)
async def delete_asset(
    model_id: str,
    asset_id: str,
    _authz: None = Depends(require_role("editor", "model_id", "model")),
) -> None:
    """Delete an asset."""
    await require_no_active_run(model_id)
    asset = await crud.get_asset(asset_id)
    if asset is None or asset.get("model_id") != model_id:
        raise HTTPException(status_code=404, detail=f"Asset '{asset_id}' not found")
    await crud.delete_asset(asset_id)
    # Deleting an asset can break a tie that left other text unlinked.
    await try_link_model_components(model_id)


# ---------------------------------------------------------------------------
# Flow write routes
# ---------------------------------------------------------------------------


@router.post("/{model_id}/flows", status_code=201)
async def create_flow(
    model_id: str,
    body: CreateFlowRequest,
    _authz: None = Depends(require_role("editor", "model_id", "model")),
) -> JSONResponse:
    """Add a data flow to a model."""
    await require_no_active_run(model_id)
    record = await crud.get_threat_model(model_id)
    if record is None:
        raise HTTPException(status_code=404, detail=f"Model '{model_id}' not found")
    flow_id = await crud.create_flow(
        model_id=model_id,
        flow_type=body.flow_type,
        flow_description=body.flow_description,
        source_entity=body.source_entity,
        target_entity=body.target_entity,
        user_edited=True,
    )
    await try_link_model_components(model_id)
    flow = await crud.get_flow(flow_id)
    return JSONResponse(status_code=201, content=flow)


@router.patch("/{model_id}/flows/{flow_id}")
async def update_flow(
    model_id: str,
    flow_id: str,
    body: UpdateFlowRequest,
    _authz: None = Depends(require_role("editor", "model_id", "model")),
) -> JSONResponse:
    """Update a data flow."""
    await require_no_active_run(model_id)
    flow = await crud.get_flow(flow_id)
    if flow is None or flow.get("model_id") != model_id:
        raise HTTPException(status_code=404, detail=f"Flow '{flow_id}' not found")
    await crud.update_flow(
        flow_id,
        flow_type=body.flow_type,
        flow_description=body.flow_description,
        source_entity=body.source_entity,
        target_entity=body.target_entity,
    )
    await relink_flow(flow_id, source=body.source_entity, target=body.target_entity)
    updated = await crud.get_flow(flow_id)
    return JSONResponse(content=updated)


@router.delete("/{model_id}/flows/{flow_id}", status_code=204)
async def delete_flow(
    model_id: str,
    flow_id: str,
    _authz: None = Depends(require_role("editor", "model_id", "model")),
) -> None:
    """Delete a data flow."""
    await require_no_active_run(model_id)
    flow = await crud.get_flow(flow_id)
    if flow is None or flow.get("model_id") != model_id:
        raise HTTPException(status_code=404, detail=f"Flow '{flow_id}' not found")
    await crud.delete_flow(flow_id)


# ---------------------------------------------------------------------------
# Trust boundary write routes
# ---------------------------------------------------------------------------


@router.post("/{model_id}/trust-boundaries", status_code=201)
async def create_trust_boundary(
    model_id: str,
    body: CreateTrustBoundaryRequest,
    _authz: None = Depends(require_role("editor", "model_id", "model")),
) -> JSONResponse:
    """Add a trust boundary to a model."""
    await require_no_active_run(model_id)
    record = await crud.get_threat_model(model_id)
    if record is None:
        raise HTTPException(status_code=404, detail=f"Model '{model_id}' not found")
    boundary_id = await crud.create_trust_boundary(
        model_id=model_id,
        purpose=body.purpose,
        source_entity=body.source_entity,
        target_entity=body.target_entity,
        user_edited=True,
    )
    await try_link_model_components(model_id)
    boundary = await crud.get_trust_boundary(boundary_id)
    return JSONResponse(status_code=201, content=boundary)


@router.patch("/{model_id}/trust-boundaries/{boundary_id}")
async def update_trust_boundary(
    model_id: str,
    boundary_id: str,
    body: UpdateTrustBoundaryRequest,
    _authz: None = Depends(require_role("editor", "model_id", "model")),
) -> JSONResponse:
    """Update a trust boundary."""
    await require_no_active_run(model_id)
    boundary = await crud.get_trust_boundary(boundary_id)
    if boundary is None or boundary.get("model_id") != model_id:
        raise HTTPException(status_code=404, detail=f"Trust boundary '{boundary_id}' not found")
    await crud.update_trust_boundary(
        boundary_id,
        purpose=body.purpose,
        source_entity=body.source_entity,
        target_entity=body.target_entity,
    )
    await relink_boundary(boundary_id, source=body.source_entity, target=body.target_entity)
    updated = await crud.get_trust_boundary(boundary_id)
    return JSONResponse(content=updated)


@router.delete("/{model_id}/trust-boundaries/{boundary_id}", status_code=204)
async def delete_trust_boundary(
    model_id: str,
    boundary_id: str,
    _authz: None = Depends(require_role("editor", "model_id", "model")),
) -> None:
    """Delete a trust boundary."""
    await require_no_active_run(model_id)
    boundary = await crud.get_trust_boundary(boundary_id)
    if boundary is None or boundary.get("model_id") != model_id:
        raise HTTPException(status_code=404, detail=f"Trust boundary '{boundary_id}' not found")
    await crud.delete_trust_boundary(boundary_id)


# ---------------------------------------------------------------------------
# Pre-flight and context-extraction endpoints
# ---------------------------------------------------------------------------


@router.post("/{model_id}/analyze")
async def analyze_model_description(
    model_id: str,
    _rate: None = Depends(enrichment_rate_limit),
    _authz: None = Depends(require_role("viewer", "model_id", "model")),
) -> AnalyzeDescriptionResponse:
    """Analyze the model's description for completeness gaps.

    Runs fast deterministic checks plus an LLM pass to identify what is missing
    before committing to a full pipeline run. Returns gaps and is_sufficient for
    the description only (for CLI / CI callers). For full description + assumptions
    analysis use POST /api/analyze/ instead.
    """
    record = await crud.get_threat_model(model_id)
    if record is None:
        raise HTTPException(status_code=404, detail=f"Model '{model_id}' not found")

    description = record.get("description", "")
    provider = build_provider_from_record(record)

    async with provider:
        # Delegate to shared pre_flight function — same logic as /api/analyze/
        return await analyze_description_gaps(description=description, provider=provider)


@router.post("/{model_id}/extract")
async def extract_model_context(
    model_id: str,
    _rate: None = Depends(enrichment_rate_limit),
    _authz: None = Depends(require_role("editor", "model_id", "model")),
    user: Annotated[dict | None, Depends(get_current_user)] = None,
) -> StreamingResponse:
    """Run only the summarize + extract steps (no threat generation), streaming SSE.

    Populates assets, flows, and trust boundaries in the DB so the user can
    review and edit them before triggering a full pipeline run. The SSE stream
    ends with a 'complete' event once extraction is done.

    Like /run, the extraction is a background task (backend/pipeline/live_runs.py)
    that this response only follows: it replaces the generated context, so
    closing the tab must not stop it halfway. GET /{model_id}/run/events follows
    it too. 409 if the model already has a run or an extraction in progress.

    The old generated context and the threats are only cleared once the new
    extraction has produced its flows, so a provider that is down, or fails
    part-way, leaves the model as it was. Dependency scans are kept for the
    next Re-run. A completed extraction is saved as an 'extract' version.
    """
    record = await crud.get_threat_model(model_id)
    if record is None:
        raise HTTPException(status_code=404, detail=f"Model '{model_id}' not found")

    provider = build_provider_from_record(record)
    fast_provider = build_fast_provider(record)
    framework = Framework(record.get("framework", "STRIDE"))
    max_iterations = record.get("iteration_count", settings.default_iterations)
    temperature = await _run_temperature(record)
    created_by = (user or {}).get("id")
    has_ai = record.get("has_ai_components")
    has_ai = None if has_ai is None else bool(has_ai)
    # The stored assumptions, which a Re-run sends back: the extraction reads
    # them, and the stale-context check compares against them (A7).
    stored_assumptions = context_inputs.decode_assumptions(record.get("assumptions"))

    async def extract_events() -> AsyncGenerator[str, None]:
        held: list[PipelineEvent] = []
        replaced = False
        try:
            run_diagrams, skipped_stored_diagrams = await _load_stored_diagrams_for_reuse(model_id)
        except aiosqlite.Error:
            logger.exception("Failed to load stored diagrams for model %s", model_id)
            yield PipelineEvent(
                step=PipelineStep.COMPLETE,
                status="failed",
                message="Failed to load stored diagrams; see server logs.",
            ).to_sse_format()
            return

        if skipped_stored_diagrams:
            yield PipelineEvent(
                step=PipelineStep.SUMMARIZE,
                status="info",
                message=(
                    f"{len(skipped_stored_diagrams)} stored diagram(s) no longer fit current "
                    "limits and were skipped; the rest of the set still runs."
                ),
                data={"warning": "stored_diagram_skipped", "skipped": skipped_stored_diagrams},
            ).to_sse_format()

        try:
            async with AsyncExitStack() as stack:
                await stack.enter_async_context(provider)
                if fast_provider is not None and fast_provider is not provider:
                    await stack.enter_async_context(fast_provider)
                async for event in run_pipeline_for_model(
                    model_id=model_id,
                    description=record["description"],
                    framework=framework,
                    provider=provider,
                    fast_provider=fast_provider,
                    assumptions=stored_assumptions or None,
                    diagrams=run_diagrams or None,
                    max_iterations=max_iterations,
                    temperature=temperature,
                    stop_after="extraction",
                    persist_usage=True,  # model_id already names a saved threat_models row
                ):
                    # The old context is replaced only once the extraction has
                    # produced flows too: a provider failure part-way leaves it as
                    # it was instead of half-cleared.
                    if not replaced and event.status == "completed":
                        if event.step == PipelineStep.EXTRACT_ASSETS:
                            held.append(event)
                            yield event.to_sse_format()
                            continue
                        if event.step in (PipelineStep.EXTRACT_FLOWS, PipelineStep.COMPLETE):
                            try:
                                # Scans don't depend on the extraction; the next
                                # Re-run reuses them. The threats' review state
                                # goes into their version first, as on a Re-run.
                                async with db.writer() as conn:
                                    await review_carry.try_save_review_state(conn, model_id)
                                    old_vectors = await vectors.model_vector_rowids(conn, model_id)
                                    await crud.clear_model_data(
                                        model_id,
                                        preserve_user_edits=True,
                                        keep_dependency_scans=True,
                                        conn=conn,
                                    )
                                await review_carry.try_delete_vector_rows(model_id, old_vectors)
                            except aiosqlite.Error:
                                logger.exception(
                                    "Failed to clear generated context for model %s", model_id
                                )
                                yield PipelineEvent(
                                    step=PipelineStep.COMPLETE,
                                    status="failed",
                                    message="Failed to save the extraction; see server logs.",
                                ).to_sse_format()
                                return
                            replaced = True
                            # Re-extract reads no code: the context no longer comes from any.
                            await context_inputs.try_record_extraction_inputs(
                                model_id, record["description"], stored_assumptions, None
                            )
                            for held_event in held:
                                await _persist_pipeline_event(model_id, held_event)
                    await _persist_pipeline_event(
                        model_id,
                        event,
                        version_kind="extract",
                        run_config=_snapshot_run_config(
                            record, max_iterations, temperature, has_ai, event
                        ),
                        created_by=created_by,
                    )
                    yield event.to_sse_format()
        except Exception:
            logger.exception("Extraction pipeline failed for model %s", model_id)
            yield PipelineEvent(
                step=PipelineStep.COMPLETE,
                status="failed",
                message="Extraction failed; see server logs.",
            ).to_sse_format()

    async def mark_extract_interrupted() -> str:
        # Extraction never sets the model's status, so there is nothing to reset.
        return PipelineEvent(
            step=PipelineStep.COMPLETE,
            status="failed",
            message="Extraction interrupted: the server shut down before it finished.",
        ).to_sse_format()

    try:
        run = await live_runs.start_run(
            model_id, extract_events(), mark_extract_interrupted, kind="extract"
        )
    except live_runs.RunAlreadyActiveError:
        raise HTTPException(status_code=409, detail="This model already has a run in progress.")

    return _follow_run_response(run.run_id)
