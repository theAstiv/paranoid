"""Model diff route — compare threats between two models, or two versions of one."""

import logging
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import JSONResponse

from backend.auth.dependencies import (
    check_project_role,
    get_current_user,
    require_role,
    resolve_project_id,
)
from backend.config import settings
from backend.db import crud, versions
from backend.db.crud_diff import compare_models, compare_snapshots
from backend.models.extended import ModelSnapshot


logger = logging.getLogger(__name__)

router = APIRouter(prefix="/models", tags=["diff"])

_CURRENT = "current"


@router.get("/{head_id}/diff")
async def get_model_diff(
    head_id: str,
    base_id: str | None = Query(
        default=None, description="ID of the base (older) model to compare against"
    ),
    base_version: int | None = Query(
        default=None, ge=1, description="Version of this model to compare from"
    ),
    head_version: str = Query(
        default=_CURRENT, description="Version to compare to: a number or 'current'"
    ),
    threshold: float = Query(
        default=0.75,
        ge=0.0,
        le=1.0,
        description="Cosine similarity threshold for matching threats (0–1)",
    ),
    *,
    user: Annotated[dict, Depends(get_current_user)],
    _authz: None = Depends(require_role("viewer", "head_id", "model")),
) -> JSONResponse:
    """Compare threats between two models, or between two versions of one model.

    Model mode (``base_id``): classifies each threat of head_id as added,
    removed, changed or unchanged relative to base_id's current threats.

    Version mode (``base_version``): compares version ``base_version`` of
    head_id with ``head_version`` (a number, or ``current`` for the live
    tables), threats plus context: assets, flows and trust boundaries as
    added / removed / renamed / changed.

    Exactly one of base_id and base_version is required.
    """
    if (base_id is None) == (base_version is None):
        raise HTTPException(status_code=400, detail="Pass exactly one of base_id and base_version")
    if base_version is not None:
        return await _version_diff(head_id, base_version, head_version, threshold)

    if head_id == base_id:
        raise HTTPException(status_code=400, detail="head_id and base_id must be different models")

    # head_id is covered by require_role; base_id is a query param, so check it here,
    # before anything about it (existence, status) is revealed.
    if settings.paranoid_require_auth:
        await check_project_role(user, await resolve_project_id("model", base_id), "viewer")

    head = await crud.get_threat_model(head_id)
    if head is None:
        raise HTTPException(status_code=404, detail=f"Model '{head_id}' not found")
    if head["status"] != "completed":
        raise HTTPException(
            status_code=400,
            detail=f"Head model '{head_id}' is not completed (status: {head['status']})",
        )

    base = await crud.get_threat_model(base_id)
    if base is None:
        raise HTTPException(status_code=404, detail=f"Base model '{base_id}' not found")
    if base["status"] != "completed":
        raise HTTPException(
            status_code=400,
            detail=f"Base model '{base_id}' is not completed (status: {base['status']})",
        )

    # Cross-project diffing works for a caller who can read both models.

    result = await compare_models(
        base_model_id=base_id,
        head_model_id=head_id,
        match_threshold=threshold,
    )

    return JSONResponse(content=result.to_dict())


async def _snapshot_for(model_id: str, number: int) -> ModelSnapshot:
    row = await versions.get_version(model_id, number)
    if row is None:
        raise HTTPException(status_code=404, detail=f"Model has no version {number}")
    return row["snapshot"]


async def _version_diff(
    model_id: str, base_version: int, head_version: str, threshold: float
) -> JSONResponse:
    model = await crud.get_threat_model(model_id)
    if model is None:
        raise HTTPException(status_code=404, detail=f"Model '{model_id}' not found")

    if head_version == _CURRENT:
        if model["status"] == "in_progress":
            # Mid-run the live tables hold a half-written version.
            raise HTTPException(status_code=409, detail="This model has a run in progress.")
        head_number: int | None = None
    else:
        try:
            head_number = int(head_version)
        except ValueError:
            raise HTTPException(
                status_code=422, detail="head_version must be a version number or 'current'"
            ) from None
        if head_number < 1:
            raise HTTPException(status_code=422, detail="head_version must be 1 or more")

    base = await _snapshot_for(model_id, base_version)
    head = (
        await versions.current_snapshot(model_id)
        if head_number is None
        else await _snapshot_for(model_id, head_number)
    )
    diff = compare_snapshots(base, head, threshold)
    return JSONResponse(
        content={
            "model_id": model_id,
            "base_version": base_version,
            "head_version": _CURRENT if head_number is None else head_number,
            **diff,
        }
    )
