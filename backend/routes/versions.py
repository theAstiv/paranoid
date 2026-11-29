"""Model version routes — the read-only snapshots of earlier runs (Phase 2 A4, D5)."""

from fastapi import APIRouter, Depends, HTTPException

from backend.auth.dependencies import require_role
from backend.db import crud, versions


router = APIRouter(prefix="/models", tags=["versions"])


async def _require_model(model_id: str) -> None:
    if await crud.get_threat_model(model_id) is None:
        raise HTTPException(status_code=404, detail=f"Model '{model_id}' not found")


@router.get("/{model_id}/versions")
async def list_model_versions(
    model_id: str,
    _authz: None = Depends(require_role("viewer", "model_id", "model")),
) -> list[dict]:
    """The model's versions, newest first: metadata only, no snapshots."""
    await _require_model(model_id)
    return await versions.list_versions(model_id)


@router.get("/{model_id}/versions/{number}")
async def get_model_version(
    model_id: str,
    number: int,
    _authz: None = Depends(require_role("viewer", "model_id", "model")),
) -> dict:
    """One version's metadata and its snapshot (threats, context, run config).

    Read-only: approving, commenting and assigning apply to the current
    version only.
    """
    await _require_model(model_id)
    row = await versions.get_version(model_id, number)
    if row is None:
        raise HTTPException(status_code=404, detail=f"Model has no version {number}")
    row["snapshot"] = row["snapshot"].model_dump(mode="json")
    return row
