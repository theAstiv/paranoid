"""The context diagram routes: the generated Mermaid and its saved edit (Phase 2 B2, D9).

The diagram is one-way: context → Mermaid (``backend/export/context_diagram.py``)
→ the user edits it → it is stored as an input diagram (``model_diagrams``,
kind ``mermaid``, name ``generated``), which the next Re-extract reads like any
uploaded diagram. Edited Mermaid is never parsed back into asset or flow rows.
"""

from fastapi import APIRouter, Depends, HTTPException

from backend.auth.dependencies import require_no_active_run, require_role
from backend.db import crud
from backend.export.context_diagram import (
    GENERATED_DIAGRAM_NAME,
    MAX_ROUTE_NODES,
    context_to_mermaid,
    split_generated_diagram,
)
from backend.export.report_inputs import stored_code_routes
from backend.image import validate_diagram_bytes
from backend.image.errors import DiagramValidationError
from backend.models.api import SaveDiagramRequest


router = APIRouter(prefix="/models", tags=["diagrams"])

_DIAGRAM_KEYS = ("id", "name", "kind", "content", "size_bytes", "position", "updated_at")


async def _require_model(model_id: str) -> dict:
    record = await crud.get_threat_model(model_id)
    if record is None:
        raise HTTPException(status_code=404, detail=f"Model '{model_id}' not found")
    return record


async def generate_context_diagram(model_id: str, record: dict) -> tuple[str, int]:
    """The model's context drawn as Mermaid, and how many code routes it knows of."""
    routes, route_count = stored_code_routes(record)
    source = context_to_mermaid(
        await crud.list_assets(model_id),
        await crud.list_flows(model_id),
        await crud.list_trust_boundaries(model_id),
        routes=routes,
        route_count=route_count,
    )
    return source, route_count


@router.get("/{model_id}/context-diagram")
async def get_context_diagram(
    model_id: str,
    _authz: None = Depends(require_role("viewer", "model_id", "model")),
) -> dict:
    """The diagram generated from the current context, and the saved edit if there is one.

    ``source`` is "" when the model has no context yet. ``edited`` is the
    stored ``generated`` diagram (the one the next Re-extract reads), or null.
    """
    record = await _require_model(model_id)
    source, route_count = await generate_context_diagram(model_id, record)
    _, edited = split_generated_diagram(await crud.list_model_diagrams(model_id))
    return {
        "source": source,
        "route_count": route_count,
        "routes_shown": min(route_count, MAX_ROUTE_NODES),
        "edited": {k: edited.get(k) for k in _DIAGRAM_KEYS} if edited else None,
    }


@router.put("/{model_id}/diagrams/generated")
async def save_generated_diagram(
    model_id: str,
    body: SaveDiagramRequest,
    _authz: None = Depends(require_role("editor", "model_id", "model")),
) -> dict:
    """Save an edited context diagram as the model's ``generated`` input diagram.

    Checked like an uploaded ``.mmd`` (size, UTF-8, a Mermaid diagram type on
    the first line) and against the stored set's limits (5 diagrams, 200 KB of
    Mermaid). Saving again replaces it. 409 while a run or extraction is in
    progress: an extraction reads the stored diagrams.
    """
    await require_no_active_run(model_id)
    await _require_model(model_id)
    raw = body.content.encode("utf-8")
    try:
        validate_diagram_bytes(f"{GENERATED_DIAGRAM_NAME}.mmd", raw)
        diagram_id = await crud.upsert_named_mermaid_diagram(
            model_id, GENERATED_DIAGRAM_NAME, body.content
        )
    except DiagramValidationError as e:
        raise HTTPException(status_code=422, detail=str(e)) from e
    row = await crud.get_model_diagram(diagram_id) or {}
    return {k: row.get(k) for k in _DIAGRAM_KEYS}
