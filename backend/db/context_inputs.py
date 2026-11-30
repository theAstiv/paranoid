"""What a model's context was extracted from, and whether that has changed (Phase 2 A7, D7).

A Re-run reuses the stored context (assets, flows, boundaries) instead of
extracting it again. When the inputs the context came from have changed
since, it warns: "description, diagrams or code changed since the context
was extracted — Re-extract?".

The extraction-input hash covers exactly what the extraction steps read:

- the description;
- the assumptions (``extract_assets`` and ``summarize`` read them);
- the stored diagrams, by name, kind and content hash, in position order.
  An uploaded set is saved before the run starts, and an edited generated
  diagram (B2) is one of them, so editing it raises the warning too;
- the code source, as its id and the commit it was last indexed at. The
  source is remembered in ``threat_models.code_source_id``, so re-indexing it
  at a new commit, or deleting it, counts as "code changed".

It is recorded whenever the context is (re)generated: a run that extracts
(not one seeded from the stored context) and a Re-extract. NULL means
unknown (a model from before A7, or one the CLI imported); unknown never
warns.
"""

import hashlib
import json
import logging
from typing import Any

import aiosqlite

from backend.db.connection import db


logger = logging.getLogger(__name__)


async def _diagrams_digest(conn: aiosqlite.Connection, model_id: str) -> str | None:
    async with conn.execute(
        "SELECT name, kind, content FROM model_diagrams WHERE model_id = ? "
        "ORDER BY position ASC, created_at ASC",
        (model_id,),
    ) as cursor:
        rows = await cursor.fetchall()
    if not rows:
        return None
    joined = "\n".join(
        f"{name}\t{kind}\t{hashlib.sha256((content or '').encode()).hexdigest()}"
        for name, kind, content in rows
    )
    return hashlib.sha256(joined.encode()).hexdigest()


async def _code_ref(conn: aiosqlite.Connection, source_id: str | None) -> str | None:
    """The code source as ``<id>@<commit>``; None when there is none (or it was deleted)."""
    if not source_id:
        return None
    async with conn.execute(
        "SELECT resolved_sha, last_indexed_at FROM code_sources WHERE id = ?", (source_id,)
    ) as cursor:
        row = await cursor.fetchone()
    if row is None:
        return None
    # A source indexed before resolved_sha was recorded: its index time stands in.
    return f"{source_id}@{row[0] or row[1] or ''}"


def context_input_hash(
    description: str,
    assumptions: list[str] | None,
    diagrams_digest: str | None,
    code_ref: str | None,
) -> str:
    """The extraction-input hash of these inputs."""
    payload = {
        "description": description,
        "assumptions": [str(a) for a in assumptions or []],
        "diagrams": diagrams_digest,
        "code": code_ref,
    }
    return hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest()


async def compute_context_input_hash(
    model_id: str,
    description: str,
    assumptions: list[str] | None,
    code_source_id: str | None,
) -> str:
    """The hash of the model's inputs as they are now, with the given assumptions and source."""
    async with db.reader() as conn:
        diagrams = await _diagrams_digest(conn, model_id)
        code = await _code_ref(conn, code_source_id)
    return context_input_hash(description, assumptions, diagrams, code)


async def record_extraction_inputs(
    model_id: str,
    description: str,
    assumptions: list[str] | None,
    code_source_id: str | None,
) -> None:
    """Remember what the model's context was just extracted from."""
    digest = await compute_context_input_hash(model_id, description, assumptions, code_source_id)
    async with db.writer() as conn:
        await conn.execute(
            "UPDATE threat_models SET context_input_hash = ?, code_source_id = ? WHERE id = ?",
            (digest, code_source_id or None, model_id),
        )


async def try_record_extraction_inputs(
    model_id: str,
    description: str,
    assumptions: list[str] | None,
    code_source_id: str | None,
) -> None:
    """record_extraction_inputs that logs a failure: the warning is advisory."""
    try:
        await record_extraction_inputs(model_id, description, assumptions, code_source_id)
    except aiosqlite.Error:
        logger.warning(
            "Failed to record the extraction inputs of model %s", model_id, exc_info=True
        )


def decode_assumptions(raw: str | None) -> list[str]:
    """threat_models.assumptions (a JSON array string) as a list; [] if unset or unreadable."""
    if not raw:
        return []
    try:
        parsed = json.loads(raw)
    except (TypeError, ValueError):
        return []
    return [str(a) for a in parsed] if isinstance(parsed, list) else []


async def is_context_stale(record: dict[str, Any], assumptions: list[str] | None = None) -> bool:
    """True when the inputs differ from the ones the stored context was extracted from.

    record: the threat_models row. assumptions: the ones a Re-run was sent;
    None uses the model's stored assumptions (what Results' Re-run sends).
    False when the extraction inputs are unknown.
    """
    stored = record.get("context_input_hash")
    if not stored:
        return False
    if assumptions is None:
        assumptions = decode_assumptions(record.get("assumptions"))
    current = await compute_context_input_hash(
        record["id"], record.get("description") or "", assumptions, record.get("code_source_id")
    )
    return current != stored


async def try_is_context_stale(
    record: dict[str, Any], assumptions: list[str] | None = None
) -> bool:
    """is_context_stale that logs a DB error and reports "not stale"."""
    try:
        return await is_context_stale(record, assumptions)
    except aiosqlite.Error:
        logger.warning(
            "Could not check whether the context of model %s is stale",
            record.get("id"),
            exc_info=True,
        )
        return False
