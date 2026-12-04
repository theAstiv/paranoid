"""Model versions: a frozen snapshot per completed run or extract (Phase 2 A4, D4).

The live tables (threats, assets, flows, trust_boundaries) stay "the current
version", so every existing query, comment, vector row and export is
untouched. Each completed run, context extraction or CLI run also writes one
``threat_model_versions`` row whose JSON snapshot is read-only (D5): it can be
listed, read and diffed, never reviewed.

The snapshot is built from the rows through the connection it is given, so
the COMPLETE handler can write it in the same writer() transaction as the
threat batch (a run that fails to save its threats saves no version either),
and migration 0022 can backfill it on the migration's own connection.
"""

import hashlib
import json
import logging
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

import aiosqlite
from pydantic import ValidationError

from backend.config import settings
from backend.db.connection import db
from backend.db.gap_utils import decode_gap_summaries
from backend.models.extended import (
    ModelSnapshot,
    ReusableOutputs,
    SnapshotDiagram,
    SnapshotRunConfig,
    VersionKind,
)


logger = logging.getLogger(__name__)

_METADATA_COLUMNS = "id, model_id, number, kind, run_id, threat_count, created_by, created_at"


@dataclass
class RunOutputs:
    """What a run produced that isn't in the live rows yet when its snapshot is taken.

    The COMPLETE handler saves gap summaries, code summary and usage after the
    threat batch; passing them here makes the snapshot hold this run's values
    rather than the previous run's still on the model row.
    """

    gap_summaries: list[str] = field(default_factory=list)
    code_summary: dict[str, Any] | None = None
    usage_summary: dict[str, Any] | None = None
    # The system summary and the cache keys of the steps behind summary and
    # code_summary, for the next Re-run to reuse (A7). Only the run knows them.
    summary: str | None = None
    cache_keys: dict[str, str] = field(default_factory=dict)
    # The review decisions this run carried from an earlier version (A6), as
    # the COMPLETE event's carried_review field. Kept so Results' "What
    # changed" card can show it after the live event is gone.
    carried_review: dict[str, Any] | None = None


async def _rows(conn: aiosqlite.Connection, sql: str, params: tuple) -> list[dict[str, Any]]:
    # By column name from the cursor, so this works whatever the row_factory is.
    async with conn.execute(sql, params) as cursor:
        names = [column[0] for column in cursor.description]
        return [dict(zip(names, row, strict=True)) for row in await cursor.fetchall()]


def _json_or_none(raw: str | None) -> Any:
    if not raw:
        return None
    try:
        return json.loads(raw)
    except (TypeError, ValueError):
        return None


def _decode_threat(row: dict[str, Any]) -> dict[str, Any]:
    # The same decoding as crud.list_threats, so snapshots and live rows diff alike.
    row["mitigations"] = json.loads(row["mitigations"])
    for column in ("dependency_ref", "attack_techniques"):
        if row.get(column):
            row[column] = json.loads(row[column])
    return row


def _diagrams_hash(diagrams: list[SnapshotDiagram]) -> str | None:
    if not diagrams:
        return None
    joined = "\n".join(f"{d.name}\t{d.kind}\t{d.sha256}" for d in diagrams)
    return hashlib.sha256(joined.encode()).hexdigest()


async def build_snapshot(
    conn: aiosqlite.Connection,
    model_id: str,
    *,
    run_config: SnapshotRunConfig | None = None,
    outputs: RunOutputs | None = None,
) -> ModelSnapshot:
    """The model's current content as a snapshot, read through ``conn``.

    run_config defaults to what the model row records (no temperature: only
    the run knows it). outputs defaults to the model row's stored summaries.
    Raises LookupError if the model doesn't exist.
    """
    models = await _rows(conn, "SELECT * FROM threat_models WHERE id = ?", (model_id,))
    if not models:
        raise LookupError(f"Model '{model_id}' not found")
    model = models[0]

    threats = [
        _decode_threat(row)
        for row in await _rows(
            conn, "SELECT * FROM threats WHERE model_id = ? ORDER BY created_at", (model_id,)
        )
    ]
    comments = await _rows(
        conn,
        "SELECT c.id, c.entity_id, c.parent_id, c.user_id, u.username, u.display_name, "
        "c.body, c.created_at, c.updated_at FROM comments c "
        "LEFT JOIN users u ON u.id = c.user_id "
        "WHERE c.threat_model_id = ? AND c.entity_type = 'threat' "
        "AND c.entity_id IN (SELECT id FROM threats WHERE model_id = ?) "
        "ORDER BY c.created_at",
        (model_id, model_id),
    )
    assets = await _rows(
        conn, "SELECT * FROM assets WHERE model_id = ? ORDER BY created_at", (model_id,)
    )
    flows = await _rows(
        conn, "SELECT * FROM flows WHERE model_id = ? ORDER BY created_at", (model_id,)
    )
    boundaries = await _rows(
        conn, "SELECT * FROM trust_boundaries WHERE model_id = ? ORDER BY created_at", (model_id,)
    )
    diagram_rows = await _rows(
        conn,
        "SELECT id, name, kind, content FROM model_diagrams WHERE model_id = ? "
        "ORDER BY position ASC, created_at ASC",
        (model_id,),
    )
    diagrams = [
        SnapshotDiagram(
            id=row["id"],
            name=row["name"],
            kind=row["kind"],
            sha256=hashlib.sha256((row["content"] or "").encode()).hexdigest(),
        )
        for row in diagram_rows
    ]

    if run_config is None:
        has_ai = model.get("has_ai_components")
        run_config = SnapshotRunConfig(
            provider=model.get("provider"),
            model=model.get("model"),
            framework=model.get("framework"),
            iterations=model.get("iteration_count"),
            scoring_method=model.get("scoring_method"),
            has_ai_components=None if has_ai is None else bool(has_ai),
        )
    if outputs is None:
        code_summary = _json_or_none(model.get("code_summary"))
        usage_summary = _json_or_none(model.get("usage_summary"))
        outputs = RunOutputs(
            gap_summaries=decode_gap_summaries(model.get("gap_summaries")),
            code_summary=code_summary if isinstance(code_summary, dict) else None,
            usage_summary=usage_summary if isinstance(usage_summary, dict) else None,
        )
    assumptions = _json_or_none(model.get("assumptions"))

    return ModelSnapshot(
        threats=threats,
        comments=comments,
        assets=assets,
        flows=flows,
        trust_boundaries=boundaries,
        gap_summaries=outputs.gap_summaries,
        code_summary=outputs.code_summary,
        usage_summary=outputs.usage_summary,
        assumptions=[str(a) for a in assumptions] if isinstance(assumptions, list) else [],
        run_config=run_config,
        diagrams=diagrams,
        diagrams_hash=_diagrams_hash(diagrams),
        summary=outputs.summary,
        cache_keys=outputs.cache_keys,
        carried_review=outputs.carried_review,
    )


async def insert_version(
    conn: aiosqlite.Connection,
    model_id: str,
    kind: VersionKind,
    snapshot: ModelSnapshot,
    *,
    run_id: str | None = None,
    created_by: str | None = None,
    created_at: str | None = None,
    retention: int | None = None,
) -> int:
    """Insert the next version of the model and prune old ones; returns its number.

    Must run inside a transaction (db.writer() or the migration's), which
    makes the MAX(number) + 1 read and the insert atomic. retention defaults
    to MODEL_VERSION_RETENTION; 0 keeps everything.
    """
    async with conn.execute(
        "SELECT COALESCE(MAX(number), 0) FROM threat_model_versions WHERE model_id = ?",
        (model_id,),
    ) as cursor:
        row = await cursor.fetchone()
    number = int(row[0]) + 1
    now = datetime.now(UTC).isoformat()
    await conn.execute(
        """
        INSERT INTO threat_model_versions (
            id, model_id, number, kind, run_id, snapshot, threat_count,
            created_by, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            str(uuid.uuid4()),
            model_id,
            number,
            kind,
            run_id,
            snapshot.model_dump_json(),
            len(snapshot.threats),
            created_by,
            created_at or now,
            now,
        ),
    )
    keep = settings.model_version_retention if retention is None else retention
    if keep > 0:
        await conn.execute(
            "DELETE FROM threat_model_versions WHERE model_id = ? AND number <= ?",
            (model_id, number - keep),
        )
    return number


async def create_version(
    model_id: str,
    kind: VersionKind,
    *,
    conn: aiosqlite.Connection | None = None,
    run_id: str | None = None,
    created_by: str | None = None,
    run_config: SnapshotRunConfig | None = None,
    outputs: RunOutputs | None = None,
) -> int:
    """Snapshot the model's current rows as its next version; returns the number.

    conn: a db.writer() connection to write on (the caller commits). Without
    it, a writer() transaction of its own is opened.
    """
    if conn is None:
        async with db.writer() as own:
            return await create_version(
                model_id,
                kind,
                conn=own,
                run_id=run_id,
                created_by=created_by,
                run_config=run_config,
                outputs=outputs,
            )
    snapshot = await build_snapshot(conn, model_id, run_config=run_config, outputs=outputs)
    return await insert_version(
        conn, model_id, kind, snapshot, run_id=run_id, created_by=created_by
    )


async def try_create_version(
    model_id: str,
    kind: VersionKind,
    *,
    conn: aiosqlite.Connection | None = None,
    run_id: str | None = None,
    created_by: str | None = None,
    run_config: SnapshotRunConfig | None = None,
    outputs: RunOutputs | None = None,
) -> int | None:
    """create_version that logs a failure instead of raising; returns None then.

    Inside a caller's transaction the version is written under a SAVEPOINT, so
    a failed snapshot is undone on its own and the caller's rows (the run's
    threats) still commit.
    """
    try:
        if conn is None:
            return await create_version(
                model_id,
                kind,
                run_id=run_id,
                created_by=created_by,
                run_config=run_config,
                outputs=outputs,
            )
        await conn.execute("SAVEPOINT model_version")
        try:
            number = await create_version(
                model_id,
                kind,
                conn=conn,
                run_id=run_id,
                created_by=created_by,
                run_config=run_config,
                outputs=outputs,
            )
        except BaseException:
            await conn.execute("ROLLBACK TO model_version")
            await conn.execute("RELEASE model_version")
            raise
        await conn.execute("RELEASE model_version")
        return number
    except (aiosqlite.Error, LookupError, TypeError, ValueError):
        # ValueError covers pydantic's ValidationError and bad JSON in a row.
        logger.warning("Failed to save version of model %s", model_id, exc_info=True)
        return None


async def list_versions(model_id: str) -> list[dict[str, Any]]:
    """The model's versions, newest first, without their snapshots.

    Each row also has the snapshot's ``carried_review`` (or None), which is
    small, so Results can show it without loading a whole snapshot.
    """
    async with db.reader() as conn:
        rows = await _rows(
            conn,
            f"SELECT {_METADATA_COLUMNS}, "
            "json_extract(snapshot, '$.carried_review') AS carried_review "
            "FROM threat_model_versions WHERE model_id = ? ORDER BY number DESC",
            (model_id,),
        )
    for row in rows:
        carried = _json_or_none(row["carried_review"])
        row["carried_review"] = carried if isinstance(carried, dict) else None
    return rows


async def get_version(model_id: str, number: int) -> dict[str, Any] | None:
    """One version's metadata plus its parsed snapshot (``snapshot``), or None."""
    async with db.reader() as conn:
        rows = await _rows(
            conn,
            f"SELECT {_METADATA_COLUMNS}, snapshot FROM threat_model_versions "
            "WHERE model_id = ? AND number = ?",
            (model_id, number),
        )
    if not rows:
        return None
    row = rows[0]
    try:
        row["snapshot"] = ModelSnapshot.model_validate_json(row["snapshot"])
    except ValidationError:
        logger.error("Version %d of model %s has an unreadable snapshot", number, model_id)
        raise
    return row


async def latest_reusable_outputs(model_id: str) -> ReusableOutputs | None:
    """The latest version's summary and code summary with their cache keys, for a Re-run (A7).

    Only the newest version is offered, and the key comes from the same
    snapshot as the output it was computed for, so an output is never paired
    with another run's key. None when the model has no version, or its
    latest one holds no cache keys (an imported version, or one written
    before A7).
    """
    async with db.reader() as conn:
        rows = await _rows(
            conn,
            "SELECT number, json_extract(snapshot, '$.summary') AS summary, "
            "json_extract(snapshot, '$.code_summary') AS code_summary, "
            "json_extract(snapshot, '$.cache_keys') AS cache_keys "
            "FROM threat_model_versions WHERE model_id = ? ORDER BY number DESC LIMIT 1",
            (model_id,),
        )
    if not rows:
        return None
    row = rows[0]
    cache_keys = _json_or_none(row["cache_keys"])
    if not isinstance(cache_keys, dict) or not cache_keys:
        return None
    code_summary = _json_or_none(row["code_summary"])
    try:
        return ReusableOutputs(
            from_version=row["number"],
            summary=row["summary"] if isinstance(row["summary"], str) else None,
            code_summary=code_summary if isinstance(code_summary, dict) else None,
            cache_keys=cache_keys,
        )
    except ValidationError:
        logger.warning(
            "Version %d of model %s has unreadable reusable outputs; not reusing them",
            row["number"],
            model_id,
        )
        return None


async def current_snapshot(model_id: str) -> ModelSnapshot:
    """The live tables as a snapshot, for diffing a version against "current"."""
    async with db.reader() as conn:
        return await build_snapshot(conn, model_id)
