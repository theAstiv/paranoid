"""Async CRUD operations for SQLite database."""

import json
import logging
import uuid
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import aiosqlite

from backend.db.connection import db
from backend.db.kept_context import endpoint_key
from backend.image.errors import DiagramValidationError
from backend.image.validation import MAX_DIAGRAMS, MAX_TOTAL_MERMAID_BYTES, sanitize_diagram_name
from backend.models.enums import DiagramFormat
from backend.models.extended import DiagramData


logger = logging.getLogger(__name__)


def generate_id() -> str:
    """Generate a UUID for database records."""
    return str(uuid.uuid4())


def now_iso() -> str:
    """Get current timestamp in ISO 8601 format."""
    return datetime.now(UTC).isoformat()


# Appended to a DELETE FROM threat_models: leaves models with a run in progress alone.
_NO_RUN_IN_PROGRESS = (
    "NOT EXISTS (SELECT 1 FROM live_runs WHERE subject_type = 'model' "
    "AND subject_id = threat_models.id AND status = 'running')"
)


# Threat Models CRUD


async def create_threat_model(
    title: str,
    description: str,
    provider: str,
    model: str,
    framework: str = "STRIDE",
    iteration_count: int = 1,
    project_id: str | None = None,
    scoring_method: str = "dread",
) -> str:
    """Create a new threat model.

    project_id defaults to the Default Project sentinel when not supplied,
    so every model always resolves to a project — required for require_role()
    checks and project-scoped RAG to work correctly.
    """
    from backend.db.crud_projects import DEFAULT_PROJECT_ID

    model_id = generate_id()
    now = now_iso()

    conn = await db.get()
    await conn.execute(
        """
        INSERT INTO threat_models (
            id, title, description, framework, provider, model,
            status, iteration_count, created_at, updated_at, project_id,
            scoring_method
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            model_id,
            title,
            description,
            framework,
            provider,
            model,
            "pending",
            iteration_count,
            now,
            now,
            project_id or DEFAULT_PROJECT_ID,
            scoring_method,
        ),
    )
    await conn.commit()

    logger.info(f"Created threat model {model_id}")
    return model_id


async def get_threat_model(model_id: str) -> dict[str, Any] | None:
    """Get a threat model by ID."""
    async with db.reader() as conn:
        async with conn.execute("SELECT * FROM threat_models WHERE id = ?", (model_id,)) as cursor:
            row = await cursor.fetchone()
            return dict(row) if row else None


async def update_threat_model_status(model_id: str, status: str) -> None:
    """Update threat model status."""
    conn = await db.get()
    await conn.execute(
        """
        UPDATE threat_models
        SET status = ?, updated_at = ?
        WHERE id = ?
        """,
        (status, now_iso(), model_id),
    )
    await conn.commit()

    logger.info(f"Updated threat model {model_id} status to {status}")


async def fail_interrupted_runs() -> int:
    """Mark 'in_progress' models that have no live run row 'failed'; returns how many.

    Called once at startup, after the stale-run sweep. A model with a 'running'
    row is left alone: its run may belong to another server on this database.
    One with no row at all lost its run to a stop or crash before runs were
    recorded (backend/pipeline/live_runs.py) and would otherwise show as
    running forever.
    """
    conn = await db.get()
    cursor = await conn.execute(
        """
        UPDATE threat_models SET status = 'failed', updated_at = ?
        WHERE status = 'in_progress' AND id NOT IN (
            SELECT subject_id FROM live_runs
            WHERE subject_type = 'model' AND kind = 'run' AND status = 'running'
        )
        """,
        (now_iso(),),
    )
    await conn.commit()
    return cursor.rowcount


async def update_threat_model(
    model_id: str,
    title: str | None = None,
    description: str | None = None,
    framework: str | None = None,
    status: str | None = None,
    gap_summaries: str | None = None,
    code_summary: str | None = None,
    assumptions: str | None = None,
    usage_summary: str | None = None,
    scoring_method: str | None = None,
    has_ai_components: bool | None = None,
) -> None:
    """
    Update threat model details. Only provided fields will be updated.

    Args:
        model_id: ID of threat model to update
        title: Model title
        description: Model description
        framework: Framework (STRIDE, MAESTRO, etc.)
        status: Status (pending, in_progress, completed, failed)
        gap_summaries: JSON-encoded list of per-iteration gap analysis strings
        code_summary: JSON-encoded CodeSummary dict from code analysis
        assumptions: JSON-encoded list of assumption strings
        usage_summary: JSON-encoded RunUsage dict (backend/models/usage.py) from
            the COMPLETE event's data.usage
        scoring_method: "dread" | "cvss" | "both"
        has_ai_components: the run's "AI components" flag, reused by a re-run
    """
    update_fields = []
    params = []

    if title is not None:
        update_fields.append("title = ?")
        params.append(title)

    if description is not None:
        update_fields.append("description = ?")
        params.append(description)

    if framework is not None:
        update_fields.append("framework = ?")
        params.append(framework)

    if status is not None:
        update_fields.append("status = ?")
        params.append(status)

    if gap_summaries is not None:
        update_fields.append("gap_summaries = ?")
        params.append(gap_summaries)

    if code_summary is not None:
        update_fields.append("code_summary = ?")
        params.append(code_summary)

    if assumptions is not None:
        update_fields.append("assumptions = ?")
        params.append(assumptions)

    if usage_summary is not None:
        update_fields.append("usage_summary = ?")
        params.append(usage_summary)

    if scoring_method is not None:
        update_fields.append("scoring_method = ?")
        params.append(scoring_method)

    if has_ai_components is not None:
        update_fields.append("has_ai_components = ?")
        params.append(int(has_ai_components))

    # Always update timestamp
    update_fields.append("updated_at = ?")
    params.append(now_iso())
    params.append(model_id)

    if len(update_fields) == 1:
        logger.warning(f"No fields provided to update for model {model_id}")
        return

    query = f"UPDATE threat_models SET {', '.join(update_fields)} WHERE id = ?"

    conn = await db.get()
    await conn.execute(query, params)
    await conn.commit()

    logger.info(f"Updated threat model {model_id}")


async def list_threat_models(
    limit: int = 50,
    framework: str | None = None,
    status: str | None = None,
    project_id: str | None = None,
    project_ids: list[str] | None = None,
) -> list[dict[str, Any]]:
    """List threat models with per-model threat counts, optionally filtered.

    project_ids restricts to those projects (empty list → no rows); it is applied
    in SQL so that `limit` counts only visible models.

    Excludes seed-pattern buckets (provider = 'seed'), which are internal
    containers for RAG seed threats and not user-facing models.
    """
    conditions = ["tm.provider != 'seed'"]
    params: list[Any] = []

    if framework is not None:
        conditions.append("tm.framework = ?")
        params.append(framework)

    if status is not None:
        conditions.append("tm.status = ?")
        params.append(status)

    if project_id is not None:
        conditions.append("tm.project_id = ?")
        params.append(project_id)

    if project_ids is not None:
        if not project_ids:
            return []
        conditions.append(f"tm.project_id IN ({','.join('?' * len(project_ids))})")
        params.extend(project_ids)

    where = f"WHERE {' AND '.join(conditions)}" if conditions else ""
    params.append(limit)

    async with db.reader() as conn:
        async with conn.execute(
            f"""
            SELECT
                tm.*,
                COUNT(t.id) AS threat_count
            FROM threat_models tm
            LEFT JOIN threats t ON t.model_id = tm.id
            {where}
            GROUP BY tm.id
            ORDER BY tm.created_at DESC
            LIMIT ?
            """,
            params,
        ) as cursor:
            rows = await cursor.fetchall()
            return [dict(row) for row in rows]


async def find_threat_model_by_prefix(prefix: str) -> dict[str, Any] | None:
    """Find a threat model by ID prefix (first N characters).

    Returns the first match if the prefix is unambiguous, or None if no match.
    Raises ValueError if the prefix matches more than one model.
    """
    async with db.reader() as conn:
        async with conn.execute(
            "SELECT * FROM threat_models WHERE id LIKE ? ORDER BY created_at DESC",
            (f"{prefix}%",),
        ) as cursor:
            rows = await cursor.fetchall()

    if not rows:
        return None
    if len(rows) > 1:
        raise ValueError(
            f"Prefix '{prefix}' is ambiguous — matches {len(rows)} models. Use more characters."
        )
    return dict(rows[0])


# Threats CRUD


async def create_threat(
    model_id: str,
    name: str,
    description: str,
    target: str,
    impact: str,
    likelihood: str,
    mitigations: list[str],
    stride_category: str | None = None,
    maestro_category: str | None = None,
    dread_score: float | None = None,
    dread_damage: float | None = None,
    dread_reproducibility: float | None = None,
    dread_exploitability: float | None = None,
    dread_affected_users: float | None = None,
    dread_discoverability: float | None = None,
    iteration_number: int = 1,
    source: str = "llm",
    confidence: float | None = None,
    dependency_ref: dict[str, Any] | None = None,
    attack_techniques: list[dict[str, Any]] | None = None,
    cvss_vector: str | None = None,
    cvss_score: float | None = None,
    cvss_severity: str | None = None,
    *,
    conn: aiosqlite.Connection | None = None,
) -> str:
    """Create a new threat.

    conn: a db.writer() connection to insert on; the caller commits. Without
    it the row is inserted and committed on the shared connection.
    """
    threat_id = generate_id()
    now = now_iso()
    mitigations_json = json.dumps(mitigations)
    dependency_ref_json = json.dumps(dependency_ref) if dependency_ref is not None else None
    attack_techniques_json = (
        json.dumps(attack_techniques) if attack_techniques is not None else None
    )

    owns_commit = conn is None
    if conn is None:
        conn = await db.get()
    await conn.execute(
        """
        INSERT INTO threats (
            id, model_id, stride_category, maestro_category, name,
            description, target, impact, likelihood,
            dread_damage, dread_reproducibility, dread_exploitability,
            dread_affected_users, dread_discoverability, dread_score,
            mitigations, status, iteration_number, source, confidence,
            dependency_ref, attack_techniques, cvss_vector, cvss_score,
            cvss_severity, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            threat_id,
            model_id,
            stride_category,
            maestro_category,
            name,
            description,
            target,
            impact,
            likelihood,
            dread_damage,
            dread_reproducibility,
            dread_exploitability,
            dread_affected_users,
            dread_discoverability,
            dread_score,
            mitigations_json,
            "pending",
            iteration_number,
            source,
            confidence,
            dependency_ref_json,
            attack_techniques_json,
            cvss_vector,
            cvss_score,
            cvss_severity,
            now,
            now,
        ),
    )
    if owns_commit:
        await conn.commit()
        logger.info(f"Created threat {threat_id} for model {model_id}")
    return threat_id


async def get_threat(threat_id: str) -> dict[str, Any] | None:
    """Get a threat by ID."""
    async with db.reader() as conn:
        async with conn.execute("SELECT * FROM threats WHERE id = ?", (threat_id,)) as cursor:
            row = await cursor.fetchone()
            if row:
                threat = dict(row)
                threat["mitigations"] = json.loads(threat["mitigations"])
                if threat.get("dependency_ref"):
                    threat["dependency_ref"] = json.loads(threat["dependency_ref"])
                if threat.get("attack_techniques"):
                    threat["attack_techniques"] = json.loads(threat["attack_techniques"])
                return threat
            return None


async def list_threats(model_id: str, status: str | None = None) -> list[dict[str, Any]]:
    """List threats for a model, optionally filtered by status."""
    async with db.reader() as conn:
        if status:
            query = "SELECT * FROM threats WHERE model_id = ? AND status = ? ORDER BY created_at"
            params = (model_id, status)
        else:
            query = "SELECT * FROM threats WHERE model_id = ? ORDER BY created_at"
            params = (model_id,)

        async with conn.execute(query, params) as cursor:
            rows = await cursor.fetchall()
            threats = []
            for row in rows:
                threat = dict(row)
                threat["mitigations"] = json.loads(threat["mitigations"])
                if threat.get("dependency_ref"):
                    threat["dependency_ref"] = json.loads(threat["dependency_ref"])
                if threat.get("attack_techniques"):
                    threat["attack_techniques"] = json.loads(threat["attack_techniques"])
                threats.append(threat)
            return threats


async def update_threat_status(threat_id: str, status: str) -> None:
    """Update threat status (pending/approved/rejected)."""
    conn = await db.get()
    await conn.execute(
        """
        UPDATE threats
        SET status = ?, updated_at = ?
        WHERE id = ?
        """,
        (status, now_iso(), threat_id),
    )
    await conn.commit()

    logger.info(f"Updated threat {threat_id} status to {status}")


async def get_threats_by_ids(threat_ids: list[str]) -> list[dict[str, Any]]:
    """Fetch multiple threats by their IDs."""
    if not threat_ids:
        return []
    async with db.reader() as conn:
        placeholders = ",".join("?" for _ in threat_ids)
        async with conn.execute(
            f"SELECT * FROM threats WHERE id IN ({placeholders})",
            threat_ids,
        ) as cursor:
            rows = await cursor.fetchall()
            return [dict(row) for row in rows]


async def bulk_update_threat_status(threat_ids: list[str], status: str) -> int:
    """Bulk-update threat status in a single statement. Returns rows affected."""
    if not threat_ids:
        return 0
    conn = await db.get()
    now = now_iso()
    placeholders = ",".join("?" for _ in threat_ids)
    cursor = await conn.execute(
        f"UPDATE threats SET status = ?, updated_at = ? WHERE id IN ({placeholders})",
        [status, now, *threat_ids],
    )
    await conn.commit()
    updated = cursor.rowcount
    logger.info(f"Bulk-updated {updated} threats to status={status}")
    return updated


async def update_threat(
    threat_id: str,
    name: str | None = None,
    description: str | None = None,
    target: str | None = None,
    impact: str | None = None,
    likelihood: str | None = None,
    mitigations: list[str] | None = None,
    stride_category: str | None = None,
    maestro_category: str | None = None,
    dread_damage: int | None = None,
    dread_reproducibility: int | None = None,
    dread_exploitability: int | None = None,
    dread_affected_users: int | None = None,
    dread_discoverability: int | None = None,
    dread_score: float | None = None,
    cvss_vector: str | None = None,
    cvss_score: float | None = None,
    cvss_severity: str | None = None,
    clear_cvss: bool = False,
) -> None:
    """
    Update threat details. Only provided fields will be updated.

    Args:
        threat_id: ID of threat to update
        name: Threat name
        description: Threat description
        target: Threat target
        impact: Impact assessment
        likelihood: Likelihood assessment
        mitigations: List of mitigation strategies
        stride_category: STRIDE category
        maestro_category: MAESTRO category
        dread_damage: DREAD damage score (0-10)
        dread_reproducibility: DREAD reproducibility score (0-10)
        dread_exploitability: DREAD exploitability score (0-10)
        dread_affected_users: DREAD affected users score (0-10)
        dread_discoverability: DREAD discoverability score (0-10)
        dread_score: Overall DREAD score
        cvss_vector: CVSS v3.1 base vector string, e.g. "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
        cvss_score: CVSS base score — always computed server-side from cvss_vector
            by the caller (backend.scoring.cvss31.score_and_severity), never
            accepted from a client directly
        cvss_severity: CVSS severity rating — computed the same way as cvss_score
        clear_cvss: explicitly NULL all three cvss_* columns, distinct from
            simply omitting cvss_vector/cvss_score/cvss_severity (which, like
            every other field here, means "leave unchanged") — needed because
            None is otherwise indistinguishable from "not provided" for this
            function's "only provided fields updated" convention
    """
    # Build dynamic UPDATE query for only provided fields
    update_fields = []
    params = []

    if name is not None:
        update_fields.append("name = ?")
        params.append(name)

    if description is not None:
        update_fields.append("description = ?")
        params.append(description)

    if target is not None:
        update_fields.append("target = ?")
        params.append(target)

    if impact is not None:
        update_fields.append("impact = ?")
        params.append(impact)

    if likelihood is not None:
        update_fields.append("likelihood = ?")
        params.append(likelihood)

    if mitigations is not None:
        update_fields.append("mitigations = ?")
        params.append(json.dumps(mitigations))

    if stride_category is not None:
        update_fields.append("stride_category = ?")
        params.append(stride_category)

    if maestro_category is not None:
        update_fields.append("maestro_category = ?")
        params.append(maestro_category)

    if dread_damage is not None:
        update_fields.append("dread_damage = ?")
        params.append(dread_damage)

    if dread_reproducibility is not None:
        update_fields.append("dread_reproducibility = ?")
        params.append(dread_reproducibility)

    if dread_exploitability is not None:
        update_fields.append("dread_exploitability = ?")
        params.append(dread_exploitability)

    if dread_affected_users is not None:
        update_fields.append("dread_affected_users = ?")
        params.append(dread_affected_users)

    if dread_discoverability is not None:
        update_fields.append("dread_discoverability = ?")
        params.append(dread_discoverability)

    if dread_score is not None:
        update_fields.append("dread_score = ?")
        params.append(dread_score)

    if clear_cvss:
        update_fields.append("cvss_vector = ?")
        params.append(None)
        update_fields.append("cvss_score = ?")
        params.append(None)
        update_fields.append("cvss_severity = ?")
        params.append(None)
    else:
        if cvss_vector is not None:
            update_fields.append("cvss_vector = ?")
            params.append(cvss_vector)

        if cvss_score is not None:
            update_fields.append("cvss_score = ?")
            params.append(cvss_score)

        if cvss_severity is not None:
            update_fields.append("cvss_severity = ?")
            params.append(cvss_severity)

    # Always update the updated_at timestamp
    update_fields.append("updated_at = ?")
    params.append(now_iso())

    # Add threat_id as final parameter
    params.append(threat_id)

    if len(update_fields) == 1:  # Only updated_at, nothing to update
        logger.warning(f"No fields provided to update for threat {threat_id}")
        return

    query = f"UPDATE threats SET {', '.join(update_fields)} WHERE id = ?"

    conn = await db.get()
    await conn.execute(query, params)
    await conn.commit()

    logger.info(f"Updated threat {threat_id} with {len(update_fields)} fields")


# Assets CRUD


async def create_asset(
    model_id: str,
    asset_type: str,
    name: str,
    description: str,
    user_edited: bool = False,
    *,
    conn: aiosqlite.Connection | None = None,
) -> str:
    """Create a new asset. conn: see create_threat.

    user_edited=True marks a row a user added, which Re-extract keeps
    (clear_model_data(preserve_user_edits=True)). Pipeline rows record their
    name as generated_key instead; see backend/db/kept_context.py.
    """
    asset_id = generate_id()
    now = now_iso()

    owns_commit = conn is None
    if conn is None:
        conn = await db.get()
    await conn.execute(
        """
        INSERT INTO assets (
            id, model_id, type, name, description, user_edited, generated_key, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            asset_id,
            model_id,
            asset_type,
            name,
            description,
            int(user_edited),
            None if user_edited else name,
            now,
        ),
    )
    if owns_commit:
        await conn.commit()

    return asset_id


async def list_assets(model_id: str) -> list[dict[str, Any]]:
    """List all assets for a model."""
    async with db.reader() as conn:
        async with conn.execute(
            "SELECT * FROM assets WHERE model_id = ? ORDER BY created_at", (model_id,)
        ) as cursor:
            rows = await cursor.fetchall()
            return [dict(row) for row in rows]


async def update_asset(
    asset_id: str,
    name: str | None = None,
    description: str | None = None,
    asset_type: str | None = None,
) -> None:
    """
    Update asset details. Only provided fields will be updated.

    Any update marks the row user_edited, so Re-extract keeps it.

    Args:
        asset_id: ID of asset to update
        name: Asset name
        description: Asset description
        asset_type: Asset type (Asset/Entity)
    """
    update_fields = []
    params = []

    if name is not None:
        update_fields.append("name = ?")
        params.append(name)

    if description is not None:
        update_fields.append("description = ?")
        params.append(description)

    if asset_type is not None:
        update_fields.append("type = ?")
        params.append(asset_type)

    if not update_fields:
        logger.warning(f"No fields provided to update for asset {asset_id}")
        return

    update_fields.append("user_edited = 1")
    params.append(asset_id)

    query = f"UPDATE assets SET {', '.join(update_fields)} WHERE id = ?"

    conn = await db.get()
    await conn.execute(query, params)
    await conn.commit()

    logger.info(f"Updated asset {asset_id}")


async def delete_threat(threat_id: str) -> None:
    """
    Delete a threat and its associated data.

    Args:
        threat_id: ID of threat to delete
    """
    from backend.db.crud_comments import delete_entity_comments

    await delete_entity_comments("threat", threat_id)

    conn = await db.get()
    await conn.execute("DELETE FROM threats WHERE id = ?", (threat_id,))
    await conn.commit()

    logger.info(f"Deleted threat {threat_id}")


async def create_dependency_scan(
    model_id: str,
    package: str,
    version: str,
    source_mode: str,
    analysis: dict[str, Any],
) -> str:
    """Persist one package's raw dependency capability analysis for a model."""
    scan_id = generate_id()
    now = now_iso()

    conn = await db.get()
    await conn.execute(
        """
        INSERT INTO dependency_scans (
            id, model_id, package, version, source_mode, analysis,
            created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (scan_id, model_id, package, version, source_mode, json.dumps(analysis), now, now),
    )
    await conn.commit()

    logger.info(f"Created dependency scan {scan_id} for model {model_id} ({package}@{version})")
    return scan_id


async def list_dependency_scans(model_id: str) -> list[dict[str, Any]]:
    """List dependency scans for a model, most recently created first."""
    async with db.reader() as conn:
        async with conn.execute(
            "SELECT * FROM dependency_scans WHERE model_id = ? ORDER BY created_at DESC",
            (model_id,),
        ) as cursor:
            rows = await cursor.fetchall()
            scans = []
            for row in rows:
                scan = dict(row)
                scan["analysis"] = json.loads(scan["analysis"])
                scans.append(scan)
            return scans


async def get_asset(asset_id: str) -> dict[str, Any] | None:
    """Get an asset by ID."""
    async with db.reader() as conn:
        async with conn.execute("SELECT * FROM assets WHERE id = ?", (asset_id,)) as cursor:
            row = await cursor.fetchone()
            return dict(row) if row else None


async def delete_asset(asset_id: str) -> None:
    """Delete an asset by ID."""
    from backend.db.crud_comments import delete_entity_comments

    await delete_entity_comments("asset", asset_id)

    conn = await db.get()
    await conn.execute("DELETE FROM assets WHERE id = ?", (asset_id,))
    await conn.commit()
    logger.info(f"Deleted asset {asset_id}")


async def update_usage_summary(
    model_id: str, transform: Callable[[dict[str, Any] | None], dict[str, Any] | None]
) -> None:
    """Replace a model's usage_summary with ``transform(current)``.

    One db.writer() transaction, so two enrichment calls finishing together
    can't both read the old summary and drop the other's tokens. A None from
    ``transform`` leaves the row as it was.
    """
    async with db.writer() as conn:
        async with conn.execute(
            "SELECT usage_summary FROM threat_models WHERE id = ?", (model_id,)
        ) as cursor:
            row = await cursor.fetchone()
        if row is None:
            return
        current = json.loads(row[0]) if row[0] else None
        updated = transform(current)
        if updated is None:
            return
        await conn.execute(
            "UPDATE threat_models SET usage_summary = ?, updated_at = ? WHERE id = ?",
            (json.dumps(updated), now_iso(), model_id),
        )


async def delete_threat_model(model_id: str) -> bool:
    """
    Delete a threat model and all associated data, unless it has a run in progress.

    The run check is part of the DELETE, so a run that starts between a
    separate check and the delete can't be deleted under.

    Args:
        model_id: ID of threat model to delete

    Returns:
        True if deleted; False if the model has a run in progress (or doesn't exist).
    """
    conn = await db.get()

    # CASCADE handles all related records.
    cursor = await conn.execute(
        f"DELETE FROM threat_models WHERE id = ? AND {_NO_RUN_IN_PROGRESS}",
        (model_id,),
    )
    await conn.commit()

    deleted = cursor.rowcount > 0
    if deleted:
        logger.info(f"Deleted threat model {model_id}")
    return deleted


async def delete_unrun_threat_model(model_id: str) -> bool:
    """Delete a model only if it never held any data; returns whether it did.

    "Never held data": still 'pending', with no threats, no assets and no
    pipeline_runs audit rows. One statement, so a run or an edit that lands
    in between keeps the model. For a wizard run the server rejects (BB-122).
    """
    conn = await db.get()
    cursor = await conn.execute(
        """
        DELETE FROM threat_models
        WHERE id = ? AND status = 'pending'
          AND NOT EXISTS (SELECT 1 FROM threats WHERE model_id = ?)
          AND NOT EXISTS (SELECT 1 FROM assets WHERE model_id = ?)
          AND NOT EXISTS (SELECT 1 FROM pipeline_runs WHERE model_id = ?)
        """,
        (model_id, model_id, model_id, model_id),
    )
    await conn.commit()
    deleted = cursor.rowcount > 0
    if deleted:
        logger.info(f"Deleted never-run threat model {model_id} after a rejected run")
    return deleted


async def find_threat_models_for_prune(
    older_than_days: int | None = None,
    status: str | None = None,
) -> list[dict[str, Any]]:
    """Find threat models matching prune criteria without deleting them.

    Args:
        older_than_days: Include models created more than N days ago.
        status: Include only models with this status (pending/completed/failed).

    Returns:
        List of matching model dicts.
    """
    conditions = []
    params: list[Any] = []

    if older_than_days is not None:
        conditions.append("created_at < datetime('now', ?)")
        params.append(f"-{older_than_days} days")

    if status is not None:
        conditions.append("status = ?")
        params.append(status)

    where = f"WHERE {' AND '.join(conditions)}" if conditions else ""
    query = f"SELECT * FROM threat_models {where} ORDER BY created_at"

    async with db.reader() as conn:
        async with conn.execute(query, params) as cursor:
            rows = await cursor.fetchall()
            return [dict(row) for row in rows]


async def delete_threat_models_batch(model_ids: list[str]) -> int:
    """Delete a batch of threat models by ID list. Returns count deleted.

    Models with a run in progress are skipped, so the count can be lower than
    ``len(model_ids)``.
    """
    if not model_ids:
        return 0

    placeholders = ",".join("?" * len(model_ids))
    conn = await db.get()
    cursor = await conn.execute(
        f"DELETE FROM threat_models WHERE id IN ({placeholders}) AND {_NO_RUN_IN_PROGRESS}",
        model_ids,
    )
    await conn.commit()
    deleted = cursor.rowcount
    logger.info(f"Batch deleted {deleted} threat model(s)")
    return deleted


# Threat Sources CRUD


async def create_threat_source(
    model_id: str,
    category: str,
    description: str,
    example: str,
) -> str:
    """Create a new threat source (threat actor)."""
    source_id = generate_id()
    now = now_iso()

    conn = await db.get()
    await conn.execute(
        """
        INSERT INTO threat_sources (id, model_id, category, description, example, created_at)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (source_id, model_id, category, description, example, now),
    )
    await conn.commit()

    return source_id


async def list_threat_sources(model_id: str) -> list[dict[str, Any]]:
    """List all threat sources for a model."""
    async with db.reader() as conn:
        async with conn.execute(
            "SELECT * FROM threat_sources WHERE model_id = ? ORDER BY created_at", (model_id,)
        ) as cursor:
            rows = await cursor.fetchall()
            return [dict(row) for row in rows]


async def get_threat_source(source_id: str) -> dict[str, Any] | None:
    """Get a threat source by ID."""
    async with db.reader() as conn:
        async with conn.execute(
            "SELECT * FROM threat_sources WHERE id = ?", (source_id,)
        ) as cursor:
            row = await cursor.fetchone()
            return dict(row) if row else None


async def delete_threat_source(source_id: str) -> None:
    """Delete a threat source by ID."""
    conn = await db.get()
    await conn.execute("DELETE FROM threat_sources WHERE id = ?", (source_id,))
    await conn.commit()
    logger.info(f"Deleted threat source {source_id}")


# Flows CRUD


async def create_flow(
    model_id: str,
    flow_type: str,
    flow_description: str,
    source_entity: str,
    target_entity: str,
    user_edited: bool = False,
    *,
    conn: aiosqlite.Connection | None = None,
) -> str:
    """Create a new data flow. user_edited: see create_asset; conn: see create_threat."""
    flow_id = generate_id()
    now = now_iso()

    owns_commit = conn is None
    if conn is None:
        conn = await db.get()
    await conn.execute(
        """
        INSERT INTO flows (
            id, model_id, flow_type, flow_description,
            source_entity, target_entity, user_edited, generated_key, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            flow_id,
            model_id,
            flow_type,
            flow_description,
            source_entity,
            target_entity,
            int(user_edited),
            None if user_edited else endpoint_key(source_entity, target_entity),
            now,
        ),
    )
    if owns_commit:
        await conn.commit()

    return flow_id


async def list_flows(model_id: str) -> list[dict[str, Any]]:
    """List all data flows for a model."""
    async with db.reader() as conn:
        async with conn.execute(
            "SELECT * FROM flows WHERE model_id = ? ORDER BY created_at", (model_id,)
        ) as cursor:
            rows = await cursor.fetchall()
            return [dict(row) for row in rows]


async def get_flow(flow_id: str) -> dict[str, Any] | None:
    """Get a data flow by ID."""
    async with db.reader() as conn:
        async with conn.execute("SELECT * FROM flows WHERE id = ?", (flow_id,)) as cursor:
            row = await cursor.fetchone()
            return dict(row) if row else None


async def update_flow(
    flow_id: str,
    flow_type: str | None = None,
    flow_description: str | None = None,
    source_entity: str | None = None,
    target_entity: str | None = None,
) -> None:
    """Update flow details. Only provided fields will be updated; any update marks it user_edited."""
    update_fields = []
    params = []

    if flow_type is not None:
        update_fields.append("flow_type = ?")
        params.append(flow_type)

    if flow_description is not None:
        update_fields.append("flow_description = ?")
        params.append(flow_description)

    if source_entity is not None:
        update_fields.append("source_entity = ?")
        params.append(source_entity)

    if target_entity is not None:
        update_fields.append("target_entity = ?")
        params.append(target_entity)

    if not update_fields:
        logger.warning(f"No fields provided to update for flow {flow_id}")
        return

    update_fields.append("user_edited = 1")
    params.append(flow_id)
    query = f"UPDATE flows SET {', '.join(update_fields)} WHERE id = ?"

    conn = await db.get()
    await conn.execute(query, params)
    await conn.commit()
    logger.info(f"Updated flow {flow_id}")


async def delete_flow(flow_id: str) -> None:
    """Delete a data flow by ID."""
    from backend.db.crud_comments import delete_entity_comments

    await delete_entity_comments("flow", flow_id)

    conn = await db.get()
    await conn.execute("DELETE FROM flows WHERE id = ?", (flow_id,))
    await conn.commit()
    logger.info(f"Deleted flow {flow_id}")


# Trust Boundaries CRUD


async def create_trust_boundary(
    model_id: str,
    purpose: str,
    source_entity: str,
    target_entity: str,
    user_edited: bool = False,
    *,
    conn: aiosqlite.Connection | None = None,
) -> str:
    """Create a new trust boundary. user_edited: see create_asset; conn: see create_threat."""
    boundary_id = generate_id()
    now = now_iso()

    owns_commit = conn is None
    if conn is None:
        conn = await db.get()
    await conn.execute(
        """
        INSERT INTO trust_boundaries (
            id, model_id, purpose, source_entity, target_entity,
            user_edited, generated_key, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            boundary_id,
            model_id,
            purpose,
            source_entity,
            target_entity,
            int(user_edited),
            None if user_edited else endpoint_key(source_entity, target_entity),
            now,
        ),
    )
    if owns_commit:
        await conn.commit()
    return boundary_id


async def get_trust_boundary(boundary_id: str) -> dict[str, Any] | None:
    """Get a trust boundary by ID."""
    async with db.reader() as conn:
        async with conn.execute(
            "SELECT * FROM trust_boundaries WHERE id = ?", (boundary_id,)
        ) as cursor:
            row = await cursor.fetchone()
            return dict(row) if row else None


async def list_trust_boundaries(model_id: str) -> list[dict[str, Any]]:
    """List all trust boundaries for a model."""
    async with db.reader() as conn:
        async with conn.execute(
            "SELECT * FROM trust_boundaries WHERE model_id = ? ORDER BY created_at", (model_id,)
        ) as cursor:
            rows = await cursor.fetchall()
            return [dict(row) for row in rows]


async def update_trust_boundary(
    boundary_id: str,
    purpose: str | None = None,
    source_entity: str | None = None,
    target_entity: str | None = None,
) -> None:
    """Update trust boundary details. Only provided fields will be updated; marks it user_edited."""
    update_fields = []
    params = []

    if purpose is not None:
        update_fields.append("purpose = ?")
        params.append(purpose)

    if source_entity is not None:
        update_fields.append("source_entity = ?")
        params.append(source_entity)

    if target_entity is not None:
        update_fields.append("target_entity = ?")
        params.append(target_entity)

    if not update_fields:
        logger.warning(f"No fields provided to update for trust boundary {boundary_id}")
        return

    update_fields.append("user_edited = 1")
    params.append(boundary_id)
    query = f"UPDATE trust_boundaries SET {', '.join(update_fields)} WHERE id = ?"

    conn = await db.get()
    await conn.execute(query, params)
    await conn.commit()
    logger.info(f"Updated trust boundary {boundary_id}")


async def delete_trust_boundary(boundary_id: str) -> None:
    """Delete a trust boundary by ID."""
    conn = await db.get()
    await conn.execute("DELETE FROM trust_boundaries WHERE id = ?", (boundary_id,))
    await conn.commit()
    logger.info(f"Deleted trust boundary {boundary_id}")


async def clear_model_data(
    model_id: str,
    preserve_user_edits: bool = False,
    keep_dependency_scans: bool = False,
    *,
    conn: aiosqlite.Connection | None = None,
) -> None:
    """Delete all pipeline-generated data for a model (threats, assets, flows, trust boundaries).

    Called before each pipeline run so that re-running a model starts from a clean slate.
    The comments on the deleted assets and flows go with them; threat comments
    are left for the next run's COMPLETE to carry or delete (A6).

    Args:
        model_id: The model whose data to clear.
        preserve_user_edits: When True, rows with user_edited=1 in assets, flows, and
            trust_boundaries are kept so that manually-corrected context survives a re-run.
        keep_dependency_scans: When True, dependency_scans are kept because the
            run reuses them (a Re-run without a manifest).
        conn: a db.writer() connection to delete on; the caller commits.
    """
    owns_commit = conn is None
    if conn is None:
        conn = await db.get()
    await conn.execute("DELETE FROM threats WHERE model_id = ?", (model_id,))
    if not keep_dependency_scans:
        await conn.execute("DELETE FROM dependency_scans WHERE model_id = ?", (model_id,))
    # model_diagrams is NOT cleared here: a diagram is user input (like an
    # asset with user_edited=1), not pipeline output like dependency_scans.
    # A re-run or re-extract that doesn't re-upload a diagram must not wipe
    # the ones already shown on the Results page. See
    # replace_model_diagrams(), called only when new diagrams are actually
    # uploaded.
    # Comments on the asset and flow rows the deletes below remove (every row,
    # or only user_edited = 0), as the single-row deletes do (E3). Boundaries
    # take no comments. Threat comments stay: the next run's COMPLETE moves
    # the matched ones and deletes the rest (A6).
    preserve = int(preserve_user_edits)
    await conn.execute(
        "DELETE FROM comments WHERE entity_type = 'asset' AND entity_id IN "
        "(SELECT id FROM assets WHERE model_id = ? AND (? = 0 OR user_edited = 0))",
        (model_id, preserve),
    )
    await conn.execute(
        "DELETE FROM comments WHERE entity_type = 'flow' AND entity_id IN "
        "(SELECT id FROM flows WHERE model_id = ? AND (? = 0 OR user_edited = 0))",
        (model_id, preserve),
    )
    if preserve_user_edits:
        await conn.execute("DELETE FROM assets WHERE model_id = ? AND user_edited = 0", (model_id,))
        await conn.execute("DELETE FROM flows WHERE model_id = ? AND user_edited = 0", (model_id,))
        await conn.execute(
            "DELETE FROM trust_boundaries WHERE model_id = ? AND user_edited = 0", (model_id,)
        )
    else:
        await conn.execute("DELETE FROM assets WHERE model_id = ?", (model_id,))
        await conn.execute("DELETE FROM flows WHERE model_id = ?", (model_id,))
        await conn.execute("DELETE FROM trust_boundaries WHERE model_id = ?", (model_id,))
    if owns_commit:
        await conn.commit()
    logger.info(
        f"Cleared pipeline data for model {model_id} (preserve_user_edits={preserve_user_edits})"
    )


async def clear_model_threats(
    model_id: str,
    keep_dependency_scans: bool = False,
    *,
    conn: aiosqlite.Connection | None = None,
) -> None:
    """Delete a model's threats (and dependency scans) but keep its context.

    For a Re-run that reuses the stored assets, flows and trust boundaries
    instead of extracting them again. keep_dependency_scans=True when the run
    reuses the stored scans too. conn: a db.writer() connection to delete on;
    the caller commits.
    """
    owns_commit = conn is None
    if conn is None:
        conn = await db.get()
    await conn.execute("DELETE FROM threats WHERE model_id = ?", (model_id,))
    if not keep_dependency_scans:
        await conn.execute("DELETE FROM dependency_scans WHERE model_id = ?", (model_id,))
    if owns_commit:
        await conn.commit()
    logger.info(
        f"Cleared threats for model {model_id} (keep_dependency_scans={keep_dependency_scans})"
    )


# Model Diagrams CRUD


async def create_model_diagram(
    model_id: str,
    name: str,
    kind: str,
    content: str,
    size_bytes: int,
    media_type: str | None = None,
) -> str:
    """Persist an uploaded architecture diagram (mermaid source, or base64 png/jpg)."""
    diagram_id = generate_id()
    now = now_iso()

    conn = await db.get()
    await conn.execute(
        """
        INSERT INTO model_diagrams (
            id, model_id, name, kind, content, media_type, size_bytes,
            created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (diagram_id, model_id, name, kind, content, media_type, size_bytes, now, now),
    )
    await conn.commit()

    logger.info(f"Created model diagram {diagram_id} for model {model_id} (kind={kind})")
    return diagram_id


async def replace_model_diagrams(model_id: str, diagrams: list[dict[str, Any]]) -> list[str]:
    """Atomically replace a model's stored diagrams with a newly uploaded set.

    Called only when new diagrams are actually uploaded (see
    _persist_diagram_data in backend/routes/models.py) — NOT part of
    clear_model_data(), since a diagram is user input that must survive a
    re-run that doesn't re-upload one.

    Each dict in `diagrams` has keys name, kind, content, size_bytes, and
    optionally media_type. Rows are inserted in list order with
    position=0..N-1, so `list_model_diagrams` can return them in the order
    the caller uploaded them rather than relying on `created_at`, which can
    collide across rows inserted in the same transaction.

    Uses db.writer()'s BEGIN IMMEDIATE, not a plain execute+execute+commit:
    on the shared connection, a failed INSERT after an uncommitted DELETE
    left that DELETE pending — an unrelated later save on the same
    connection would commit it and silently wipe the diagrams. writer()
    rolls back every statement together on any exception instead.
    """
    now = now_iso()
    diagram_ids = [generate_id() for _ in diagrams]

    async with db.writer() as conn:
        await conn.execute("DELETE FROM model_diagrams WHERE model_id = ?", (model_id,))
        for position, (diagram_id, diagram) in enumerate(zip(diagram_ids, diagrams, strict=True)):
            await conn.execute(
                """
                INSERT INTO model_diagrams (
                    id, model_id, name, kind, content, media_type, size_bytes,
                    position, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    diagram_id,
                    model_id,
                    diagram["name"],
                    diagram["kind"],
                    diagram["content"],
                    diagram.get("media_type"),
                    diagram["size_bytes"],
                    position,
                    now,
                    now,
                ),
            )

    logger.info(f"Replaced model diagram(s) for model {model_id} with {len(diagram_ids)} row(s)")
    return diagram_ids


async def upsert_named_mermaid_diagram(model_id: str, name: str, content: str) -> str:
    """Save ``content`` as the model's Mermaid diagram called ``name``, replacing it if present.

    For the edited context diagram (Phase 2 D9): it joins the stored set like an
    uploaded diagram, so the set's limits apply to it. The count (at most
    ``MAX_DIAGRAMS``) and the Mermaid budget (``MAX_TOTAL_MERMAID_BYTES`` across
    the set) are checked inside the same BEGIN IMMEDIATE transaction as the
    write, so two saves can't both slip under a limit. A new row goes last.

    Returns the row's id.

    Raises:
        DiagramValidationError: the save would exceed a limit; nothing is written.
    """
    size = len(content.encode("utf-8"))
    now = now_iso()
    async with db.writer() as conn:
        async with conn.execute(
            "SELECT id, kind, name, position, LENGTH(CAST(content AS BLOB)) AS bytes "
            "FROM model_diagrams WHERE model_id = ? ORDER BY position ASC, created_at ASC",
            (model_id,),
        ) as cursor:
            rows = [dict(row) for row in await cursor.fetchall()]

        existing = next(
            (r for r in rows if r["kind"] == "mermaid" and r["name"] == name),
            None,
        )
        others = [r for r in rows if existing is None or r["id"] != existing["id"]]
        if len(others) + 1 > MAX_DIAGRAMS:
            raise DiagramValidationError(
                f"This model already has {len(others)} diagrams; the limit is {MAX_DIAGRAMS}. "
                "Remove one by uploading a smaller set on the next run."
            )
        mermaid_total = sum(r["bytes"] or 0 for r in others if r["kind"] == "mermaid") + size
        if mermaid_total > MAX_TOTAL_MERMAID_BYTES:
            raise DiagramValidationError(
                f"Mermaid diagrams would total {mermaid_total / 1024:.0f}KB "
                f"(max {MAX_TOTAL_MERMAID_BYTES / 1024:.0f}KB across a model's diagrams)."
            )

        if existing is not None:
            await conn.execute(
                "UPDATE model_diagrams SET content = ?, size_bytes = ?, updated_at = ? WHERE id = ?",
                (content, size, now, existing["id"]),
            )
            diagram_id = existing["id"]
        else:
            diagram_id = generate_id()
            position = max((r["position"] for r in rows), default=-1) + 1
            await conn.execute(
                """
                INSERT INTO model_diagrams (
                    id, model_id, name, kind, content, media_type, size_bytes,
                    position, created_at, updated_at
                ) VALUES (?, ?, ?, 'mermaid', ?, NULL, ?, ?, ?, ?)
                """,
                (diagram_id, model_id, name, content, size, position, now, now),
            )

    logger.info(f"Saved Mermaid diagram {name!r} ({diagram_id}) for model {model_id}")
    return diagram_id


async def list_model_diagrams(
    model_id: str, include_image_content: bool = True
) -> list[dict[str, Any]]:
    """List diagrams for a model, in upload order.

    Args:
        model_id: The model whose diagrams to list.
        include_image_content: When False, png/jpeg rows come back with
            `content` replaced by `has_content: False` instead of their
            (potentially large) base64 payload — Mermaid rows are
            unaffected, since their `content` is the text itself. Still
            `True` everywhere this is called in 5a-1; 5a-2 switches the
            diagram-list route to `False` once the frontend lazy-loads
            images through the single-diagram route.
    """
    async with db.reader() as conn:
        async with conn.execute(
            "SELECT * FROM model_diagrams WHERE model_id = ? ORDER BY position ASC, created_at ASC",
            (model_id,),
        ) as cursor:
            rows = await cursor.fetchall()
            result = [dict(row) for row in rows]

    if not include_image_content:
        for row in result:
            if row["kind"] != "mermaid":
                row["content"] = None
                row["has_content"] = False
            else:
                row["has_content"] = True

    return result


async def get_model_diagram(diagram_id: str) -> dict[str, Any] | None:
    """Get a single diagram by ID."""
    async with db.reader() as conn:
        async with conn.execute(
            "SELECT * FROM model_diagrams WHERE id = ?", (diagram_id,)
        ) as cursor:
            row = await cursor.fetchone()
            return dict(row) if row else None


def diagram_data_from_row(row: dict[str, Any]) -> DiagramData:
    """Reconstruct a `DiagramData` from a `model_diagrams` row.

    Used to feed stored diagrams back into the pipeline on a re-run or
    re-extract that doesn't upload a new one. The name is re-derived from
    the stem of the stored `name` and re-sanitized: pre-5a-1 rows stored
    the raw uploaded filename (with extension) as `name`, so without the
    stem step a row carried over from 4b-1 would display as "arch.mmd"
    while an identical 5a-1 upload displays as "arch".

    Raises:
        ValueError: `row["kind"]` isn't one of mermaid/png/jpeg (the
            column has a CHECK constraint, so this should only happen for
            data written outside normal paths). Callers reusing stored
            diagrams should treat this as a skip, not a hard failure.
    """
    kind = row["kind"]
    raw_name = row.get("name") or ""
    name = sanitize_diagram_name(Path(raw_name).stem or raw_name)

    if kind == "mermaid":
        return DiagramData(
            format=DiagramFormat.MERMAID,
            source_path=raw_name or name,
            mermaid_source=row["content"],
            name=name,
        )
    if kind not in ("png", "jpeg"):
        raise ValueError(f"Unknown diagram kind: {kind!r}")

    diagram_format = DiagramFormat.PNG if kind == "png" else DiagramFormat.JPEG
    return DiagramData(
        format=diagram_format,
        source_path=raw_name or name,
        base64_data=row["content"],
        media_type=row.get("media_type"),
        size_bytes=row.get("size_bytes"),
        name=name,
    )


def diagram_data_to_row(diagram: DiagramData) -> dict[str, Any]:
    """Shape a `DiagramData` into the dict `replace_model_diagrams` expects.

    The inverse of `diagram_data_from_row`. Shared by the web run route and
    the CLI's persist_pipeline_result so both write identically-shaped rows.
    """
    if diagram.format == DiagramFormat.MERMAID:
        content = diagram.mermaid_source or ""
        return {
            "name": diagram.name,
            "kind": DiagramFormat.MERMAID.value,
            "content": content,
            "size_bytes": len(content.encode("utf-8")),
        }
    return {
        "name": diagram.name,
        "kind": diagram.format.value,
        "content": diagram.base64_data or "",
        "size_bytes": diagram.size_bytes or 0,
        "media_type": diagram.media_type,
    }


# Attack Trees CRUD


async def create_attack_tree(threat_id: str, mermaid_source: str) -> str:
    """Create an attack tree diagram for a threat."""
    tree_id = generate_id()
    now = now_iso()

    conn = await db.get()
    await conn.execute(
        """
        INSERT INTO attack_trees (id, threat_id, mermaid_source, created_at)
        VALUES (?, ?, ?, ?)
        """,
        (tree_id, threat_id, mermaid_source, now),
    )
    await conn.commit()
    return tree_id


async def get_attack_tree(tree_id: str) -> dict[str, Any] | None:
    """Get an attack tree by ID."""
    async with db.reader() as conn:
        async with conn.execute("SELECT * FROM attack_trees WHERE id = ?", (tree_id,)) as cursor:
            row = await cursor.fetchone()
            return dict(row) if row else None


async def list_attack_trees(threat_id: str) -> list[dict[str, Any]]:
    """List all attack trees for a threat."""
    async with db.reader() as conn:
        async with conn.execute(
            "SELECT * FROM attack_trees WHERE threat_id = ? ORDER BY created_at", (threat_id,)
        ) as cursor:
            rows = await cursor.fetchall()
            return [dict(row) for row in rows]


async def delete_attack_tree(tree_id: str) -> None:
    """Delete an attack tree by ID."""
    conn = await db.get()
    await conn.execute("DELETE FROM attack_trees WHERE id = ?", (tree_id,))
    await conn.commit()
    logger.info(f"Deleted attack tree {tree_id}")


# Test Cases CRUD


async def create_test_case(threat_id: str, gherkin_source: str) -> str:
    """Create a test case (Gherkin/BDD) for a threat."""
    case_id = generate_id()
    now = now_iso()

    conn = await db.get()
    await conn.execute(
        """
        INSERT INTO test_cases (id, threat_id, gherkin_source, created_at)
        VALUES (?, ?, ?, ?)
        """,
        (case_id, threat_id, gherkin_source, now),
    )
    await conn.commit()
    return case_id


async def get_test_case(case_id: str) -> dict[str, Any] | None:
    """Get a test case by ID."""
    async with db.reader() as conn:
        async with conn.execute("SELECT * FROM test_cases WHERE id = ?", (case_id,)) as cursor:
            row = await cursor.fetchone()
            return dict(row) if row else None


async def list_test_cases(threat_id: str) -> list[dict[str, Any]]:
    """List all test cases for a threat."""
    async with db.reader() as conn:
        async with conn.execute(
            "SELECT * FROM test_cases WHERE threat_id = ? ORDER BY created_at", (threat_id,)
        ) as cursor:
            rows = await cursor.fetchall()
            return [dict(row) for row in rows]


async def delete_test_case(case_id: str) -> None:
    """Delete a test case by ID."""
    conn = await db.get()
    await conn.execute("DELETE FROM test_cases WHERE id = ?", (case_id,))
    await conn.commit()
    logger.info(f"Deleted test case {case_id}")


# Pipeline Runs CRUD


async def create_pipeline_run(
    model_id: str,
    iteration: int,
    step: str,
    input_hash: str,
    output_hash: str,
    provider: str,
    duration_ms: int,
    tokens_used: int | None = None,
    model: str | None = None,
    input_tokens: int | None = None,
    output_tokens: int | None = None,
    cache_read_tokens: int | None = None,
    cache_write_tokens: int | None = None,
    cache_key: str | None = None,
) -> str:
    """Create a pipeline run audit record.

    ``tokens_used`` is the total (input + output + cache) for callers that
    only want one number; the four per-kind columns are optional detail
    filled in by the runner's usage-accounting wiring. ``cache_key`` is the
    step's full cache key (``PipelineRunner._cache_key``, Phase 2 A7).
    """
    run_id = generate_id()
    now = now_iso()

    conn = await db.get()
    await conn.execute(
        """
        INSERT INTO pipeline_runs (
            id, model_id, iteration, step, input_hash, output_hash,
            provider, tokens_used, duration_ms, created_at,
            model, input_tokens, output_tokens, cache_read_tokens, cache_write_tokens,
            cache_key
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            run_id,
            model_id,
            iteration,
            step,
            input_hash,
            output_hash,
            provider,
            tokens_used,
            duration_ms,
            now,
            model,
            input_tokens,
            output_tokens,
            cache_read_tokens,
            cache_write_tokens,
            cache_key,
        ),
    )
    await conn.commit()

    return run_id


async def get_pipeline_stats(model_id: str) -> dict[str, Any]:
    """Get pipeline execution statistics for a model."""
    async with db.reader() as conn:
        async with conn.execute(
            """
            SELECT
                COUNT(*) as total_steps,
                SUM(duration_ms) as total_duration_ms,
                SUM(tokens_used) as total_tokens,
                AVG(duration_ms) as avg_duration_ms
            FROM pipeline_runs
            WHERE model_id = ?
            """,
            (model_id,),
        ) as cursor:
            row = await cursor.fetchone()
            if row:
                return {
                    "total_steps": row[0],
                    "total_duration_ms": row[1],
                    "total_tokens": row[2],
                    "avg_duration_ms": row[3],
                }
            return {}


async def list_pipeline_runs(model_id: str) -> list[dict[str, Any]]:
    """List every pipeline_runs row for a model, oldest first.

    No production caller yet — the Results page "Run summary" card and the
    CLI's run summary both read the already-rolled-up RunUsage instead (the
    COMPLETE event's data.usage / threat_models.usage_summary), which is
    cheaper than re-aggregating these per-step rows on every read. This is
    the per-step detail underneath that rollup, for whoever needs it next
    (a step-level breakdown UI, a CSV export, ad-hoc debugging).
    """
    async with db.reader() as conn:
        async with conn.execute(
            "SELECT * FROM pipeline_runs WHERE model_id = ? ORDER BY created_at ASC",
            (model_id,),
        ) as cursor:
            rows = await cursor.fetchall()
            return [dict(row) for row in rows]


# Config KV store
#
# Keys ending in "_api_key" or "_pat" are always encrypted at rest using the
# Fernet key from backend.security.source_key. Other keys are stored as UTF-8
# plaintext bytes so non-sensitive runtime overrides don't pay the crypto tax.


def _is_secret_key(key: str) -> bool:
    return key.endswith("_api_key") or key.endswith("_pat")


async def get_config_value(key: str) -> str | None:
    """Fetch a config value, decrypting if stored encrypted.

    Raises:
        PATDecryptionError: ciphertext present but cannot be decrypted under
            the active Fernet key (wrong CONFIG_SECRET, key-source switch,
            or corrupted value).
    """
    from backend.security.source_key import decrypt_str

    async with db.reader() as conn:
        async with conn.execute(
            "SELECT value, encrypted FROM config WHERE key = ?", (key,)
        ) as cursor:
            row = await cursor.fetchone()
    if row is None:
        return None
    # aiosqlite returns BLOB columns as bytes; we rely on that invariant here.
    raw, encrypted = row[0], row[1]
    if encrypted:
        return decrypt_str(raw)
    return raw.decode("utf-8")


async def set_config_value(key: str, value: str, *, encrypted: bool) -> None:
    """Upsert a config value. Forces encrypted=True for keys ending ``_api_key``/``_pat``."""
    from backend.security.source_key import encrypt_str

    if _is_secret_key(key) and not encrypted:
        # Defensive — callers always pass encrypted=True for secret keys.
        # If this fires a caller is wrong; log at error so it's visible.
        logger.error(f"set_config_value({key}) called with encrypted=False; forcing encryption")
        encrypted = True

    stored: bytes = encrypt_str(value) if encrypted else value.encode("utf-8")
    now = now_iso()
    conn = await db.get()
    await conn.execute(
        """
        INSERT INTO config (key, value, encrypted, updated_at)
             VALUES (?, ?, ?, ?)
        ON CONFLICT(key) DO UPDATE SET
            value = excluded.value,
            encrypted = excluded.encrypted,
            updated_at = excluded.updated_at
        """,
        (key, stored, 1 if encrypted else 0, now),
    )
    await conn.commit()


async def delete_config_value(key: str) -> None:
    """Delete a config row. Idempotent — absent key is a no-op."""
    conn = await db.get()
    await conn.execute("DELETE FROM config WHERE key = ?", (key,))
    await conn.commit()


# Code sources CRUD
#
# Clone path is NOT stored — it is derived from the source id at read time
# via backend.sources.paths.clone_dir_for. The row stores just the inputs
# (git_url, optional ref, optional encrypted PAT) and the last run's
# status/diagnostics.


# Routes store diagnostic stderr; keep it bounded so /api/sources list
# responses don't balloon. Writers (clone manager) should pre-truncate
# before calling into CRUD, but we defend in depth here too.
_LAST_INDEX_ERROR_MAX_CHARS = 4096


def _truncate_error(text: str | None) -> str | None:
    if text is None:
        return None
    if len(text) <= _LAST_INDEX_ERROR_MAX_CHARS:
        return text
    return text[:_LAST_INDEX_ERROR_MAX_CHARS] + "\n... [truncated]"


def _row_to_code_source(row: Any) -> dict[str, Any]:
    """Row dict with ``has_pat`` derived and ``pat_ciphertext`` stripped.

    Kept in the CRUD layer so ciphertext never escapes this module — the
    route layer receives a clean dict it can feed straight into the
    ``CodeSource`` Pydantic model.
    """
    d = dict(row)
    d["has_pat"] = d.get("pat_ciphertext") is not None
    d.pop("pat_ciphertext", None)
    # Normalise the sentinel empty-string ref back to None for the public API.
    if d.get("ref") == "":
        d["ref"] = None
    return d


async def create_code_source(
    *,
    name: str,
    git_url: str,
    ref: str | None,
    pat: str | None,
    project_id: str | None = None,
    created_by: str | None = None,
) -> str:
    """Insert a new code_sources row. Returns the new UUID4 hex id.

    When ``pat`` is non-None it is encrypted under the active Fernet key
    and the deployment's key source is recorded for future switch
    detection. Callers should pass an already-stripped value.

    ``project_id`` defaults to the Default Project, like ``create_threat_model``.
    """
    from backend.db.crud_projects import DEFAULT_PROJECT_ID
    from backend.security.source_key import (
        assert_pat_key_source_matches,
        encrypt_pat,
        record_pat_key_source,
    )

    source_id = uuid.uuid4().hex
    now = now_iso()
    pat_ciphertext: bytes | None = None
    if pat:
        await assert_pat_key_source_matches()
        pat_ciphertext = encrypt_pat(pat)
        await record_pat_key_source()

    # Normalise None → "" so the UNIQUE (git_url, ref) constraint treats
    # "same URL, no ref" as a genuine duplicate. SQLite treats NULLs as
    # distinct, so NULL ≠ NULL in a UNIQUE index.
    stored_ref = ref if ref is not None else ""

    conn = await db.get()
    await conn.execute(
        """
        INSERT INTO code_sources (
            id, name, git_url, ref, pat_ciphertext, pat_last_used_at,
            last_indexed_at, last_index_status, last_index_error,
            resolved_sha, created_by, project_id, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, NULL, NULL, 'queued', NULL, NULL, ?, ?, ?, ?)
        """,
        (
            source_id,
            name,
            git_url,
            stored_ref,
            pat_ciphertext,
            created_by,
            project_id or DEFAULT_PROJECT_ID,
            now,
            now,
        ),
    )
    await conn.commit()
    logger.info(f"Created code source {source_id} ({git_url})")
    return source_id


async def get_code_source(source_id: str) -> dict[str, Any] | None:
    """Return the public dict for a single source, or ``None`` if absent."""
    async with db.reader() as conn:
        async with conn.execute("SELECT * FROM code_sources WHERE id = ?", (source_id,)) as cursor:
            row = await cursor.fetchone()
    return _row_to_code_source(row) if row else None


async def list_code_sources(
    project_id: str | None = None,
    project_ids: list[str] | None = None,
) -> list[dict[str, Any]]:
    """List sources, newest first. ``project_ids`` restricts to those projects
    (empty list → no rows), mirroring ``list_threat_models``."""
    conditions: list[str] = []
    params: list[Any] = []
    if project_id is not None:
        conditions.append("project_id = ?")
        params.append(project_id)
    if project_ids is not None:
        if not project_ids:
            return []
        conditions.append(f"project_id IN ({','.join('?' * len(project_ids))})")
        params.extend(project_ids)
    where = f"WHERE {' AND '.join(conditions)}" if conditions else ""

    async with db.reader() as conn:
        async with conn.execute(
            f"SELECT * FROM code_sources {where} ORDER BY created_at DESC", params
        ) as cursor:
            rows = await cursor.fetchall()
    return [_row_to_code_source(r) for r in rows]


async def get_code_source_pat(source_id: str) -> str | None:
    """Return the decrypted PAT or ``None`` when no PAT is stored.

    Raises ``PATDecryptionError`` on ciphertext that cannot be decrypted
    (rotated key, corrupt row). Raises ``KeySourceChangedError`` when the
    active Fernet source doesn't match the one the PAT was stored under —
    routes should map that to 409 with the actionable message.
    """
    from backend.security.source_key import assert_pat_key_source_matches, decrypt_pat

    async with db.reader() as conn:
        async with conn.execute(
            "SELECT pat_ciphertext FROM code_sources WHERE id = ?", (source_id,)
        ) as cursor:
            row = await cursor.fetchone()
    if row is None or row[0] is None:
        return None
    await assert_pat_key_source_matches()
    return decrypt_pat(bytes(row[0]))


async def update_code_source_status(
    source_id: str,
    *,
    status: str,
    error: str | None = None,
    resolved_sha: str | None = None,
    indexed_at: str | None = None,
) -> None:
    """Record a clone/index lifecycle transition. Fields default to no change."""
    now = now_iso()
    fields = ["last_index_status = ?", "updated_at = ?"]
    params: list[Any] = [status, now]

    # Route the error through the truncator so writers can paste raw stderr.
    fields.append("last_index_error = ?")
    params.append(_truncate_error(error))

    if resolved_sha is not None:
        fields.append("resolved_sha = ?")
        params.append(resolved_sha)
    if indexed_at is not None:
        fields.append("last_indexed_at = ?")
        params.append(indexed_at)
    params.append(source_id)

    conn = await db.get()
    await conn.execute(
        f"UPDATE code_sources SET {', '.join(fields)} WHERE id = ?",
        params,
    )
    await conn.commit()


async def update_code_source_project(source_id: str, project_id: str) -> None:
    """Move a source to another project. The caller checks permissions and that
    the project exists."""
    conn = await db.get()
    await conn.execute(
        "UPDATE code_sources SET project_id = ?, updated_at = ? WHERE id = ?",
        (project_id, now_iso(), source_id),
    )
    await conn.commit()


async def mark_code_source_pat_used(source_id: str) -> None:
    """Bump ``pat_last_used_at`` after a successful clone using the stored PAT."""
    now = now_iso()
    conn = await db.get()
    await conn.execute(
        "UPDATE code_sources SET pat_last_used_at = ?, updated_at = ? WHERE id = ?",
        (now, now, source_id),
    )
    await conn.commit()


async def delete_code_source(source_id: str) -> bool:
    """Delete a source row. Returns True if a row existed.

    FK ``threat_models.code_source_id`` is declared ``ON DELETE SET NULL``,
    so historical threat models keep their assets/threats but lose the
    link. Rmtree of the clone dir is the route/manager's job — this
    function is DB-only.
    """
    conn = await db.get()
    async with conn.execute("DELETE FROM code_sources WHERE id = ?", (source_id,)) as cur:
        deleted = cur.rowcount
    await conn.commit()
    return bool(deleted)
