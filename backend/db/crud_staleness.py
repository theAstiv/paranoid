"""Staleness detection queries for threat models.

A model is announced once per stale *episode*: ``stale_notified_at`` (migration
0023) records the announcement, and an update to the model (a re-run, an edit,
a review) moves ``updated_at`` past it and so starts a new episode. Nothing has
to clear the column, so no update path can forget to.

Timestamps are compared with julianday(), never as strings: stored values mix
the ISO ``T`` form (``now_iso()``) and SQLite's ``datetime('now')`` space form,
and ``'T' > ' '`` makes a string comparison wrong on the boundary day.
"""

import logging

from backend.db.connection import db
from backend.db.crud import now_iso


logger = logging.getLogger(__name__)

# The current episode has not been announced yet.
_EPISODE_UNNOTIFIED = """(
    tm.stale_notified_at IS NULL
    OR julianday(tm.stale_notified_at) < julianday(tm.updated_at)
)"""


async def find_stale_models() -> list[dict]:
    """Find completed models past their project's staleness threshold, not yet announced.

    Returns dicts with keys: id, title, updated_at, project_id, threshold_days, days_stale.
    """
    async with db.reader() as conn:
        async with conn.execute(
            f"""
            SELECT
                tm.id,
                tm.title,
                tm.updated_at,
                tm.project_id,
                COALESCE(p.staleness_threshold_days, 30) AS threshold_days,
                CAST(julianday('now') - julianday(tm.updated_at) AS INTEGER) AS days_stale
            FROM threat_models tm
            LEFT JOIN projects p ON p.id = tm.project_id
            WHERE tm.status = 'completed'
              AND tm.provider != 'seed'
              AND julianday('now') - julianday(tm.updated_at)
                  > COALESCE(p.staleness_threshold_days, 30)
              AND {_EPISODE_UNNOTIFIED}
            """
        ) as cursor:
            rows = await cursor.fetchall()
            return [dict(row) for row in rows]


async def claim_stale_notification(model_id: str, updated_at: str) -> str | None:
    """Claim the right to announce this model's stale episode; returns the claim time.

    A single conditional UPDATE, so it is atomic: a second staleness loop (another
    worker, or an overlapping run) gets None and skips the model. ``updated_at``
    is the value find_stale_models() read; if the model was updated since, the
    episode is over and the claim fails too.
    """
    claimed_at = now_iso()
    conn = await db.get()
    cursor = await conn.execute(
        f"""
        UPDATE threat_models AS tm SET stale_notified_at = ?
        WHERE tm.id = ? AND tm.updated_at = ? AND {_EPISODE_UNNOTIFIED}
        """,
        (claimed_at, model_id, updated_at),
    )
    await conn.commit()
    return claimed_at if cursor.rowcount == 1 else None


async def release_stale_notification(model_id: str, claimed_at: str) -> None:
    """Undo a claim whose notifications failed, so the next check retries the model."""
    conn = await db.get()
    await conn.execute(
        "UPDATE threat_models SET stale_notified_at = NULL WHERE id = ? AND stale_notified_at = ?",
        (model_id, claimed_at),
    )
    await conn.commit()
