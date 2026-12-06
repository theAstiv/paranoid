"""Carry review decisions across a re-run (Phase 2 A6, D6).

A re-run deletes the model's threats and writes new ones, all ``pending``, so
every approval used to be lost. Now:

1. Before the re-run clears the threats, save_review_state writes the live
   threats (with the statuses, edits and comment threads they ended with) into
   the version they came from. A version is frozen at COMPLETE, and approvals
   made after it existed only in the live tables. This runs in the same
   transaction as the clear: the threats are never deleted without it.
2. At COMPLETE, plan_carry matches the new threats to that version's threats
   (same STRIDE/MAESTRO category, similarity >= CARRY_MATCH_THRESHOLD), and
   apply_carry copies each match's status, re-points its comments and
   notifications to the new threat id, and deletes the comment rows still
   pointing at threats that are gone. Those threads stay readable in the
   version's snapshot (``ModelSnapshot.comments``).
3. After the commit, reindex_confirmed re-embeds the carried approved and
   mitigated threats under their new ids, so the RAG corpus keeps them.

The base is read from the version, not from memory, so a re-run that fails
part-way keeps the decisions: the next successful run carries them from the
same version.
"""

import logging
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

import aiosqlite
from pydantic import ValidationError

from backend.db import crud_projects, vectors
from backend.db.connection import db
from backend.db.crud_diff import compare_threat_lists
from backend.db.versions import build_snapshot, insert_version
from backend.models.enums import CONFIRMED_THREAT_STATUSES
from backend.models.extended import ModelSnapshot
from backend.models.state import Threat


logger = logging.getLogger(__name__)

# The same threat, re-generated. The LLM rewords a threat on every run, so the
# same threat scores 0.86-0.95, not ~1.0: on a Juice Shop re-run (2026-12-04),
# 0.97 carried only the 3 rule-engine decisions of 23, while every pair from
# 0.92 to 0.97 was the same threat. Below ~0.88 wrong pairs appeared ("weak
# password hashing" with "plaintext card storage"). The diff's own default
# (0.75) pairs threats a reviewer would not call the same.
CARRY_MATCH_THRESHOLD = 0.92


def _embed(text: str) -> list[float]:
    # A module-level indirection so tests can stub the embedding model here.
    return vectors.embed_text(text)


@dataclass
class CarryPlan:
    """The new threats (by index in the run's list) matched to the base version's."""

    base_version: int | None = None
    matches: dict[int, dict[str, Any]] = field(default_factory=dict)


@dataclass
class CarryResult:
    """What apply_carry did, for the COMPLETE event and the re-embedding."""

    base_version: int | None = None
    matched: int = 0
    decisions: int = 0
    comments_moved: int = 0
    comments_deleted: int = 0
    confirmed: list[dict[str, Any]] = field(default_factory=list)

    def event_data(self) -> dict[str, Any]:
        """The COMPLETE event's ``carried_review`` field (docs/api-reference.md)."""
        return {
            "from_version": self.base_version,
            "decisions": self.decisions,
            "matched": self.matched,
        }


async def _rows(conn: aiosqlite.Connection, sql: str, params: tuple) -> list[dict[str, Any]]:
    async with conn.execute(sql, params) as cursor:
        names = [column[0] for column in cursor.description]
        return [dict(zip(names, row, strict=True)) for row in await cursor.fetchall()]


async def _base_version_row(conn: aiosqlite.Connection, model_id: str) -> dict[str, Any] | None:
    # An extract version holds no threats (an extract clears them), so the
    # decisions to carry are in the latest run or imported version before it.
    rows = await _rows(
        conn,
        "SELECT id, number, snapshot FROM threat_model_versions "
        "WHERE model_id = ? AND kind != 'extract' ORDER BY number DESC LIMIT 1",
        (model_id,),
    )
    return rows[0] if rows else None


async def save_review_state(conn: aiosqlite.Connection, model_id: str) -> int | None:
    """Write the live threats' final review state into the version they came from.

    Call inside the db.writer() transaction that then clears the threats.
    Replaces that version's threats and comments with the live ones (their
    statuses, edits and threads as they are now); a model with threats but no
    version gets an ``imported`` one. Returns the version number, or None when
    there were no live threats (a run that failed after clearing them) or the
    version's snapshot can't be read. A DB error raises, so the caller's clear
    is rolled back with it.
    """
    live = await build_snapshot(conn, model_id)
    if not live.threats:
        return None
    base = await _base_version_row(conn, model_id)
    if base is None:
        return await insert_version(conn, model_id, "imported", live)
    try:
        snapshot = ModelSnapshot.model_validate_json(base["snapshot"])
    except ValidationError:
        logger.error(
            "Version %d of model %s has an unreadable snapshot; its review state is not saved",
            base["number"],
            model_id,
        )
        return None
    snapshot.threats = live.threats
    snapshot.comments = live.comments
    await conn.execute(
        "UPDATE threat_model_versions SET snapshot = ?, threat_count = ?, updated_at = ? "
        "WHERE id = ?",
        (
            snapshot.model_dump_json(),
            len(snapshot.threats),
            datetime.now(UTC).isoformat(),
            base["id"],
        ),
    )
    return base["number"]


async def try_save_review_state(conn: aiosqlite.Connection, model_id: str) -> int | None:
    """save_review_state that logs a row it can't decode instead of raising.

    A DB error still raises (the caller's transaction, and its clear, roll
    back). A row that doesn't decode would block every re-run of the model,
    so the clear goes ahead without the saved state, as before A6.
    """
    try:
        return await save_review_state(conn, model_id)
    except (ValueError, TypeError, LookupError):
        # ValueError covers pydantic's ValidationError and bad JSON in a row;
        # nothing was written yet when one of these is raised.
        logger.error("Could not save the review state of model %s", model_id, exc_info=True)
        return None


def _category_key(threat: dict[str, Any]) -> tuple[str | None, str | None]:
    return (threat.get("stride_category") or None, threat.get("maestro_category") or None)


def match_threats(
    base: list[dict[str, Any]], head: list[dict[str, Any]]
) -> dict[int, dict[str, Any]]:
    """Pair each head threat (by index) with the base threat it re-generates.

    Only within the same STRIDE and MAESTRO category, so the greedy matcher
    can't give a decision to a threat of another category.
    """
    groups: dict[tuple[str | None, str | None], tuple[list, list]] = {}
    for threat in base:
        groups.setdefault(_category_key(threat), ([], []))[0].append(threat)
    for threat in head:
        groups.setdefault(_category_key(threat), ([], []))[1].append(threat)

    index_of = {id(threat): i for i, threat in enumerate(head)}
    matches: dict[int, dict[str, Any]] = {}
    for group_base, group_head in groups.values():
        if not group_base or not group_head:
            continue
        diff = compare_threat_lists(group_base, group_head, CARRY_MATCH_THRESHOLD, embed=_embed)
        for entry in diff.threats:
            if entry.head is not None and entry.base is not None:
                matches[index_of[id(entry.head)]] = entry.base
    return matches


def _threat_row(threat: Threat) -> dict[str, Any]:
    # The fields the matcher reads, as the threats table stores them.
    return {
        "name": threat.name,
        "description": threat.description,
        "target": threat.target,
        "stride_category": threat.stride_category.value if threat.stride_category else None,
        "maestro_category": threat.maestro_category.value if threat.maestro_category else None,
        "dread_score": threat.dread.score if threat.dread else None,
    }


async def plan_carry(model_id: str, threats: list[Threat]) -> CarryPlan:
    """Match a run's new threats to the base version's, before they are saved.

    The base is the version save_review_state wrote the outgoing review state
    into. Raises aiosqlite.Error / ValidationError; try_plan_carry logs them.
    """
    async with db.reader() as conn:
        base = await _base_version_row(conn, model_id)
    if base is None:
        return CarryPlan()
    snapshot = ModelSnapshot.model_validate_json(base["snapshot"])
    plan = CarryPlan(base_version=base["number"])
    if snapshot.threats and threats:
        plan.matches = match_threats(snapshot.threats, [_threat_row(t) for t in threats])
    return plan


async def try_plan_carry(model_id: str, threats: list[Threat]) -> CarryPlan:
    """plan_carry that logs a failure and carries nothing instead of raising.

    Catches everything: the matcher loads the embedding model, and a run must
    not fail because its decisions couldn't be carried.
    """
    try:
        return await plan_carry(model_id, threats)
    except Exception:
        logger.warning(
            "Could not match model %s's threats to its last version", model_id, exc_info=True
        )
        return CarryPlan()


async def apply_carry(
    conn: aiosqlite.Connection,
    model_id: str,
    plan: CarryPlan,
    new_ids: dict[int, str],
    new_threats: list[Threat],
) -> CarryResult:
    """Copy the matched statuses and move their comments, on the caller's transaction.

    new_ids maps an index in new_threats to the id it was saved under (a threat
    that failed to save has none). Also deletes the comment rows left pointing
    at threats the run removed; the base version's snapshot keeps them.
    """
    result = CarryResult(base_version=plan.base_version)
    now = datetime.now(UTC).isoformat()
    for index, base in plan.matches.items():
        new_id = new_ids.get(index)
        old_id = base.get("id")
        if new_id is None or old_id is None:
            continue
        result.matched += 1
        status = base.get("status") or "pending"
        if status != "pending":
            await conn.execute(
                "UPDATE threats SET status = ?, updated_at = ? WHERE id = ?",
                (status, now, new_id),
            )
            result.decisions += 1
            if status in CONFIRMED_THREAT_STATUSES:
                threat = new_threats[index]
                result.confirmed.append(
                    {"id": new_id, "name": threat.name, "description": threat.description}
                )
        cursor = await conn.execute(
            "UPDATE comments SET entity_id = ? "
            "WHERE threat_model_id = ? AND entity_type = 'threat' AND entity_id = ?",
            (new_id, model_id, old_id),
        )
        result.comments_moved += max(cursor.rowcount, 0)
        await conn.execute(
            "UPDATE notifications SET entity_id = ? WHERE entity_type = 'threat' AND entity_id = ?",
            (new_id, old_id),
        )
    cursor = await conn.execute(
        "DELETE FROM comments WHERE threat_model_id = ? AND entity_type = 'threat' "
        "AND entity_id NOT IN (SELECT id FROM threats WHERE model_id = ?)",
        (model_id, model_id),
    )
    result.comments_deleted = max(cursor.rowcount, 0)
    return result


async def try_apply_carry(
    conn: aiosqlite.Connection | None,
    model_id: str,
    plan: CarryPlan,
    new_ids: dict[int, str],
    new_threats: list[Threat],
) -> CarryResult | None:
    """apply_carry under a SAVEPOINT; logs a failure and returns None instead of raising.

    A failure is undone on its own, so the run's threats (the caller's rows)
    still commit, as pending. Without conn (the caller has no transaction),
    opens a db.writer() of its own.
    """
    try:
        if conn is None:
            async with db.writer() as own:
                return await apply_carry(own, model_id, plan, new_ids, new_threats)
        await conn.execute("SAVEPOINT carry_review")
        try:
            result = await apply_carry(conn, model_id, plan, new_ids, new_threats)
        except BaseException:
            await conn.execute("ROLLBACK TO carry_review")
            await conn.execute("RELEASE carry_review")
            raise
        await conn.execute("RELEASE carry_review")
        return result
    except aiosqlite.Error:
        logger.warning("Failed to carry review decisions of model %s", model_id, exc_info=True)
        return None


async def reindex_confirmed(model_id: str, result: CarryResult) -> None:
    """Embed the carried approved and mitigated threats under their new ids.

    Best-effort, after the commit: the old ids' vectors went with the threats.
    """
    if not result.confirmed:
        return
    try:
        project_id = await crud_projects.resolve_project_id_from_model(model_id)
    except aiosqlite.Error:
        logger.warning("Could not resolve the project of model %s", model_id, exc_info=True)
        return
    for threat in result.confirmed:
        try:
            await vectors.upsert_threat_vector(
                threat_id=threat["id"],
                text=f"{threat['name']} {threat['description']}",
                source="approved",
                project_id=project_id,
            )
        except Exception:
            # Like the approve route: the embedding never blocks the review.
            logger.warning("Failed to embed carried threat %s", threat["id"], exc_info=True)


async def try_delete_vector_rows(model_id: str, rowids: list[int]) -> None:
    """vectors.delete_vector_rows that logs a failure instead of raising."""
    try:
        await vectors.delete_vector_rows(rowids)
    except aiosqlite.Error:
        logger.warning(
            "Could not delete the old threat vectors of model %s", model_id, exc_info=True
        )
