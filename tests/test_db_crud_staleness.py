"""Tests for backend.db.crud_staleness and the staleness job — one notice per stale episode."""

import asyncio
import importlib
import uuid
from datetime import UTC, datetime, timedelta

import aiosqlite
import pytest

from backend.db import crud
from backend.db.connection import db
from backend.db.crud_staleness import (
    claim_stale_notification,
    find_stale_models,
    release_stale_notification,
)
from backend.db.schema import init_database_with_connection
from backend.main import _run_staleness_check
from tests.fixtures.db import close_reader_pool, open_reader_pool


async def _create_project(name: str = "Test Project", threshold: int | None = None) -> str:
    """Insert a project row and return its id."""
    project_id = str(uuid.uuid4())
    now = datetime.now(UTC).isoformat()
    conn = await db.get()
    await conn.execute(
        """INSERT INTO projects (id, name, is_archived, created_by, created_at, updated_at, staleness_threshold_days)
           VALUES (?, ?, 0, NULL, ?, ?, ?)""",
        (project_id, name, now, now, threshold),
    )
    await conn.commit()
    return project_id


async def _create_model(
    project_id: str,
    title: str = "Test Model",
    status: str = "completed",
    days_ago: int = 31,
) -> str:
    """Insert a threat model updated `days_ago` days in the past."""
    model_id = await crud.create_threat_model(
        title=title,
        description="Test description",
        provider="anthropic",
        model="claude-sonnet-4",
        project_id=project_id,
    )
    await _set(model_id, status=status, updated_at=_iso_days_ago(days_ago))
    return model_id


def _iso_days_ago(days: float) -> str:
    return (datetime.now(UTC) - timedelta(days=days)).isoformat()


async def _set(model_id: str, **fields: str | None) -> None:
    conn = await db.get()
    for column, value in fields.items():
        assert column in ("status", "updated_at", "stale_notified_at")
        await conn.execute(f"UPDATE threat_models SET {column} = ? WHERE id = ?", (value, model_id))
    await conn.commit()


async def _ensure_test_user() -> str:
    """Create a test user if not exists and return user_id."""
    user_id = "test-user-00000000"
    conn = await db.get()
    await conn.execute(
        """INSERT OR IGNORE INTO users (id, username, email, password_hash, display_name, is_admin, is_active, created_at, updated_at)
           VALUES (?, 'testuser', 'test@example.com', 'hash', 'Test', 0, 1, datetime('now'), datetime('now'))""",
        (user_id,),
    )
    await conn.commit()
    return user_id


async def _project_with_member() -> str:
    project_id = await _create_project()
    user_id = await _ensure_test_user()
    conn = await db.get()
    await conn.execute(
        """INSERT INTO project_members (id, project_id, user_id, role, created_at)
           VALUES (?, ?, ?, 'owner', ?)""",
        (str(uuid.uuid4()), project_id, user_id, datetime.now(UTC).isoformat()),
    )
    await conn.commit()
    return project_id


async def _stale_notice_count(model_id: str) -> int:
    async with db.reader() as conn:
        async with conn.execute(
            "SELECT COUNT(*) FROM notifications WHERE type = 'model_stale' AND entity_id = ?",
            (model_id,),
        ) as cursor:
            return (await cursor.fetchone())[0]


async def _simulate_restart(db_path: str) -> None:
    """Close every connection and reopen the same file, as a server restart does."""
    await close_reader_pool(db._reader_pool)
    await db._connection.close()
    conn = await aiosqlite.connect(db_path)
    conn.row_factory = aiosqlite.Row
    await conn.execute("PRAGMA journal_mode = WAL;")
    await conn.execute("PRAGMA busy_timeout = 5000;")
    await conn.execute("PRAGMA foreign_keys = ON;")
    await conn.commit()
    await init_database_with_connection(conn)
    db._connection = conn
    db._reader_pool = await open_reader_pool(db_path)


# ---------------------------------------------------------------------------
# find_stale_models
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_model_past_threshold_is_stale(test_db):
    project_id = await _create_project()
    model_id = await _create_model(project_id, days_ago=31)
    stale = await find_stale_models()
    assert any(m["id"] == model_id for m in stale)


@pytest.mark.asyncio
async def test_model_under_threshold_is_not_stale(test_db):
    """Model updated fewer days ago than the threshold should not be stale."""
    project_id = await _create_project()
    model_id = await _create_model(project_id, days_ago=29)
    stale = await find_stale_models()
    assert not any(m["id"] == model_id for m in stale)


@pytest.mark.asyncio
async def test_per_project_threshold_override(test_db):
    project_id = await _create_project(threshold=7)
    model_id = await _create_model(project_id, days_ago=8)
    stale = await find_stale_models()
    assert any(m["id"] == model_id for m in stale)


@pytest.mark.asyncio
async def test_per_project_short_threshold_excludes_recent(test_db):
    project_id = await _create_project(threshold=7)
    model_id = await _create_model(project_id, days_ago=5)
    stale = await find_stale_models()
    assert not any(m["id"] == model_id for m in stale)


@pytest.mark.asyncio
async def test_only_completed_models_returned(test_db):
    project_id = await _create_project()
    model_id = await _create_model(project_id, status="in_progress", days_ago=60)
    stale = await find_stale_models()
    assert not any(m["id"] == model_id for m in stale)


@pytest.mark.asyncio
async def test_model_with_no_project_uses_default(test_db):
    """Model with project_id pointing to default project (no staleness_threshold_days)."""

    model_id = await crud.create_threat_model(
        title="Orphan Model",
        description="No explicit project",
        provider="anthropic",
        model="claude-sonnet-4",
    )
    await _set(model_id, status="completed", updated_at=_iso_days_ago(31))
    stale = await find_stale_models()
    assert any(m["id"] == model_id for m in stale)


@pytest.mark.asyncio
async def test_announced_episode_is_not_returned(test_db):
    project_id = await _create_project()
    model_id = await _create_model(project_id, days_ago=31)
    await _set(model_id, stale_notified_at=_iso_days_ago(1))
    assert not any(m["id"] == model_id for m in await find_stale_models())


@pytest.mark.asyncio
async def test_episode_compare_ignores_timestamp_format(test_db):
    """The boundary day: updated at 10:00 (ISO 'T' form), announced at 11:00 the same
    day in SQLite's space form. Compared as strings, ' ' < 'T' says the notice is
    older than the update and the model would be announced again."""
    project_id = await _create_project()
    model_id = await _create_model(project_id)
    day = (datetime.now(UTC) - timedelta(days=31)).date().isoformat()
    await _set(
        model_id,
        updated_at=f"{day}T10:00:00.000000+00:00",
        stale_notified_at=f"{day} 11:00:00",
    )
    assert not any(m["id"] == model_id for m in await find_stale_models())
    assert await claim_stale_notification(model_id, f"{day}T10:00:00.000000+00:00") is None


# ---------------------------------------------------------------------------
# claim_stale_notification
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_claim_is_won_once(test_db):
    project_id = await _create_project()
    model_id = await _create_model(project_id)
    (model,) = [m for m in await find_stale_models() if m["id"] == model_id]
    assert await claim_stale_notification(model_id, model["updated_at"]) is not None
    assert await claim_stale_notification(model_id, model["updated_at"]) is None


@pytest.mark.asyncio
async def test_claim_fails_when_model_updated_since_read(test_db):
    project_id = await _create_project()
    model_id = await _create_model(project_id)
    (model,) = [m for m in await find_stale_models() if m["id"] == model_id]
    await crud.update_threat_model_status(model_id, "completed")
    assert await claim_stale_notification(model_id, model["updated_at"]) is None


@pytest.mark.asyncio
async def test_released_claim_can_be_retried(test_db):
    project_id = await _create_project()
    model_id = await _create_model(project_id)
    (model,) = [m for m in await find_stale_models() if m["id"] == model_id]
    claimed_at = await claim_stale_notification(model_id, model["updated_at"])
    await release_stale_notification(model_id, claimed_at)
    assert await claim_stale_notification(model_id, model["updated_at"]) is not None


# ---------------------------------------------------------------------------
# The job (backend.main._run_staleness_check)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_job_notifies_once_across_runs_and_a_restart(test_db):
    project_id = await _project_with_member()
    model_id = await _create_model(project_id)

    await _run_staleness_check()
    assert await _stale_notice_count(model_id) == 1

    await _run_staleness_check()
    assert await _stale_notice_count(model_id) == 1

    await _simulate_restart(test_db)
    await _run_staleness_check()
    assert await _stale_notice_count(model_id) == 1


@pytest.mark.asyncio
async def test_rerun_starts_a_new_episode(test_db):
    project_id = await _project_with_member()
    model_id = await _create_model(project_id, days_ago=60)
    await _run_staleness_check()
    assert await _stale_notice_count(model_id) == 1
    # The notice went out 59 days ago (as if the clock had moved on).
    await _set(model_id, stale_notified_at=_iso_days_ago(59))

    # A re-run updates the model: no longer stale, nothing to announce.
    await crud.update_threat_model_status(model_id, "completed")
    await _run_staleness_check()
    assert await _stale_notice_count(model_id) == 1

    # 31 days after the re-run it is stale again: a new episode, one new notice.
    await _set(model_id, updated_at=_iso_days_ago(31))
    await _run_staleness_check()
    await _run_staleness_check()
    assert await _stale_notice_count(model_id) == 2


@pytest.mark.asyncio
async def test_concurrent_jobs_notify_once(test_db):
    """Two loops (two workers, or an overlapping check) both see the model stale;
    the claim lets only one of them notify."""
    project_id = await _project_with_member()
    model_id = await _create_model(project_id)
    await asyncio.gather(_run_staleness_check(), _run_staleness_check())
    assert await _stale_notice_count(model_id) == 1


@pytest.mark.asyncio
async def test_failed_notify_releases_the_claim(test_db, monkeypatch):
    project_id = await _project_with_member()
    model_id = await _create_model(project_id)

    async def _boom(*args: object, **kwargs: object) -> None:
        raise RuntimeError("db hiccup")

    monkeypatch.setattr("backend.main.notify_users", _boom)
    await _run_staleness_check()
    monkeypatch.undo()
    await _run_staleness_check()
    assert await _stale_notice_count(model_id) == 1


# ---------------------------------------------------------------------------
# Migration 0023 backfill
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_migration_backfills_already_announced_models(test_db):
    """Upgrading must not repeat every existing notice one last time."""
    project_id = await _project_with_member()
    announced = await _create_model(project_id, days_ago=40)
    rerun_since = await _create_model(project_id, days_ago=31)
    user_id = await _ensure_test_user()
    conn = await db.get()
    for model_id in (announced, rerun_since):
        await conn.execute(
            """INSERT INTO notifications (id, user_id, type, title, entity_type, entity_id, is_read, created_at)
               VALUES (?, ?, 'model_stale', 'Stale', 'model', ?, 0, datetime('now', '-35 days'))""",
            (str(uuid.uuid4()), user_id, model_id),
        )
    await conn.execute("UPDATE threat_models SET stale_notified_at = NULL")
    await conn.commit()

    # Re-running it is also the idempotency check (the column already exists).
    migration = importlib.import_module("backend.db.migrations.0023_staleness_notified")
    await migration.up(conn)
    await conn.commit()

    await _run_staleness_check()
    assert await _stale_notice_count(announced) == 1
    assert await _stale_notice_count(rerun_since) == 2
