"""Migration 0024: pipeline_runs.cache_key and threat_models.context_input_hash (A7)."""

import importlib

import aiosqlite
import pytest


migration_0024 = importlib.import_module("backend.db.migrations.0024_incremental_rerun")


@pytest.fixture
async def conn(tmp_path):
    connection = await aiosqlite.connect(tmp_path / "m.db")
    await connection.execute("CREATE TABLE threat_models (id TEXT PRIMARY KEY)")
    await connection.execute("CREATE TABLE pipeline_runs (id TEXT PRIMARY KEY, input_hash TEXT)")
    await connection.execute("INSERT INTO threat_models VALUES ('m1')")
    await connection.execute("INSERT INTO pipeline_runs VALUES ('r1', 'abc')")
    yield connection
    await connection.close()


async def _columns(conn: aiosqlite.Connection, table: str) -> list[str]:
    async with conn.execute(f"PRAGMA table_info({table})") as cursor:
        return [row[1] for row in await cursor.fetchall()]


@pytest.mark.asyncio
async def test_adds_both_columns_as_null_and_keeps_rows(conn):
    await migration_0024.up(conn)

    assert "cache_key" in await _columns(conn, "pipeline_runs")
    assert "context_input_hash" in await _columns(conn, "threat_models")
    async with conn.execute("SELECT input_hash, cache_key FROM pipeline_runs") as cursor:
        assert tuple(await cursor.fetchone()) == ("abc", None)
    async with conn.execute("SELECT context_input_hash FROM threat_models") as cursor:
        assert tuple(await cursor.fetchone()) == (None,)


@pytest.mark.asyncio
async def test_is_idempotent(conn):
    await migration_0024.up(conn)
    await conn.execute("UPDATE threat_models SET context_input_hash = 'h'")

    await migration_0024.up(conn)

    assert (await _columns(conn, "pipeline_runs")).count("cache_key") == 1
    assert (await _columns(conn, "threat_models")).count("context_input_hash") == 1
    async with conn.execute("SELECT context_input_hash FROM threat_models") as cursor:
        assert tuple(await cursor.fetchone()) == ("h",)
