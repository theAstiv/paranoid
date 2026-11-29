"""Model versions (Phase 2 A4): snapshot on completion, backfill, retention, cascade."""

import importlib
from unittest.mock import patch

import pytest

from backend.config import settings
from backend.db import crud, versions
from backend.db.connection import db
from backend.db.persist import persist_pipeline_result
from backend.models.enums import Framework
from backend.models.extended import SnapshotRunConfig
from backend.pipeline.runner import PipelineEvent, PipelineStep
from backend.routes.models import _persist_pipeline_event
from tests.fixtures.pipeline import make_stride_threats


migration_0022 = importlib.import_module("backend.db.migrations.0022_model_versions")


async def _model(status: str = "pending", provider: str = "ollama") -> str:
    model_id = await crud.create_threat_model(
        title="Versions",
        description="An API in front of a Postgres database.",
        provider=provider,
        model="llama3.1:8b",
        framework="STRIDE",
        iteration_count=2,
    )
    if status != "pending":
        await crud.update_threat_model_status(model_id, status)
    return model_id


def _complete(**data) -> PipelineEvent:
    return PipelineEvent(
        step=PipelineStep.COMPLETE,
        status="completed",
        message="done",
        data={"threats": make_stride_threats(), **data},
    )


async def _numbers(model_id: str) -> list[int]:
    return [v["number"] for v in await versions.list_versions(model_id)]


# ---------------------------------------------------------------------------
# A completed run or extract writes the next version
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_each_completed_run_writes_the_next_version(test_db):
    model_id = await _model()
    config = SnapshotRunConfig(provider="ollama", model="llama3.1:8b", temperature=0.3)

    await _persist_pipeline_event(
        model_id,
        _complete(gaps=["no repudiation threats"], usage={"total_tokens": 42}),
        run_config=config,
        created_by="user-1",
    )
    await crud.clear_model_threats(model_id)
    await _persist_pipeline_event(model_id, _complete())

    rows = await versions.list_versions(model_id)
    assert [(r["number"], r["kind"]) for r in rows] == [(2, "run"), (1, "run")]
    expected = len(make_stride_threats().threats)
    assert all(r["threat_count"] == expected for r in rows)
    assert rows[1]["created_by"] == "user-1"

    v1 = (await versions.get_version(model_id, 1))["snapshot"]
    assert {t["name"] for t in v1.threats} == {t.name for t in make_stride_threats().threats}
    assert all(t["status"] == "pending" for t in v1.threats)
    assert isinstance(v1.threats[0]["mitigations"], list)
    assert v1.gap_summaries == ["no repudiation threats"]
    assert v1.usage_summary == {"total_tokens": 42}
    assert v1.run_config.temperature == 0.3
    # The second run reported no gaps: its version must not inherit the first one's.
    v2 = (await versions.get_version(model_id, 2))["snapshot"]
    assert v2.gap_summaries == []


@pytest.mark.asyncio
async def test_a_snapshot_holds_the_context_and_diagrams(test_db):
    model_id = await _model()
    await crud.create_asset(model_id, "datastore", "Postgres", "Main DB")
    await crud.create_flow(model_id, "data", "queries", "API", "Postgres")
    await crud.create_trust_boundary(model_id, "network edge", "Internet", "API")
    await crud.replace_model_diagrams(
        model_id,
        [{"name": "arch", "kind": "mermaid", "content": "graph TD; A-->B", "size_bytes": 15}],
    )

    await _persist_pipeline_event(model_id, _complete())

    snap = (await versions.get_version(model_id, 1))["snapshot"]
    assert [a["name"] for a in snap.assets] == ["Postgres"]
    assert [f["target_entity"] for f in snap.flows] == ["Postgres"]
    assert [b["purpose"] for b in snap.trust_boundaries] == ["network edge"]
    assert [d.name for d in snap.diagrams] == ["arch"]
    assert len(snap.diagrams_hash or "") == 64


@pytest.mark.asyncio
async def test_an_extract_writes_an_extract_version(test_db):
    model_id = await _model()
    await crud.create_asset(model_id, "datastore", "Postgres", "Main DB")
    event = PipelineEvent(
        step=PipelineStep.COMPLETE,
        status="completed",
        message="Extraction complete.",
        data={"asset_count": 1, "flow_count": 0, "boundary_count": 0},
    )

    await _persist_pipeline_event(model_id, event, version_kind="extract")

    rows = await versions.list_versions(model_id)
    assert [(r["number"], r["kind"], r["threat_count"]) for r in rows] == [(1, "extract", 0)]
    snap = (await versions.get_version(model_id, 1))["snapshot"]
    assert [a["name"] for a in snap.assets] == ["Postgres"]


@pytest.mark.asyncio
async def test_a_failed_run_writes_no_version(test_db):
    model_id = await _model()
    failed = PipelineEvent(
        step=PipelineStep.COMPLETE,
        status="failed",
        message="Pipeline failed",
        data={"error": "boom", "threats": make_stride_threats()},
    )

    await _persist_pipeline_event(model_id, failed)

    assert await versions.list_versions(model_id) == []


@pytest.mark.asyncio
async def test_the_version_is_written_in_the_threat_batch_transaction(test_db):
    model_id = await _model()
    threat_conns, version_conns = [], []
    real_threat, real_version = crud.create_threat, versions.try_create_version

    async def spy_threat(*args, **kwargs):
        threat_conns.append(kwargs.get("conn"))
        return await real_threat(*args, **kwargs)

    async def spy_version(*args, **kwargs):
        version_conns.append(kwargs.get("conn"))
        return await real_version(*args, **kwargs)

    with (
        patch("backend.routes.models.crud.create_threat", side_effect=spy_threat),
        patch("backend.routes.models.versions.try_create_version", side_effect=spy_version),
    ):
        await _persist_pipeline_event(model_id, _complete())

    assert len(version_conns) == 1
    assert version_conns[0] is not None
    assert all(c is version_conns[0] for c in threat_conns)
    assert await _numbers(model_id) == [1]


@pytest.mark.asyncio
async def test_a_failed_snapshot_keeps_the_threats(test_db):
    """The version is under a SAVEPOINT: its failure must not roll the run back."""
    model_id = await _model()
    real_insert = versions.insert_version

    async def broken_insert(*args, **kwargs):
        await real_insert(*args, **kwargs)  # the row is written...
        raise ValueError("...then something after it fails")

    with patch("backend.db.versions.insert_version", side_effect=broken_insert):
        await _persist_pipeline_event(model_id, _complete())

    assert len(await crud.list_threats(model_id)) == len(make_stride_threats().threats)
    assert await versions.list_versions(model_id) == []


@pytest.mark.asyncio
async def test_the_cli_persist_writes_version_1(test_db):
    model_id = await persist_pipeline_result(
        title="cli",
        description="A simple test system",
        provider="anthropic",
        model_name="claude-sonnet-4",
        framework=Framework.STRIDE,
        iterations_completed=2,
        assets=None,
        flows=None,
        threats=make_stride_threats(),
        gap_summaries=["gap one"],
    )

    rows = await versions.list_versions(model_id)
    assert [(r["number"], r["kind"]) for r in rows] == [(1, "run")]
    snap = (await versions.get_version(model_id, 1))["snapshot"]
    assert len(snap.threats) == len(make_stride_threats().threats)
    assert snap.gap_summaries == ["gap one"]
    assert snap.run_config.iterations == 2


# ---------------------------------------------------------------------------
# Retention and cascade
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_retention_prunes_the_oldest_versions(test_db, monkeypatch):
    monkeypatch.setattr(settings, "model_version_retention", 3)
    model_id = await _model()
    for _ in range(5):
        await versions.create_version(model_id, "run")

    assert await _numbers(model_id) == [5, 4, 3]
    # Numbers are never reused after pruning.
    await versions.create_version(model_id, "run")
    assert await _numbers(model_id) == [6, 5, 4]


@pytest.mark.asyncio
async def test_retention_zero_keeps_every_version(test_db, monkeypatch):
    monkeypatch.setattr(settings, "model_version_retention", 0)
    model_id = await _model()
    for _ in range(25):
        await versions.create_version(model_id, "run")

    assert len(await _numbers(model_id)) == 25


@pytest.mark.asyncio
async def test_deleting_a_model_deletes_its_versions(test_db):
    model_id = await _model("completed")
    await versions.create_version(model_id, "run")

    assert await crud.delete_threat_model(model_id)

    conn = await db.get()
    async with conn.execute(
        "SELECT COUNT(*) FROM threat_model_versions WHERE model_id = ?", (model_id,)
    ) as cursor:
        assert (await cursor.fetchone())[0] == 0


# ---------------------------------------------------------------------------
# Migration 0022 backfill
# ---------------------------------------------------------------------------


async def _backfill() -> int:
    async with db.writer() as conn:
        return await migration_0022.backfill(conn)


@pytest.mark.asyncio
async def test_backfill_imports_finished_models_once(test_db):
    completed = await _model("completed")
    await _persist_pipeline_event(completed, _complete())  # threats; also writes v1
    conn = await db.get()
    await conn.execute("DELETE FROM threat_model_versions")  # as before 0022
    await conn.commit()
    in_review = await _model("in_review")
    approved = await _model("approved")
    pending = await _model("pending")
    failed = await _model("failed")
    seed = await _model("completed", provider="seed")

    assert await _backfill() == 3
    assert await _backfill() == 0  # idempotent

    for model_id in (completed, in_review, approved):
        rows = await versions.list_versions(model_id)
        assert [(r["number"], r["kind"]) for r in rows] == [(1, "imported")]
    for model_id in (pending, failed, seed):
        assert await versions.list_versions(model_id) == []
    snap = (await versions.get_version(completed, 1))["snapshot"]
    assert len(snap.threats) == len(make_stride_threats().threats)
    record = await crud.get_threat_model(completed)
    assert (await versions.list_versions(completed))[0]["created_at"] == record["updated_at"]


@pytest.mark.asyncio
async def test_backfill_leaves_models_that_already_have_versions(test_db):
    model_id = await _model("completed")
    await versions.create_version(model_id, "run")
    await versions.create_version(model_id, "run")

    assert await _backfill() == 0
    assert await _numbers(model_id) == [2, 1]
