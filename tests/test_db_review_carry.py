"""A re-run carries the review decisions of the version it replaces (Phase 2 A6, D6).

Runs go through the real run route with a stubbed pipeline, so the clear at the
start, the COMPLETE handler and the version writes are the app's own. The
matcher's embedding model is stubbed by conftest (identical text, identical
vector).
"""

import asyncio
import json
import math
import tempfile
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import aiosqlite
import pytest

from backend.db import (
    crud,
    crud_activity,
    crud_auth,
    crud_comments,
    review_carry,
    vectors,
    versions,
)
from backend.db.connection import db
from backend.db.schema import init_database_with_connection
from backend.models.enums import StrideCategory
from backend.models.state import Asset, AssetsList, FlowsList, ThreatsList
from backend.pipeline import live_runs
from backend.pipeline.runner import PipelineEvent, PipelineStep
from backend.routes import models as models_routes
from tests.fixtures.db import close_reader_pool, open_reader_pool
from tests.fixtures.pipeline import make_stride_threats


async def _new_model() -> str:
    return await crud.create_threat_model(
        title="Carry",
        description="An API in front of a Postgres database.",
        provider="ollama",
        model="llama3.1:8b",
        framework="STRIDE",
        iteration_count=1,
    )


@pytest.fixture
async def model_id(test_db):
    yield await _new_model()
    await live_runs.cancel_all_runs()


async def _open_run(model_id: str):
    return await models_routes.run_pipeline(
        model_id,
        assumptions="[]",
        has_ai_components="false",
        diagram=None,
        diagrams=None,
        diagram_names=None,
        code_source_id="",
        dependency_manifest=None,
        dependency_lockfile=None,
        deps_source_mode="npm",
        use_code_source_manifest=False,
        _rate=None,
        _authz=None,
    )


def _completing(threats: ThreatsList):
    async def runner(*args, **kwargs):
        yield PipelineEvent(
            step=PipelineStep.COMPLETE,
            status="completed",
            message="done",
            data={"threats": threats},
        )

    return runner


async def _failing(*args, **kwargs):
    yield PipelineEvent(step=PipelineStep.SUMMARIZE, status="started", message="go")
    raise RuntimeError("provider down")


async def _run(model_id: str, runner) -> list[dict]:
    with (
        patch("backend.routes.models.build_provider_from_record", return_value=MagicMock()),
        patch("backend.routes.models.build_fast_provider", return_value=None),
        patch("backend.routes.models.run_pipeline_for_model", runner),
    ):
        resp = await _open_run(model_id)
        return [
            json.loads(c.split("data: ", 1)[1].strip())
            for c in await asyncio.wait_for(_collect(resp), timeout=10)
        ]


async def _collect(resp) -> list[str]:
    return [c async for c in resp.body_iterator]


async def _threats_by_name(model_id: str) -> dict[str, dict]:
    return {t["name"]: t for t in await crud.list_threats(model_id)}


async def _snapshot(model_id: str, number: int):
    return (await versions.get_version(model_id, number))["snapshot"]


_SQLI = "SQL Injection in Document Search"
_FORGERY = "Session Token Forgery"


@pytest.mark.asyncio
async def test_an_approved_threat_stays_approved_after_an_identical_rerun(model_id):
    await _run(model_id, _completing(make_stride_threats()))
    first = await _threats_by_name(model_id)
    await crud.update_threat_status(first[_SQLI]["id"], "approved")
    await crud.update_threat_status(first[_FORGERY]["id"], "rejected")

    events = await _run(model_id, _completing(make_stride_threats()))

    after = await _threats_by_name(model_id)
    assert after[_SQLI]["id"] != first[_SQLI]["id"]
    assert after[_SQLI]["status"] == "approved"
    assert after[_FORGERY]["status"] == "rejected"
    assert {t["status"] for n, t in after.items() if n not in (_SQLI, _FORGERY)} == {"pending"}
    complete = [e for e in events if e["step"] == "complete"][-1]
    assert complete["data"]["carried_review"] == {
        "from_version": 1,
        "decisions": 2,
        "matched": len(after),
    }
    assert "carried 2 review decisions from v1" in complete["message"]
    # The new version holds the carried statuses too.
    snap = await _snapshot(model_id, 2)
    assert {t["name"]: t["status"] for t in snap.threats}[_SQLI] == "approved"


@pytest.mark.asyncio
async def test_the_carried_count_is_saved_with_the_version_and_listed(model_id):
    await _run(model_id, _completing(make_stride_threats()))
    first = await _threats_by_name(model_id)
    await crud.update_threat_status(first[_SQLI]["id"], "approved")

    events = await _run(model_id, _completing(make_stride_threats()))

    complete = [e for e in events if e["step"] == "complete"][-1]
    snap = await _snapshot(model_id, 2)
    assert snap.carried_review == complete["data"]["carried_review"]
    assert snap.carried_review["decisions"] == 1
    # Results reads it from the list, without loading the snapshot.
    listed = {v["number"]: v["carried_review"] for v in await versions.list_versions(model_id)}
    assert listed == {2: snap.carried_review, 1: None}
    # Re-saving v2's review state at the next run keeps its carried count.
    await _run(model_id, _completing(make_stride_threats()))
    assert (await _snapshot(model_id, 2)).carried_review == snap.carried_review


@pytest.mark.asyncio
async def test_a_changed_threat_comes_back_pending(model_id):
    await _run(model_id, _completing(make_stride_threats()))
    first = await _threats_by_name(model_id)
    for threat in first.values():
        await crud.update_threat_status(threat["id"], "approved")

    changed = make_stride_threats()
    sqli = next(t for t in changed.threats if t.name == _SQLI)
    sqli.description = "A different weakness entirely: the search index leaks deleted files."
    await _run(model_id, _completing(changed))

    after = await _threats_by_name(model_id)
    assert after[_SQLI]["status"] == "pending"
    assert {t["status"] for n, t in after.items() if n != _SQLI} == {"approved"}


@pytest.mark.asyncio
async def test_the_same_text_in_another_category_is_not_carried(model_id):
    await _run(model_id, _completing(make_stride_threats()))
    first = await _threats_by_name(model_id)
    await crud.update_threat_status(first[_SQLI]["id"], "approved")

    moved = make_stride_threats()
    next(
        t for t in moved.threats if t.name == _SQLI
    ).stride_category = StrideCategory.DENIAL_OF_SERVICE
    await _run(model_id, _completing(moved))

    assert (await _threats_by_name(model_id))[_SQLI]["status"] == "pending"


@pytest.mark.asyncio
async def test_comments_and_notifications_follow_and_no_orphan_comments_remain(model_id):
    user = await crud_auth.create_user("rev", "rev@example.com", "x", display_name="Rev")
    await _run(model_id, _completing(make_stride_threats()))
    first = await _threats_by_name(model_id)
    kept = await crud_comments.create_comment(
        model_id,
        user["id"],
        "Confirmed in staging",
        entity_type="threat",
        entity_id=first[_SQLI]["id"],
    )
    reply = await crud_comments.create_comment(
        model_id,
        user["id"],
        "Agreed",
        parent_id=kept["id"],
        entity_type="threat",
        entity_id=first[_SQLI]["id"],
    )
    model_comment = await crud_comments.create_comment(model_id, user["id"], "Overall fine")
    await crud_activity.create_notification(
        user["id"],
        "threat_status_changed",
        "approved",
        entity_type="threat",
        entity_id=first[_SQLI]["id"],
    )

    changed = make_stride_threats()
    next(t for t in changed.threats if t.name == _FORGERY).description = "Something else now."
    dropped = await crud_comments.create_comment(
        model_id,
        user["id"],
        "Only on the old token threat",
        entity_type="threat",
        entity_id=first[_FORGERY]["id"],
    )
    await _run(model_id, _completing(changed))

    after = await _threats_by_name(model_id)
    on_sqli = await crud_comments.list_comments(model_id, "threat", after[_SQLI]["id"])
    assert [c["id"] for c in on_sqli] == [kept["id"], reply["id"]]
    assert await crud_comments.get_comment(dropped["id"]) is None
    assert await crud_comments.get_comment(model_comment["id"]) is not None
    live_ids = {t["id"] for t in after.values()}
    comments = await crud_comments.list_comments(model_id)
    assert all(c["entity_id"] in live_ids for c in comments if c["entity_type"] == "threat")
    notes = await crud_activity.list_notifications(user["id"])
    assert [n["entity_id"] for n in notes] == [after[_SQLI]["id"]]
    # The dropped thread stays readable in the version it belonged to.
    old = await _snapshot(model_id, 1)
    assert dropped["id"] in {c["id"] for c in old.comments}
    assert {c["username"] for c in old.comments} == {"rev"}


def _extracting():
    async def runner(*args, **kwargs):
        assert kwargs["stop_after"] == "extraction"
        yield PipelineEvent(
            step=PipelineStep.EXTRACT_ASSETS,
            status="completed",
            message="ok",
            data={"assets": AssetsList(assets=[Asset(type="Asset", name="API", description="")])},
        )
        yield PipelineEvent(
            step=PipelineStep.EXTRACT_FLOWS,
            status="completed",
            message="ok",
            data={"flows": FlowsList(data_flows=[], trust_boundaries=[], threat_sources=[])},
        )
        yield PipelineEvent(step=PipelineStep.COMPLETE, status="completed", message="done")

    return runner


async def _reextract(model_id: str) -> None:
    with (
        patch("backend.routes.models.build_provider_from_record", return_value=MagicMock()),
        patch("backend.routes.models.build_fast_provider", return_value=None),
        patch("backend.routes.models.run_pipeline_for_model", _extracting()),
    ):
        resp = await models_routes.extract_model_context(model_id, _rate=None, _authz=None)
        await asyncio.wait_for(_collect(resp), timeout=10)


@pytest.mark.asyncio
async def test_a_threat_comment_survives_a_reextract_and_is_carried_by_the_next_run(model_id):
    """E3: Re-extract deletes the comments on the context rows it replaces,
    but not threat comments: those are the next run's to carry (A6)."""
    await _run(model_id, _completing(make_stride_threats()))
    first = await _threats_by_name(model_id)
    await crud.update_threat_status(first[_SQLI]["id"], "approved")
    on_threat = await crud_comments.create_comment(
        model_id, None, "keep me", entity_type="threat", entity_id=first[_SQLI]["id"]
    )
    asset_id = await crud.create_asset(model_id, "Asset", "Old API", "")
    on_asset = await crud_comments.create_comment(
        model_id, None, "on a generated asset", entity_type="asset", entity_id=asset_id
    )

    await _reextract(model_id)

    assert await crud.list_threats(model_id) == []
    assert await crud_comments.get_comment(on_asset["id"]) is None
    assert (await crud_comments.get_comment(on_threat["id"]))["entity_id"] == first[_SQLI]["id"]

    await _run(model_id, _completing(make_stride_threats()))

    after = await _threats_by_name(model_id)
    assert after[_SQLI]["status"] == "approved"
    on_sqli = await crud_comments.list_comments(model_id, "threat", after[_SQLI]["id"])
    assert [c["id"] for c in on_sqli] == [on_threat["id"]]


@pytest.mark.asyncio
async def test_the_outgoing_version_shows_its_final_review_state(model_id):
    await _run(model_id, _completing(make_stride_threats()))
    first = await _threats_by_name(model_id)
    assert {t["status"] for t in (await _snapshot(model_id, 1)).threats} == {"pending"}
    await crud.update_threat_status(first[_SQLI]["id"], "mitigated")

    await _run(model_id, _completing(make_stride_threats()))

    old = {t["name"]: t for t in (await _snapshot(model_id, 1)).threats}
    assert old[_SQLI]["status"] == "mitigated"
    assert old[_SQLI]["id"] == first[_SQLI]["id"]


@pytest.mark.asyncio
async def test_a_failed_rerun_keeps_the_decisions_for_the_next_run(model_id):
    await _run(model_id, _completing(make_stride_threats()))
    first = await _threats_by_name(model_id)
    await crud.update_threat_status(first[_SQLI]["id"], "approved")
    await crud_comments.create_comment(
        model_id, None, "keep me", entity_type="threat", entity_id=first[_SQLI]["id"]
    )

    events = await _run(model_id, _failing)
    assert events[-1]["status"] == "failed"
    assert await crud.list_threats(model_id) == []
    old = {t["name"]: t for t in (await _snapshot(model_id, 1)).threats}
    assert old[_SQLI]["status"] == "approved"
    assert [v["number"] for v in await versions.list_versions(model_id)] == [1]

    await _run(model_id, _completing(make_stride_threats()))

    after = await _threats_by_name(model_id)
    assert after[_SQLI]["status"] == "approved"
    on_sqli = await crud_comments.list_comments(model_id, "threat", after[_SQLI]["id"])
    assert [c["body"] for c in on_sqli] == ["keep me"]


@pytest.mark.asyncio
async def test_a_clear_that_fails_keeps_the_threats_and_the_old_snapshot(model_id):
    await _run(model_id, _completing(make_stride_threats()))
    first = await _threats_by_name(model_id)
    await crud.update_threat_status(first[_SQLI]["id"], "approved")

    with patch(
        "backend.routes.models.crud.clear_model_data",
        AsyncMock(side_effect=aiosqlite.OperationalError("database is locked")),
    ):
        events = await _run(model_id, _completing(make_stride_threats()))

    assert "Failed to start the run" in events[-1]["message"]
    assert (await _threats_by_name(model_id))[_SQLI]["status"] == "approved"
    # Rolled back with the clear: the version still reads as it was saved.
    assert {t["status"] for t in (await _snapshot(model_id, 1)).threats} == {"pending"}


@pytest.mark.asyncio
async def test_a_carry_that_fails_still_saves_the_run(model_id):
    await _run(model_id, _completing(make_stride_threats()))
    first = await _threats_by_name(model_id)
    await crud.update_threat_status(first[_SQLI]["id"], "approved")

    with patch(
        "backend.db.review_carry.apply_carry",
        AsyncMock(side_effect=aiosqlite.OperationalError("boom")),
    ):
        events = await _run(model_id, _completing(make_stride_threats()))

    assert [e for e in events if e["step"] == "complete"][-1]["status"] == "completed"
    after = await _threats_by_name(model_id)
    assert len(after) == len(make_stride_threats().threats)
    assert {t["status"] for t in after.values()} == {"pending"}
    assert [v["number"] for v in await versions.list_versions(model_id)] == [2, 1]


@pytest.mark.asyncio
async def test_a_model_with_threats_but_no_version_gets_one_before_the_clear(model_id):
    threat = make_stride_threats().threats[1]
    threat_id = await crud.create_threat(
        model_id=model_id,
        name=threat.name,
        description=threat.description,
        target=threat.target,
        impact="High",
        likelihood="Medium",
        mitigations=["m"],
        stride_category=threat.stride_category.value,
        dread_score=threat.dread.score,
    )
    await crud.update_threat_status(threat_id, "approved")

    await _run(model_id, _completing(make_stride_threats()))

    rows = await versions.list_versions(model_id)
    assert [(r["number"], r["kind"]) for r in rows] == [(2, "run"), (1, "imported")]
    assert (await _threats_by_name(model_id))[_SQLI]["status"] == "approved"


# ---------------------------------------------------------------------------
# Embeddings: a real sqlite-vec DB (the shared test_db fixture has none)
# ---------------------------------------------------------------------------

_DIM = 384


def _constant_embedding(_text: str) -> list[float]:
    return [1.0 / _DIM**0.5] * _DIM


@pytest.fixture
async def vec_db():
    sqlite_vec = pytest.importorskip("sqlite_vec")
    with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as f:
        db_path = f.name
    for leftover in (db._connection, db._tx_connection):
        if leftover is not None:
            await leftover.close()
    db._tx_connection = None
    conn = await aiosqlite.connect(db_path)
    conn.row_factory = aiosqlite.Row
    try:
        await conn.enable_load_extension(True)
        await conn.load_extension(sqlite_vec.loadable_path())
    except (AttributeError, aiosqlite.OperationalError) as exc:
        await conn.close()
        Path(db_path).unlink(missing_ok=True)
        pytest.skip(f"sqlite-vec extension can't load here: {exc}")
    await conn.execute("PRAGMA journal_mode = WAL;")
    await conn.execute("PRAGMA busy_timeout = 5000;")
    await conn.execute("PRAGMA foreign_keys = ON;")
    await conn.commit()
    await init_database_with_connection(conn)
    db._connection = conn
    db._db_path = db_path
    db._initialized = True
    db._reader_pool = await open_reader_pool(db_path, sqlite_vec.loadable_path())
    with patch("backend.db.vectors.embed_text", _constant_embedding):
        yield db_path

    await live_runs.cancel_all_runs()
    await close_reader_pool(db._reader_pool)
    for leftover in (conn, db._tx_connection):
        if leftover is not None:
            await leftover.close()
    db._connection = None
    db._tx_connection = None
    db._initialized = False
    db._db_path = None
    db._reader_pool = None
    for suffix in ("", "-wal", "-shm"):
        Path(db_path + suffix).unlink(missing_ok=True)


async def _vector_rows() -> tuple[list[str], int]:
    conn = await db.get()
    async with conn.execute("SELECT threat_id FROM threat_metadata ORDER BY threat_id") as cur:
        metadata = [r[0] for r in await cur.fetchall()]
    async with conn.execute("SELECT COUNT(*) FROM threat_vectors") as cur:
        count = (await cur.fetchone())[0]
    return metadata, count


@pytest.mark.asyncio
async def test_a_mitigated_threat_stays_mitigated_and_keeps_its_embedding(vec_db):
    model_id = await _new_model()
    await _run(model_id, _completing(make_stride_threats()))
    first = await _threats_by_name(model_id)
    for name, status in ((_SQLI, "mitigated"), (_FORGERY, "approved")):
        await crud.update_threat_status(first[name]["id"], status)
        await vectors.upsert_threat_vector(first[name]["id"], name, source="approved")
    assert (await _vector_rows())[1] == 2

    await _run(model_id, _completing(make_stride_threats()))

    after = await _threats_by_name(model_id)
    assert after[_SQLI]["status"] == "mitigated"
    metadata, count = await _vector_rows()
    assert metadata == sorted([after[_SQLI]["id"], after[_FORGERY]["id"]])
    assert count == 2  # the old ids' vector rows went with their threats


def test_match_threats_pairs_only_within_a_category():
    base = [
        {"id": "a", "target": "API", "description": "x", "stride_category": "Tampering"},
        {"id": "b", "target": "API", "description": "y", "stride_category": "Spoofing"},
    ]
    head = [
        {"target": "API", "description": "y", "stride_category": "Tampering"},
        {"target": "API", "description": "x", "stride_category": "Tampering"},
    ]

    matches = review_carry.match_threats(base, head)

    assert {i: m["id"] for i, m in matches.items()} == {1: "a"}


@pytest.mark.parametrize(("similarity", "carried"), [(0.94, True), (0.921, True), (0.919, False)])
def test_a_reworded_threat_carries_at_0_92_similarity(monkeypatch, similarity, carried):
    """An LLM rewording scores 0.86-0.95 (A6 live check), so 0.97 carried almost nothing."""
    vectors_by_text = {
        "API: base": [1.0, 0.0],
        "API: reworded": [similarity, math.sqrt(1 - similarity**2)],
    }
    monkeypatch.setattr(review_carry, "_embed", vectors_by_text.__getitem__)
    base = [{"id": "a", "target": "API", "description": "base", "stride_category": "Tampering"}]
    head = [{"target": "API", "description": "reworded", "stride_category": "Tampering"}]

    matches = review_carry.match_threats(base, head)

    assert ({i: m["id"] for i, m in matches.items()} == {0: "a"}) is carried
