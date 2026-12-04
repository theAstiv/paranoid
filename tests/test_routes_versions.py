"""GET /models/{id}/versions[/{n}] and the version mode of GET /models/{id}/diff (Phase 2 A4)."""

import asyncio
import zlib
from unittest.mock import MagicMock, patch

import pytest
from httpx import ASGITransport, AsyncClient

from backend.db import crud, crud_live_runs, versions
from backend.main import app
from backend.pipeline import live_runs
from backend.pipeline.runner import PipelineEvent, PipelineStep
from tests.fixtures.pipeline import make_stride_threats


@pytest.fixture
async def client(test_db):
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as c:
        yield c
    await live_runs.cancel_all_runs()


@pytest.fixture
async def model_id(test_db):
    model_id = await crud.create_threat_model(
        title="Versions route",
        description="An API in front of a Postgres database.",
        provider="ollama",
        model="llama3.1:8b",
        framework="STRIDE",
        iteration_count=1,
    )
    await crud.update_threat_model_status(model_id, "completed")
    return model_id


def _fake_embed(text: str) -> list[float]:
    # crc32, not hash(): str hashing is salted per process, so hash() put two
    # different threats in the same bucket in about 1 run in 16.
    vec = [0.0] * 16
    vec[zlib.crc32(text.encode()) % 16] = 1.0
    return vec


async def _add_threat(model_id: str, name: str) -> None:
    await crud.create_threat(
        model_id=model_id,
        name=name,
        description=f"{name}: an attacker does something specific to {name}",
        target="API",
        impact="High",
        likelihood="Medium",
        mitigations=["one", "two"],
        stride_category="Tampering",
    )


@pytest.mark.asyncio
async def test_list_versions_is_metadata_only_newest_first(client, model_id):
    await _add_threat(model_id, "SQLi")
    await versions.create_version(model_id, "run")
    await versions.create_version(model_id, "extract")

    resp = await client.get(f"/api/models/{model_id}/versions")

    assert resp.status_code == 200
    rows = resp.json()
    assert [(r["number"], r["kind"], r["threat_count"]) for r in rows] == [
        (2, "extract", 1),
        (1, "run", 1),
    ]
    assert all("snapshot" not in r for r in rows)
    # Only the snapshot's small carried_review comes along (None: nothing carried).
    assert [r["carried_review"] for r in rows] == [None, None]


@pytest.mark.asyncio
async def test_get_version_returns_the_snapshot(client, model_id):
    await _add_threat(model_id, "SQLi")
    await versions.create_version(model_id, "run")
    await crud.clear_model_threats(model_id)  # the live model moves on

    resp = await client.get(f"/api/models/{model_id}/versions/1")

    assert resp.status_code == 200
    body = resp.json()
    assert body["number"] == 1
    assert [t["name"] for t in body["snapshot"]["threats"]] == ["SQLi"]
    assert body["snapshot"]["run_config"]["provider"] == "ollama"


@pytest.mark.asyncio
async def test_missing_version_or_model_is_404(client, model_id):
    assert (await client.get(f"/api/models/{model_id}/versions/7")).status_code == 404
    assert (await client.get("/api/models/nope/versions")).status_code == 404
    assert (await client.get("/api/models/nope/versions/1")).status_code == 404


@pytest.mark.asyncio
async def test_version_diff_against_current(client, model_id):
    await _add_threat(model_id, "SQLi")
    await versions.create_version(model_id, "run")
    await _add_threat(model_id, "SSRF")

    with patch("backend.db.crud_diff.embed_text", side_effect=_fake_embed):
        resp = await client.get(f"/api/models/{model_id}/diff?base_version=1")

    assert resp.status_code == 200
    body = resp.json()
    assert (body["base_version"], body["head_version"]) == (1, "current")
    assert (body["summary"]["added"], body["summary"]["unchanged"]) == (1, 1)
    assert set(body["context"]) == {"assets", "flows", "trust_boundaries"}


@pytest.mark.asyncio
async def test_version_diff_between_two_versions(client, model_id):
    await _add_threat(model_id, "SQLi")
    await versions.create_version(model_id, "run")
    await crud.clear_model_threats(model_id)
    await _add_threat(model_id, "SSRF")
    await versions.create_version(model_id, "run")

    with patch("backend.db.crud_diff.embed_text", side_effect=_fake_embed):
        resp = await client.get(f"/api/models/{model_id}/diff?base_version=1&head_version=2")

    assert resp.status_code == 200
    summary = resp.json()["summary"]
    assert (summary["added"], summary["removed"]) == (1, 1)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("query", "status"),
    [
        ("", 400),  # neither base_id nor base_version
        ("base_id=x&base_version=1", 400),  # both
        ("base_version=1&head_version=latest", 422),
        ("base_version=1&head_version=0", 422),
        ("base_version=9", 404),
        ("base_version=1&head_version=9", 404),
    ],
)
async def test_version_diff_rejects_bad_parameters(client, model_id, query, status):
    await versions.create_version(model_id, "run")

    resp = await client.get(f"/api/models/{model_id}/diff?{query}")

    assert resp.status_code == status, resp.text


@pytest.mark.asyncio
async def test_version_diff_against_current_mid_run_is_409(client, model_id):
    await versions.create_version(model_id, "run")
    await crud.update_threat_model_status(model_id, "in_progress")

    resp = await client.get(f"/api/models/{model_id}/diff?base_version=1")

    assert resp.status_code == 409


@pytest.mark.asyncio
async def test_a_run_through_the_api_records_who_ran_it_and_the_run(client, model_id):
    async def runner(*args, **kwargs):
        yield PipelineEvent(
            step=PipelineStep.COMPLETE,
            status="completed",
            message="done",
            data={"threats": make_stride_threats(), "iterations_completed": 1},
        )

    with (
        patch("backend.routes.models.build_provider_from_record", return_value=MagicMock()),
        patch("backend.routes.models.build_fast_provider", return_value=None),
        patch("backend.routes.models.run_pipeline_for_model", runner),
    ):
        async with client.stream("POST", f"/api/models/{model_id}/run", data={}) as resp:
            assert resp.status_code == 200
            async for _ in resp.aiter_text():
                pass
        run = live_runs.get_run(model_id)
        if run is not None and run.task is not None:
            await asyncio.wait_for(run.task, timeout=5)

    rows = await versions.list_versions(model_id)
    assert [(r["number"], r["kind"]) for r in rows] == [(1, "run")]
    assert rows[0]["created_by"]  # the anonymous admin's id
    latest = await crud_live_runs.get_latest_run("model", model_id)
    assert rows[0]["run_id"] == latest["id"]
    snap = (await versions.get_version(model_id, 1))["snapshot"]
    assert snap.run_config.iterations_completed == 1
    assert snap.run_config.temperature is not None
