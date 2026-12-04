"""Results' Re-run of a model made with a code source still runs with the code.

Re-run sends no ``code_source_id``. The run route used to build a code
context only from the request, so a Re-run summarized and threat-modeled
without the code, saved ``code_summary: null`` in its version, and could never
reuse the summaries (A7), whose cache key covers the code context. It now uses
the source the stored context was extracted from (``threat_models.code_source_id``),
without counting it as new input: the stored context is still reused.
"""

import asyncio
import json
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from backend.db import context_inputs, crud, crud_auth, crud_projects, versions
from backend.pipeline import live_runs
from backend.pipeline.runner import PipelineStep
from backend.routes import models as models_routes
from tests.fixtures.pipeline import make_code_context
from tests.mock_provider import MockProvider


DESCRIPTION = "A document sharing app with an API in front of Postgres."


@pytest.fixture
async def model_id(test_db):
    return await crud.create_threat_model(
        title="Code re-run",
        description=DESCRIPTION,
        provider="ollama",
        model="llama3.1:8b",
        framework="STRIDE",
        iteration_count=1,
    )


@pytest.fixture
async def source_id(model_id):
    record = await crud.get_threat_model(model_id)
    source_id = await crud.create_code_source(
        name="docs-app",
        git_url="https://github.com/example/docs-app",
        ref=None,
        pat=None,
        project_id=record.get("project_id"),
    )
    await crud.update_code_source_status(source_id, status="ready", resolved_sha="a" * 40)
    return source_id


@pytest.fixture(autouse=True)
async def _no_leftover_runs(test_db):
    yield
    await live_runs.cancel_all_runs()


async def _drain(resp) -> list[dict]:
    return [json.loads(c.split("data: ", 1)[1].strip()) async for c in resp.body_iterator]


async def _run(model_id: str, code_source_id: str = "") -> tuple[list[dict], AsyncMock]:
    """One run through the route with the real runner on a mock provider."""
    extract = AsyncMock(side_effect=lambda *a, **k: make_code_context())
    with (
        patch("backend.routes.models.build_provider_from_record", return_value=MockProvider()),
        patch("backend.routes.models.build_fast_provider", return_value=None),
        patch("backend.routes.models.extract_code_context", extract),
        patch("backend.routes.models.clone_dir_for", MagicMock()),
        patch("backend.routes.models.index_db_for", MagicMock()),
    ):
        resp = await models_routes.run_pipeline(
            model_id,
            assumptions="[]",
            has_ai_components="false",
            diagram=None,
            diagrams=None,
            diagram_names=None,
            code_source_id=code_source_id,
            dependency_manifest=None,
            dependency_lockfile=None,
            deps_source_mode="npm",
            use_code_source_manifest=False,
            _rate=None,
            _authz=None,
        )
        events = await asyncio.wait_for(_drain(resp), timeout=60)
    complete = [e for e in events if e["step"] == PipelineStep.COMPLETE.value]
    assert complete, events[-3:]
    assert complete[-1]["status"] == "completed", events[-3:]
    return events, extract


def _statuses(events: list[dict], step: PipelineStep) -> list[str]:
    return [e["status"] for e in events if e["step"] == step.value]


async def _latest_snapshot_code_summary(model_id: str):
    latest = await versions.latest_reusable_outputs(model_id)
    assert latest is not None
    row = await versions.get_version(model_id, latest.from_version)
    return latest.from_version, row["snapshot"].code_summary


@pytest.mark.asyncio
async def test_rerun_uses_the_models_code_source(model_id, source_id):
    await _run(model_id, code_source_id=source_id)
    assert (await crud.get_threat_model(model_id))["code_source_id"] == source_id

    events, extract = await _run(model_id)  # Results' Re-run: no source sent

    extract.assert_awaited_once()
    # Still a Re-run: the stored context is reused, not extracted again.
    assert any(
        e["step"] == PipelineStep.EXTRACT_ASSETS.value and (e.get("data") or {}).get("seeded")
        for e in events
    )
    number, code_summary = await _latest_snapshot_code_summary(model_id)
    assert number == 2
    assert code_summary is not None


@pytest.mark.asyncio
async def test_unchanged_reruns_reuse_both_summaries(model_id, source_id):
    await _run(model_id, code_source_id=source_id)

    for expected_from in (1, 2):
        events, _ = await _run(model_id)

        assert "reused" in _statuses(events, PipelineStep.SUMMARIZE)
        assert "reused" in _statuses(events, PipelineStep.SUMMARIZE_CODE)
        reused = next(
            e
            for e in events
            if e["step"] == PipelineStep.SUMMARIZE_CODE.value and e["status"] == "reused"
        )
        assert reused["data"]["from_version"] == expected_from
    _, code_summary = await _latest_snapshot_code_summary(model_id)
    assert code_summary is not None


@pytest.mark.asyncio
async def test_rerun_without_a_stored_source_runs_without_code(model_id):
    events, extract = await _run(model_id)
    events, extract = await _run(model_id)

    extract.assert_not_awaited()
    assert _statuses(events, PipelineStep.SUMMARIZE_CODE) == []


@pytest.mark.asyncio
async def test_rerun_with_an_unindexed_stored_source_warns_and_goes_on(model_id, source_id):
    await _run(model_id, code_source_id=source_id)
    await crud.update_code_source_status(source_id, status="indexing")

    events, extract = await _run(model_id)

    extract.assert_not_awaited()
    warnings = [
        e
        for e in events
        if (e.get("data") or {}).get("warning") == "stored_code_source_unavailable"
    ]
    assert len(warnings) == 1
    assert "not indexed right now" in warnings[0]["message"]


@pytest.mark.asyncio
async def test_rerun_with_a_source_moved_to_another_project_runs_without_it(model_id, source_id):
    await _run(model_id, code_source_id=source_id)
    owner = await crud_auth.create_user("owner", "owner@example.test", "x")
    other = await crud_projects.create_project("Elsewhere", owner["id"])
    await crud.update_code_source_project(source_id, other["id"])

    events, extract = await _run(model_id)

    extract.assert_not_awaited()
    assert any(
        (e.get("data") or {}).get("warning") == "stored_code_source_unavailable" for e in events
    )


@pytest.mark.asyncio
async def test_a_reindexed_source_is_stale_and_recomputes(model_id, source_id):
    """The stale-context check still sees the stored source's new commit."""
    await _run(model_id, code_source_id=source_id)
    await crud.update_code_source_status(source_id, status="ready", resolved_sha="b" * 40)
    record = await crud.get_threat_model(model_id)
    assert await context_inputs.is_context_stale(record) is True

    events, extract = await _run(model_id)

    extract.assert_awaited_once()
    assert any((e.get("data") or {}).get("warning") == "stale_context" for e in events)
