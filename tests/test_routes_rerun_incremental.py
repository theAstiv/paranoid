"""Re-run reuses the latest version's summaries and warns on a stale context (Phase 2 A7, D7).

- The run route passes the latest version's summary, code summary and their
  cache keys to the runner, and saves the new ones in the run's version.
- A run that extracts the context, and a Re-extract, record what it was
  extracted from; a Re-run that reuses the context warns in its stream when
  the description, assumptions, diagrams or code have changed since, and
  GET /models/{id} says so for Results' Re-run dialog.
"""

import asyncio
import json
from unittest.mock import MagicMock, patch

import pytest

from backend.db import context_inputs, crud, versions
from backend.models.state import DataFlow, FlowsList
from backend.pipeline import live_runs
from backend.pipeline.runner import PipelineEvent, PipelineStep
from backend.routes import models as models_routes
from tests.fixtures.pipeline import make_assets, make_code_summary, make_stride_threats


DESCRIPTION = "An API in front of a Postgres database."
ASSUMPTIONS = ["TLS everywhere"]


@pytest.fixture
async def model_id(test_db):
    model_id = await crud.create_threat_model(
        title="Incremental",
        description=DESCRIPTION,
        provider="ollama",
        model="llama3.1:8b",
        framework="STRIDE",
        iteration_count=1,
    )
    await crud.update_threat_model(model_id, assumptions=json.dumps(ASSUMPTIONS))
    return model_id


@pytest.fixture(autouse=True)
async def _no_leftover_runs(test_db):
    yield
    await live_runs.cancel_all_runs()


def _runner(seen: dict, *, extracts: bool = False, complete_data: dict | None = None):
    async def runner(*args, **kwargs):
        seen.update(kwargs)
        if kwargs.get("seeded_flows") is not None:
            # As the real runner reports a Re-run's stored context.
            yield PipelineEvent(
                step=PipelineStep.EXTRACT_FLOWS,
                status="completed",
                message="seeded",
                data={"flows": kwargs["seeded_flows"], "seeded": True},
            )
        if extracts:
            yield PipelineEvent(
                step=PipelineStep.SUMMARIZE,
                status="completed",
                message="summary",
                data={"summary": "fresh"},
            )
            yield PipelineEvent(
                step=PipelineStep.EXTRACT_ASSETS,
                status="completed",
                message="assets",
                data={"assets": make_assets()},
            )
            yield PipelineEvent(
                step=PipelineStep.EXTRACT_FLOWS,
                status="completed",
                message="flows",
                data={
                    "flows": FlowsList(
                        data_flows=[
                            DataFlow(flow_description="q", source_entity="A", target_entity="B")
                        ],
                        trust_boundaries=[],
                        threat_sources=[],
                    )
                },
            )
        yield PipelineEvent(
            step=PipelineStep.COMPLETE,
            status="completed",
            message="done",
            data={"threats": make_stride_threats(), **(complete_data or {})},
        )

    return runner


async def _drain(resp) -> list[dict]:
    return [json.loads(c.split("data: ", 1)[1].strip()) async for c in resp.body_iterator]


async def _rerun(model_id: str, runner, assumptions: list[str] = ASSUMPTIONS) -> list[dict]:
    with (
        patch("backend.routes.models.build_provider_from_record", return_value=MagicMock()),
        patch("backend.routes.models.build_fast_provider", return_value=None),
        patch("backend.routes.models.run_pipeline_for_model", runner),
    ):
        resp = await models_routes.run_pipeline(
            model_id,
            assumptions=json.dumps(assumptions),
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
        return await asyncio.wait_for(_drain(resp), timeout=5)


async def _reextract(model_id: str, runner) -> list[dict]:
    with (
        patch("backend.routes.models.build_provider_from_record", return_value=MagicMock()),
        patch("backend.routes.models.build_fast_provider", return_value=None),
        patch("backend.routes.models.run_pipeline_for_model", runner),
    ):
        resp = await models_routes.extract_model_context(model_id, _rate=None, _authz=None)
        return await asyncio.wait_for(_drain(resp), timeout=5)


async def _store_context(model_id: str) -> None:
    await crud.create_asset(model_id, "Asset", "API", "")
    await crud.create_flow(model_id, "data", "queries", "API", "DB")


async def _get_model(model_id: str) -> dict:
    resp = await models_routes.get_model(model_id, _authz=None)
    return json.loads(resp.body)


def _stale_warnings(events: list[dict]) -> list[dict]:
    return [e for e in events if (e.get("data") or {}).get("warning") == "stale_context"]


@pytest.mark.asyncio
async def test_rerun_passes_the_latest_versions_reusable_outputs(model_id):
    await versions.create_version(
        model_id,
        "run",
        outputs=versions.RunOutputs(
            summary="An API and its database.",
            code_summary=make_code_summary().model_dump(mode="json"),
            cache_keys={"summarize": "k1", "summarize_code": "k2"},
        ),
    )
    seen: dict = {}

    await _rerun(model_id, _runner(seen))

    reusable = seen["reusable"]
    assert reusable.from_version == 1
    assert reusable.summary == "An API and its database."
    assert reusable.code_summary == make_code_summary()
    assert reusable.cache_keys == {"summarize": "k1", "summarize_code": "k2"}


@pytest.mark.asyncio
async def test_rerun_offers_nothing_when_the_latest_version_has_no_keys(model_id):
    await versions.create_version(
        model_id, "run", outputs=versions.RunOutputs(summary="old", cache_keys={"summarize": "k"})
    )
    await versions.create_version(model_id, "imported")
    seen: dict = {}

    await _rerun(model_id, _runner(seen))

    assert seen["reusable"] is None


@pytest.mark.asyncio
async def test_the_runs_version_saves_its_summary_and_keys(model_id):
    keys = {"summarize": "new-key"}

    await _rerun(model_id, _runner({}, complete_data={"summary": "Fresh.", "cache_keys": keys}))

    latest = await versions.latest_reusable_outputs(model_id)
    assert latest is not None
    assert latest.summary == "Fresh."
    assert latest.cache_keys == keys
    row = await versions.get_version(model_id, latest.from_version)
    assert row["snapshot"].summary == "Fresh."


@pytest.mark.asyncio
async def test_an_extracting_run_records_its_inputs(model_id):
    await _rerun(model_id, _runner({}, extracts=True))

    record = await crud.get_threat_model(model_id)
    expected = await context_inputs.compute_context_input_hash(
        model_id, DESCRIPTION, ASSUMPTIONS, None
    )
    assert record["context_input_hash"] == expected
    assert (await _get_model(model_id))["context_stale"] is False


@pytest.mark.asyncio
async def test_a_seeded_rerun_does_not_rerecord_the_inputs(model_id):
    await _store_context(model_id)
    await context_inputs.record_extraction_inputs(model_id, DESCRIPTION, ASSUMPTIONS, None)
    await crud.update_threat_model(model_id, description="Changed.")

    await _rerun(model_id, _runner({}))

    assert (await _get_model(model_id))["context_stale"] is True


@pytest.mark.asyncio
async def test_rerun_warns_when_the_description_changed_since_extraction(model_id):
    await _store_context(model_id)
    await context_inputs.record_extraction_inputs(model_id, DESCRIPTION, ASSUMPTIONS, None)
    await crud.update_threat_model(model_id, description=DESCRIPTION + " And a queue.")

    events = await _rerun(model_id, _runner({}))

    warnings = _stale_warnings(events)
    assert len(warnings) == 1
    assert warnings[0]["status"] == "warning"
    assert "changed since the context was extracted" in warnings[0]["message"]


@pytest.mark.asyncio
async def test_rerun_warns_when_sent_other_assumptions(model_id):
    await _store_context(model_id)
    await context_inputs.record_extraction_inputs(model_id, DESCRIPTION, ASSUMPTIONS, None)

    events = await _rerun(model_id, _runner({}), assumptions=["Something new"])

    assert len(_stale_warnings(events)) == 1


@pytest.mark.asyncio
async def test_rerun_with_unchanged_inputs_does_not_warn(model_id):
    await _store_context(model_id)
    await context_inputs.record_extraction_inputs(model_id, DESCRIPTION, ASSUMPTIONS, None)

    events = await _rerun(model_id, _runner({}))

    assert _stale_warnings(events) == []


@pytest.mark.asyncio
async def test_get_model_reports_a_stale_context(model_id):
    await context_inputs.record_extraction_inputs(model_id, DESCRIPTION, ASSUMPTIONS, None)
    assert (await _get_model(model_id))["context_stale"] is False

    await crud.upsert_named_mermaid_diagram(model_id, "generated", "graph TD; API-->DB")

    assert (await _get_model(model_id))["context_stale"] is True


@pytest.mark.asyncio
async def test_reextract_reads_the_stored_assumptions_and_clears_the_warning(model_id):
    await _store_context(model_id)
    await context_inputs.record_extraction_inputs(model_id, DESCRIPTION, ASSUMPTIONS, None)
    await crud.update_threat_model(model_id, description=DESCRIPTION + " And a queue.")
    assert (await _get_model(model_id))["context_stale"] is True
    seen: dict = {}

    await _reextract(
        model_id,
        _runner(
            seen,
            extracts=True,
            complete_data={"summary": "Fresh.", "cache_keys": {"summarize": "k"}},
        ),
    )

    assert seen["assumptions"] == ASSUMPTIONS
    assert seen.get("reusable") is None  # Re-extract regenerates; it never reuses
    assert (await _get_model(model_id))["context_stale"] is False
    extract_version = await versions.latest_reusable_outputs(model_id)
    assert extract_version is not None
    assert extract_version.summary == "Fresh."
