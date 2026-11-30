"""The extraction-input hash and the stale-context check (Phase 2 A7, D7)."""

import json

import pytest

from backend.db import context_inputs, crud


DESCRIPTION = "An API in front of a Postgres database."


@pytest.fixture
async def model_id(test_db):
    model_id = await crud.create_threat_model(
        title="Stale", description=DESCRIPTION, provider="ollama", model="llama3.1:8b"
    )
    await crud.update_threat_model(model_id, assumptions=json.dumps(["TLS everywhere"]))
    return model_id


async def _source(sha: str = "a" * 40) -> str:
    source_id = await crud.create_code_source(
        name="repo", git_url="https://github.com/example/repo.git", ref=None, pat=None
    )
    await crud.update_code_source_status(source_id, status="ready", resolved_sha=sha)
    return source_id


async def _record(model_id: str, source_id: str | None = None) -> None:
    await context_inputs.record_extraction_inputs(
        model_id, DESCRIPTION, ["TLS everywhere"], source_id
    )


async def _stale(model_id: str, assumptions: list[str] | None = None) -> bool:
    return await context_inputs.is_context_stale(await crud.get_threat_model(model_id), assumptions)


@pytest.mark.asyncio
async def test_unknown_extraction_inputs_never_warn(model_id):
    await crud.update_threat_model(model_id, description="Something else entirely.")

    assert await _stale(model_id) is False


@pytest.mark.asyncio
async def test_unchanged_inputs_are_not_stale(model_id):
    await crud.replace_model_diagrams(
        model_id,
        [{"name": "arch", "kind": "mermaid", "content": "graph TD; A-->B", "size_bytes": 15}],
    )
    await _record(model_id, await _source())

    assert await _stale(model_id) is False
    assert await _stale(model_id, ["TLS everywhere"]) is False


@pytest.mark.asyncio
async def test_changed_description_is_stale(model_id):
    await _record(model_id)

    await crud.update_threat_model(model_id, description=DESCRIPTION + " Plus a queue.")

    assert await _stale(model_id) is True


@pytest.mark.asyncio
async def test_changed_assumptions_are_stale(model_id):
    await _record(model_id)

    assert await _stale(model_id, ["TLS everywhere", "No public S3"]) is True


@pytest.mark.asyncio
async def test_changed_or_edited_diagram_is_stale(model_id):
    await _record(model_id)

    await crud.upsert_named_mermaid_diagram(model_id, "generated", "graph TD; API-->DB")

    assert await _stale(model_id) is True


@pytest.mark.asyncio
async def test_reindexed_code_is_stale(model_id):
    source_id = await _source("a" * 40)
    await _record(model_id, source_id)

    await crud.update_code_source_status(source_id, status="ready", resolved_sha="b" * 40)

    assert await _stale(model_id) is True


@pytest.mark.asyncio
async def test_deleted_code_source_is_stale(model_id):
    source_id = await _source()
    await _record(model_id, source_id)

    await crud.delete_code_source(source_id)

    record = await crud.get_threat_model(model_id)
    assert record["code_source_id"] is None
    assert await context_inputs.is_context_stale(record) is True


@pytest.mark.asyncio
async def test_record_remembers_the_code_source(model_id):
    source_id = await _source()

    await _record(model_id, source_id)

    record = await crud.get_threat_model(model_id)
    assert record["code_source_id"] == source_id
    assert record["context_input_hash"]
