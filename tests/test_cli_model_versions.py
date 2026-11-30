"""`paranoid models versions` and `paranoid models diff` (Phase 2 A4)."""

import json
import zlib
from unittest.mock import patch

import pytest
from click.testing import CliRunner

from backend.db import crud, versions
from cli.commands.model_versions import _diff_versions_async, _list_versions_async
from cli.commands.models import models
from cli.errors import CLIError


def _fake_embed(text: str) -> list[float]:
    # crc32, not hash(): str hashing is salted per process, so hash() put two
    # different threats in the same bucket in about 1 run in 16.
    vec = [0.0] * 16
    vec[zlib.crc32(text.encode()) % 16] = 1.0
    return vec


async def _model_with_two_versions() -> str:
    model_id = await crud.create_threat_model(
        title="CLI versions",
        description="An API in front of a Postgres database.",
        provider="ollama",
        model="llama3.1:8b",
    )
    for name in ("SQLi", "SSRF"):
        await crud.clear_model_threats(model_id)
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
        await crud.create_asset(model_id, "datastore", f"Store for {name}", "d")
        await versions.create_version(model_id, "run")
    return model_id


def test_the_commands_are_on_the_models_group():
    result = CliRunner().invoke(models, ["--help"])
    assert result.exit_code == 0
    assert "versions" in result.output
    assert "diff" in result.output


@pytest.mark.asyncio
async def test_versions_lists_newest_first(test_db, capsys):
    model_id = await _model_with_two_versions()

    await _list_versions_async(model_id[:8], as_json=True)

    rows = json.loads(capsys.readouterr().out)
    assert [r["number"] for r in rows] == [2, 1]


@pytest.mark.asyncio
async def test_diff_between_versions_prints_changes(test_db, capsys):
    model_id = await _model_with_two_versions()

    with patch("backend.db.crud_diff.embed_text", side_effect=_fake_embed):
        await _diff_versions_async(model_id, 1, 2, 0.75, as_json=False)

    out = capsys.readouterr().out
    assert "v1 → v2" in out
    assert "+ SSRF" in out
    assert "- SQLi" in out
    assert "+ Store for SSRF" in out


@pytest.mark.asyncio
async def test_diff_json_against_current(test_db, capsys):
    model_id = await _model_with_two_versions()

    with patch("backend.db.crud_diff.embed_text", side_effect=_fake_embed):
        await _diff_versions_async(model_id, 2, None, 0.75, as_json=True)

    body = json.loads(capsys.readouterr().out)
    assert body["head_version"] == "current"
    assert body["summary"]["unchanged"] == 1


@pytest.mark.asyncio
async def test_diff_of_a_missing_version_is_an_error(test_db):
    model_id = await _model_with_two_versions()

    with pytest.raises(CLIError, match="no version 5"):
        await _diff_versions_async(model_id, 5, None, 0.75, as_json=False)
