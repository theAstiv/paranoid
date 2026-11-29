"""Tests for CLI --code flag integration.

Verifies that the --code flag is properly wired and triggers code extraction.
"""

import pytest
from click.testing import CliRunner

from backend.config import settings
from cli.commands.run import _extract_code_context, run
from tests.fixtures.context_link import FakeContextLink


@pytest.fixture
def runner():
    """Click test runner."""
    return CliRunner()


@pytest.fixture
def sample_input_file(tmp_path):
    """Create a sample input file for tests."""
    input_file = tmp_path / "system.md"
    input_file.write_text("A document sharing web application for threat modeling")
    return input_file


def test_run_with_code_flag_rejects_nonexistent_path(runner, sample_input_file):
    """Test that --code flag rejects nonexistent paths."""
    result = runner.invoke(
        run,
        [str(sample_input_file), "--code", "/definitely/nonexistent/path"],
    )
    # Should fail with path validation error from Click
    assert result.exit_code != 0
    assert "does not exist" in result.output.lower() or "error" in result.output.lower()


def test_run_with_code_flag_rejects_file_path(runner, sample_input_file):
    """Test that --code flag rejects file paths (must be directory)."""
    # Use the input_file itself as the --code argument (it's a file, not a directory)
    result = runner.invoke(
        run,
        [str(sample_input_file), "--code", str(sample_input_file)],
    )
    # Should fail because --code must be a directory
    assert result.exit_code != 0


@pytest.fixture
def code_repo(tmp_path):
    repo = tmp_path / "their-repo"
    repo.mkdir()
    (repo / "main.py").write_text("def login(): ...\n")
    return repo


def _cli_settings(tmp_path, binary: str):
    return settings.model_copy(
        update={
            "context_link_binary": binary,
            "deps_cache_dir": str(tmp_path / "data" / "deps_cache"),
        }
    )


async def test_code_index_goes_under_data_not_into_the_repo(tmp_path, code_repo):
    """BB-121: context-link's default index is <project root>/.context-link.db."""
    fake = FakeContextLink(tmp_path)

    context = await _extract_code_context(
        code_path=code_repo,
        description="A login service",
        settings=_cli_settings(tmp_path, str(fake.binary)),
        quiet=True,
    )

    assert context is not None
    assert context.repository == "their-repo"
    assert len(context.routes) == 5
    assert not (code_repo / ".context-link.db").exists()
    argv = fake.record["argv"]
    db = argv[argv.index("--db-path") + 1]
    assert db.startswith(str((tmp_path / "data" / "code_index").resolve()))


async def test_code_extraction_failure_continues_without_code_context(tmp_path, code_repo):
    fake = FakeContextLink(tmp_path)
    fake.configure(exit_code=2, stderr="Error: no indexed symbols\n")

    context = await _extract_code_context(
        code_path=code_repo,
        description="A login service",
        settings=_cli_settings(tmp_path, str(fake.binary)),
        quiet=False,
    )

    assert context is None


async def test_missing_context_link_continues_without_code_context(
    tmp_path, code_repo, monkeypatch, capsys
):
    monkeypatch.setattr(
        "backend.code.context_link.resolve_context_link_binary", lambda explicit=None: None
    )

    context = await _extract_code_context(
        code_path=code_repo,
        description="A login service",
        settings=_cli_settings(tmp_path, ""),
        quiet=False,
    )

    assert context is None
    assert "CONTEXT_LINK_BINARY" in capsys.readouterr().out
