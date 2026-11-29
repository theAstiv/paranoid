"""Tests for backend/code/context_link.py (context-link ``extract``, schema_version 2).

A fake binary (tests/fixtures/context_link/fake_context_link.py, wrapped in a
small executable script) prints the upstream golden JSON from context-link
v1.5.0's testdata/golden/extract_threat_model.json, or fails on request.
"""

import json
import logging
import os
from pathlib import Path

import pytest

from backend.code import context_link
from backend.code.context_link import (
    CodeContextUnavailable,
    ContextLinkNotFoundError,
    code_index_db_for,
    extract_code_context,
    resolve_context_link_binary,
)
from backend.config import settings
from tests.fixtures.context_link import GOLDEN as _GOLDEN
from tests.fixtures.context_link import FakeContextLink


@pytest.fixture
def fake(tmp_path) -> FakeContextLink:
    return FakeContextLink(tmp_path)


@pytest.fixture
def repo(tmp_path) -> Path:
    path = tmp_path / "my-repo"
    (path / "app").mkdir(parents=True)
    (path / "app" / "main.py").write_text("def login(): ...\n")
    return path


async def _extract(fake: FakeContextLink, repo: Path, tmp_path: Path, **kwargs):
    kwargs.setdefault("db_path", tmp_path / "index" / "repo.db")
    kwargs.setdefault("query", "A FastAPI service with JWT login")
    return await extract_code_context(repo, binary=str(fake.binary), **kwargs)


# ---------------------------------------------------------------------------
# Parsing the golden output
# ---------------------------------------------------------------------------


async def test_parses_the_golden_extract_output(fake, repo, tmp_path):
    context = await _extract(fake, repo, tmp_path)

    assert context.repository == "extract"  # the JSON's repository, no override
    assert [f.path for f in context.files] == ["app/main.py", "app/auth.py", "web/server.js"]
    main = context.files[0]
    assert main.tier == "code"
    assert main.content.startswith("def login(body: dict):")
    assert [(s.name, s.kind, s.start_line, s.end_line) for s in main.symbols] == [
        ("login", "function", 9, 11),
        ("get_user", "function", 15, 17),
        ("list_routes", "function", 21, 22),
    ]
    dep = main.symbols[0].dependencies[0]
    assert (dep.name, dep.file, dep.start_line, dep.end_line) == (
        "hash_password",
        "app/auth.py",
        4,
        6,
    )
    assert main.symbols[1].dependencies == []

    assert len(context.routes) == 5
    login = context.routes[0]
    assert (login.method, login.path, login.handler, login.file, login.line, login.framework) == (
        "POST",
        "/api/login",
        "login",
        "app/main.py",
        8,
        "fastapi",
    )
    refund = context.routes[4]
    assert refund.path == "/orders/:id/refund"
    assert refund.handler is None  # inline handler: the JSON has no handler key


async def test_passes_the_documented_flags(fake, repo, tmp_path):
    db = tmp_path / "index" / "repo.db"

    await _extract(fake, repo, tmp_path, db_path=db, max_bytes=12_345)

    argv = fake.record["argv"]
    assert argv[0] == "extract"
    assert argv[argv.index("--project-root") + 1] == str(repo.resolve())
    assert argv[argv.index("--db-path") + 1] == str(db.resolve())
    assert argv[argv.index("--profile") + 1] == "threat-model"
    assert argv[argv.index("--budget-bytes") + 1] == "12345"
    assert "--query=A FastAPI service with JWT login" in argv
    assert "--no-index" not in argv  # extract's incremental index keeps the DB current


async def test_query_is_one_line_capped_and_cannot_become_a_flag(fake, repo, tmp_path):
    await _extract(fake, repo, tmp_path, query="--help me\n\n  " + "x" * 5000)

    queries = [a for a in fake.record["argv"] if a.startswith("--query")]
    assert len(queries) == 1
    value = queries[0].removeprefix("--query=")
    assert value.startswith("--help me x")
    assert len(value) == 2000


async def test_an_empty_query_relies_on_the_profile(fake, repo, tmp_path):
    await _extract(fake, repo, tmp_path, query="   ")

    argv = fake.record["argv"]
    assert not any(a.startswith("--query") for a in argv)
    assert "threat-model" in argv


async def test_repository_name_can_be_given(fake, repo, tmp_path):
    context = await _extract(fake, repo, tmp_path, repository="MyRepo")

    assert context.repository == "MyRepo"


async def test_byte_cap_holds_even_if_context_link_overshoots(fake, repo, tmp_path):
    golden = json.loads(_GOLDEN.read_text(encoding="utf-8"))
    sizes = [len(f["content"].encode("utf-8")) for f in golden["files"]]
    cap = sizes[0] + sizes[2]  # room for the first and third file, not the second

    context = await _extract(fake, repo, tmp_path, max_bytes=cap)

    assert [f.path for f in context.files] == ["app/main.py", "web/server.js"]
    assert sum(len(f.content.encode("utf-8")) for f in context.files) <= cap
    assert len(context.routes) == 5  # routes don't count against the budget


async def test_null_lists_from_go_are_empty(fake, repo, tmp_path):
    fake.configure(
        stdout=json.dumps(
            {
                "schema_version": 2,
                "repository": "r",
                "index": {"parse_failures": None},
                "entry_points": None,
                "files": [{"path": "a.py", "tier": "code", "symbols": None, "content": "x = 1"}],
                "warnings": None,
            }
        )
    )

    context = await _extract(fake, repo, tmp_path)

    assert context.routes == []
    assert context.files[0].symbols == []


# ---------------------------------------------------------------------------
# Where it runs: no repo writes, no secrets, not in the repo
# ---------------------------------------------------------------------------


async def test_writes_nothing_into_the_repository(fake, repo, tmp_path):
    db = tmp_path / "index" / "repo.db"

    await _extract(fake, repo, tmp_path, db_path=db)

    assert db.exists()
    assert not (repo / ".context-link.db").exists()


async def test_runs_outside_the_repo_with_a_minimal_environment(fake, repo, tmp_path, monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-secret")
    monkeypatch.setenv("JWT_SECRET", "jwt-secret")
    db = tmp_path / "index" / "repo.db"

    await _extract(fake, repo, tmp_path, db_path=db)

    record = fake.record
    # A cloned repo's .context-link.yaml (read from the working directory) is never loaded.
    assert Path(record["cwd"]).resolve() == db.parent.resolve()
    keys = {k.upper() for k in record["env_keys"]}
    assert "ANTHROPIC_API_KEY" not in keys
    assert "JWT_SECRET" not in keys


# ---------------------------------------------------------------------------
# Failure modes: each raises CodeContextUnavailable with a clear message
# ---------------------------------------------------------------------------


async def test_missing_binary(repo, tmp_path, monkeypatch):
    monkeypatch.setattr(context_link, "resolve_context_link_binary", lambda: None)

    with pytest.raises(ContextLinkNotFoundError, match="CONTEXT_LINK_BINARY"):
        await extract_code_context(repo, db_path=tmp_path / "x.db", query="q")


async def test_a_binary_that_cannot_start(repo, tmp_path):
    with pytest.raises(CodeContextUnavailable, match="could not start context-link"):
        await extract_code_context(
            repo, db_path=tmp_path / "x.db", query="q", binary=str(tmp_path / "nope" / "cl")
        )


async def test_a_code_path_that_is_not_a_directory(fake, tmp_path):
    with pytest.raises(CodeContextUnavailable, match="not a directory"):
        await _extract(fake, tmp_path / "missing", tmp_path)


async def test_timeout(fake, repo, tmp_path):
    fake.configure(sleep=3, stdout_file=str(_GOLDEN))

    with pytest.raises(CodeContextUnavailable, match=r"timed out after 0\.5s"):
        await _extract(fake, repo, tmp_path, timeout_seconds=0.5)


async def test_exit_2_is_an_unusable_index(fake, repo, tmp_path):
    fake.configure(
        exit_code=2,
        stderr='{"level":"INFO","msg":"embeddings: built-in Model2Vec"}\n'
        'Error: no indexed symbols for "my-repo" in x.db\n',
    )

    with pytest.raises(CodeContextUnavailable) as excinfo:
        await _extract(fake, repo, tmp_path)

    message = str(excinfo.value)
    assert "no usable index (exit 2)" in message
    assert 'Error: no indexed symbols for "my-repo"' in message
    assert "Model2Vec" not in message  # the log noise is dropped


async def test_other_non_zero_exit(fake, repo, tmp_path):
    fake.configure(exit_code=1, stderr="Error: at least one --query or a --profile is required\n")

    with pytest.raises(CodeContextUnavailable, match=r"failed \(exit 1\): Error: at least one"):
        await _extract(fake, repo, tmp_path)


@pytest.mark.parametrize("version", [1, 3, None])
async def test_wrong_schema_version(fake, repo, tmp_path, caplog, version):
    golden = json.loads(_GOLDEN.read_text(encoding="utf-8"))
    golden["schema_version"] = version
    fake.configure(stdout=json.dumps(golden))

    with (
        caplog.at_level(logging.WARNING, logger="backend.code.context_link"),
        pytest.raises(CodeContextUnavailable, match="schema_version"),
    ):
        await _extract(fake, repo, tmp_path)

    assert any("schema_version" in r.getMessage() for r in caplog.records)


async def test_invalid_json(fake, repo, tmp_path):
    fake.configure(stdout="Indexing complete:\n  Files: 3\n")

    with pytest.raises(CodeContextUnavailable, match="invalid JSON"):
        await _extract(fake, repo, tmp_path)


async def test_json_of_the_wrong_shape(fake, repo, tmp_path):
    fake.configure(stdout=json.dumps({"schema_version": 2, "files": [{"content": "no path"}]}))

    with pytest.raises(CodeContextUnavailable, match="unexpected context-link output"):
        await _extract(fake, repo, tmp_path)


# ---------------------------------------------------------------------------
# Helpers: index DB location, binary resolution
# ---------------------------------------------------------------------------


def test_code_index_db_is_outside_the_repo_and_stable(tmp_path):
    cache = tmp_path / "data" / "deps_cache"
    repo_a = tmp_path / "a"
    repo_b = tmp_path / "b"

    db_a = code_index_db_for(repo_a, cache)

    assert db_a.parent == (tmp_path / "data" / "code_index").resolve()
    assert db_a.suffix == ".db"
    assert db_a == code_index_db_for(tmp_path / "x" / ".." / "a", cache)
    assert db_a != code_index_db_for(repo_b, cache)


def test_resolve_prefers_an_explicit_binary(tmp_path):
    binary = tmp_path / "context-link"
    binary.write_text("")

    assert resolve_context_link_binary(str(binary)) == str(binary)


def test_resolve_falls_back_when_the_explicit_binary_is_missing(tmp_path, monkeypatch, caplog):
    monkeypatch.setattr(context_link, "_REPO_ROOT", tmp_path)
    monkeypatch.setattr(context_link.shutil, "which", lambda name: "/usr/bin/context-link")

    with caplog.at_level(logging.WARNING, logger="backend.code.context_link"):
        found = resolve_context_link_binary(str(tmp_path / "gone"))

    assert found == "/usr/bin/context-link"
    assert any("not found" in r.getMessage() for r in caplog.records)


def test_resolve_uses_the_install_bin_dir_not_the_working_directory(tmp_path, monkeypatch):
    install = tmp_path / "install"
    (install / "bin").mkdir(parents=True)
    (install / "bin" / "context-link").write_text("")
    untrusted = tmp_path / "checkout"
    (untrusted / "bin").mkdir(parents=True)
    (untrusted / "bin" / "context-link").write_text("")
    monkeypatch.setattr(context_link, "_REPO_ROOT", install)
    monkeypatch.chdir(untrusted)

    assert resolve_context_link_binary("") == str(install / "bin" / "context-link")


def test_resolve_reads_context_link_binary_setting(tmp_path, monkeypatch):
    binary = tmp_path / "cl"
    binary.write_text("")
    monkeypatch.setattr(settings, "context_link_binary", str(binary))

    assert resolve_context_link_binary() == str(binary)


def test_resolve_returns_none_when_nothing_is_found(tmp_path, monkeypatch):
    monkeypatch.setattr(context_link, "_REPO_ROOT", tmp_path)
    monkeypatch.setattr(context_link.shutil, "which", lambda name: None)

    assert resolve_context_link_binary("") is None


@pytest.mark.skipif(not os.environ.get("CONTEXT_LINK_BINARY"), reason="needs a real binary")
async def test_real_binary_on_a_tiny_repo(tmp_path):
    """Optional: CONTEXT_LINK_BINARY=<context-link 1.5.x> pytest tests/test_code_context_link.py"""
    repo = tmp_path / "svc"
    repo.mkdir()
    (repo / "main.py").write_text(
        "from fastapi import FastAPI\napp = FastAPI()\n\n"
        '@app.post("/login")\ndef login(body: dict):\n    return check(body)\n\n'
        "def check(body):\n    return body\n"
    )

    context = await extract_code_context(repo, db_path=tmp_path / "idx" / "svc.db", query="login")

    assert not (repo / ".context-link.db").exists()
    assert any(r.path == "/login" and r.method == "POST" for r in context.routes)
    assert any(f.path == "main.py" for f in context.files)
