"""Unit tests for backend.sources.manager (Task 5)."""

import asyncio
import json
import os
import shutil
import subprocess

import pytest

from backend.config import settings
from backend.db import crud_live_runs
from backend.db.connection import db
from backend.db.crud import get_code_source, update_code_source_status
from backend.pipeline import live_runs
from backend.security import source_key
from backend.sources import manager as mgr


# ---------------------------------------------------------------------------
# Isolation fixture
# ---------------------------------------------------------------------------


@pytest.fixture(autouse=True)
def _isolate(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "db_path", str(tmp_path / "paranoid.db"))
    monkeypatch.setattr(settings, "config_secret", "")
    monkeypatch.setattr(settings, "additional_git_hosts", "")
    monkeypatch.delenv("CONFIG_SECRET", raising=False)
    monkeypatch.delenv("ADDITIONAL_GIT_HOSTS", raising=False)
    source_key._reset_cache_for_tests()
    # Reset per-source module state between tests
    _clear_manager_state()
    yield
    source_key._reset_cache_for_tests()
    _clear_manager_state()


def _clear_manager_state() -> None:
    mgr._locks.clear()
    mgr._cancel_events.clear()
    mgr._active_tasks.clear()
    mgr._queues.clear()


# ---------------------------------------------------------------------------
# URL validation tests (sync)
# ---------------------------------------------------------------------------


def test_validate_git_url_allows_github():
    mgr.validate_git_url("https://github.com/owner/repo.git")  # should not raise


def test_validate_git_url_allows_gitlab():
    mgr.validate_git_url("https://gitlab.com/owner/repo.git")


def test_validate_git_url_allows_bitbucket():
    mgr.validate_git_url("https://bitbucket.org/owner/repo.git")


def test_validate_git_url_rejects_ssh():
    with pytest.raises(mgr.HostNotAllowedError, match=r"https://"):
        mgr.validate_git_url("git@github.com:owner/repo.git")


def test_validate_git_url_rejects_file():
    with pytest.raises(mgr.HostNotAllowedError):
        mgr.validate_git_url("file:///etc/passwd")


def test_validate_git_url_rejects_non_allowlisted():
    with pytest.raises(mgr.HostNotAllowedError, match=r"evil\.com"):
        mgr.validate_git_url("https://evil.com/owner/repo.git")


def test_validate_git_url_allows_additional_hosts(monkeypatch):
    monkeypatch.setattr(settings, "additional_git_hosts", "git.company.com")
    mgr.validate_git_url("https://git.company.com/org/repo.git")


def test_additional_hosts_rejects_subdomain_spoofing(monkeypatch):
    monkeypatch.setattr(settings, "additional_git_hosts", "git.company.com")
    with pytest.raises(mgr.HostNotAllowedError):
        mgr.validate_git_url("https://evil-git.company.com/repo.git")
    with pytest.raises(mgr.HostNotAllowedError):
        mgr.validate_git_url("https://git.company.com.attacker.io/repo.git")


def test_validate_git_url_rejects_userinfo_spoofing():
    """https://github.com@evil.com/x.git sets hostname=evil.com, not github.com."""
    with pytest.raises(mgr.HostNotAllowedError):
        mgr.validate_git_url("https://github.com@evil.com/owner/repo.git")


@pytest.mark.parametrize(
    "url",
    [
        "https://user:s3cret@github.com/owner/repo.git",
        "https://ghp_s3cret@github.com/owner/repo.git",
        "https://:s3cret@github.com/owner/repo.git",
        "https://user:@github.com/owner/repo.git",
    ],
)
def test_validate_git_url_rejects_embedded_credentials(url):
    with pytest.raises(mgr.HostNotAllowedError, match="PAT") as exc_info:
        mgr.validate_git_url(url)
    assert "s3cret" not in str(exc_info.value)


# ---------------------------------------------------------------------------
# PAT scrubbing
# ---------------------------------------------------------------------------


def test_scrub_pat_replaces_token():
    raw = "remote: https://x-access-token:ghp_abc123@github.com/owner/repo.git"
    scrubbed = mgr.scrub_pat(raw)
    assert "ghp_abc123" not in scrubbed
    assert "x-access-token:***@" in scrubbed


def test_scrub_pat_noop_when_no_token():
    raw = "error: some other message"
    assert mgr.scrub_pat(raw) == raw


def test_scrub_pat_handles_multiple_occurrences():
    raw = "x-access-token:tok1@github.com ... x-access-token:tok2@gitlab.com"
    scrubbed = mgr.scrub_pat(raw)
    assert "tok1" not in scrubbed
    assert "tok2" not in scrubbed


# ---------------------------------------------------------------------------
# SHA ref detection
# ---------------------------------------------------------------------------


def test_is_sha_ref_short_sha():
    assert mgr.is_sha_ref("abc1234") is True


def test_is_sha_ref_full_sha():
    assert mgr.is_sha_ref("a" * 40) is True


def test_is_sha_ref_branch_name():
    assert mgr.is_sha_ref("main") is False


def test_is_sha_ref_tag():
    assert mgr.is_sha_ref("v1.0.0") is False


def test_is_sha_ref_none():
    assert mgr.is_sha_ref(None) is False


@pytest.mark.parametrize(
    "ref", ["main", "feature/x", "release-1.2", "v1.2.3", "a" * 40, "deadbeef", "user@host"]
)
def test_validate_git_ref_accepts(ref):
    mgr.validate_git_ref(ref)  # should not raise


@pytest.mark.parametrize(
    "ref",
    [
        "",
        "--orphan",
        "-b",
        "--pathspec-from-file=/etc/passwd",
        "--upload-pack=touch /tmp/x",
        "a..b",
        "x.lock",
        "x.lock/y",
        "a b",
        "a\tb",
        "a~1",
        "a^",
        "a:b",
        "a?",
        "a*",
        "a[b",
        "a\\b",
        "a@{1}",
        "@",
        ".hidden",
        "x/.hidden",
        "x/",
        "/x",
        "x//y",
        "x.",
        "a" * 256,
    ],
)
def test_validate_git_ref_rejects(ref):
    with pytest.raises(mgr.InvalidRefError):
        mgr.validate_git_ref(ref)


# ---------------------------------------------------------------------------
# Path containment check
# ---------------------------------------------------------------------------


def test_check_path_containment_allows_valid_path(tmp_path):
    child = tmp_path / "subdir" / "file.py"
    assert mgr.check_path_containment(child, tmp_path) is True


def test_check_path_containment_rejects_escape(tmp_path):
    outside = tmp_path.parent / "etc" / "passwd"
    assert mgr.check_path_containment(outside, tmp_path) is False


@pytest.mark.skipif(
    os.name == "nt", reason="Creating symlinks requires elevated privileges on Windows"
)
def test_check_path_containment_rejects_symlink_escape(tmp_path):
    """Symlink that points outside the base dir is rejected after resolve()."""
    base = tmp_path / "clone"
    base.mkdir()
    target = tmp_path / "secret.txt"
    target.write_text("secret")
    link = base / "evil_link"
    link.symlink_to(target)  # points outside base/
    assert mgr.check_path_containment(link, base) is False


# ---------------------------------------------------------------------------
# Auth failure detection (parametrised over git version samples)
# ---------------------------------------------------------------------------


_AUTH_STDERR_SAMPLES = [
    # git 2.35
    "remote: HTTP Basic: Access denied\nfatal: Authentication failed for 'https://github.com/'\n",
    # git 2.40
    "remote: Invalid username or password.\nfatal: Authentication failed for 'https://gitlab.com/'\n",
    # git 2.45
    "remote: HTTP 401\nfatal: repository 'https://bitbucket.org/o/r.git/' not found\n",
    # GitHub access denied variant
    "fatal: Access denied\nfatal: unable to checkout\n",
    # Bad credentials pattern
    "remote: Bad credentials\n",
]


@pytest.mark.parametrize("stderr", _AUTH_STDERR_SAMPLES)
def test_auth_failure_regex_matches_git_versions(stderr):
    assert mgr._AUTH_FAILURE_RE.search(mgr.scrub_pat(stderr)), (
        f"Pattern did not match stderr: {stderr!r}"
    )


# ---------------------------------------------------------------------------
# Fake subprocess helpers
# ---------------------------------------------------------------------------


class _FakeProcess:
    def __init__(self, returncode: int = 0, stdout: bytes = b"", stderr: bytes = b""):
        self.returncode = returncode
        self._stdout = stdout
        self._stderr = stderr
        self.killed = False

    async def communicate(self) -> tuple[bytes, bytes]:
        return self._stdout, self._stderr

    def kill(self) -> None:
        self.killed = True

    async def wait(self) -> int:
        return self.returncode


def _make_exec_factory(*specs):
    """Return a fake ``asyncio.create_subprocess_exec`` that cycles through specs.

    Each spec is a dict with optional keys: returncode, stdout, stderr.
    """
    it = iter(specs)

    async def fake_exec(*args, **kwargs):
        spec = next(it, {})
        return _FakeProcess(
            returncode=spec.get("returncode", 0),
            stdout=spec.get("stdout", b""),
            stderr=spec.get("stderr", b""),
        )

    return fake_exec


# ---------------------------------------------------------------------------
# Manager pipeline tests
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_clone_and_index_success(test_db, tmp_path, monkeypatch):
    """Happy path: queued → cloning → indexing → ready."""
    monkeypatch.setattr(mgr, "_resolve_context_link_binary", lambda: "/fake/context-link")

    source_id = await _create_source(
        git_url="https://github.com/owner/repo.git",
        ref=None,
        pat=None,
    )

    events: list[mgr.SourceEvent] = []

    def _capture(sid, event):
        events.append(event)

    monkeypatch.setattr(mgr, "_publish", _capture)

    fake_exec = _make_exec_factory(
        {"returncode": 0, "stdout": b"", "stderr": b""},  # git clone
        {"returncode": 0, "stdout": b"abc1234def5678\n", "stderr": b""},  # git rev-parse
        {"returncode": 0, "stdout": b"", "stderr": b""},  # context-link index
    )
    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_exec)

    await mgr.run_clone_and_index(source_id)

    statuses = [e.status for e in events]
    assert "cloning" in statuses
    assert "indexing" in statuses
    assert statuses[-1] == "ready"


@pytest.mark.asyncio
async def test_clone_failure_marks_failed(test_db, monkeypatch):
    source_id = await _create_source("https://github.com/o/r.git", None, None)

    events: list[mgr.SourceEvent] = []
    monkeypatch.setattr(mgr, "_publish", lambda sid, ev: events.append(ev))

    fake_exec = _make_exec_factory(
        {"returncode": 1, "stderr": b"some clone error"},  # git clone fails
    )
    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_exec)

    await mgr.run_clone_and_index(source_id)

    assert events[-1].status == "failed"
    assert events[-1].phase == "cloning"


@pytest.mark.asyncio
async def test_clone_auth_failure_maps_to_friendly_message(test_db, monkeypatch):
    source_id = await _create_source("https://github.com/o/private.git", None, None)

    events: list[mgr.SourceEvent] = []
    monkeypatch.setattr(mgr, "_publish", lambda sid, ev: events.append(ev))

    auth_stderr = b"remote: HTTP 403\nfatal: Authentication failed\n"
    fake_exec = _make_exec_factory({"returncode": 128, "stderr": auth_stderr})
    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_exec)

    await mgr.run_clone_and_index(source_id)

    failure = events[-1]
    assert failure.status == "failed"
    assert "rotate the PAT" in (failure.error or "")


@pytest.mark.asyncio
async def test_clone_and_index_no_binary(test_db, monkeypatch):
    """If context-link binary not found, source reaches ready without index."""
    source_id = await _create_source("https://github.com/o/r.git", None, None)

    events: list[mgr.SourceEvent] = []
    monkeypatch.setattr(mgr, "_publish", lambda sid, ev: events.append(ev))
    monkeypatch.setattr(mgr, "_resolve_context_link_binary", lambda: None)

    fake_exec = _make_exec_factory(
        {"returncode": 0},  # git clone
        {"returncode": 0, "stdout": b"abc123\n", "stderr": b""},  # git rev-parse
    )
    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_exec)

    await mgr.run_clone_and_index(source_id)

    final = events[-1]
    assert final.status == "ready"
    assert "context-link" in final.message.lower() or "indexer" in final.message.lower()


@pytest.mark.asyncio
async def test_index_failure_removes_context_link_db(test_db, tmp_path, monkeypatch):
    """A failed index run deletes .context-link.db so stale data can't be served."""
    monkeypatch.setattr(mgr, "_resolve_context_link_binary", lambda: "/fake/cl")

    source_id = await _create_source("https://github.com/o/r.git", None, None)

    # Pre-create a fake .context-link.db inside a fake clone dir.
    clone_dir = mgr.clone_dir_for(source_id)
    clone_dir.mkdir(parents=True, exist_ok=True)
    cl_db = clone_dir / ".context-link.db"
    cl_db.write_bytes(b"stale")

    monkeypatch.setattr(mgr, "_publish", lambda sid, ev: None)

    fake_exec = _make_exec_factory(
        {"returncode": 0},  # git clone
        {"returncode": 0, "stdout": b"abc123\n", "stderr": b""},  # git rev-parse
        {"returncode": 1, "stderr": b"index error"},  # context-link fails
    )
    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_exec)

    await mgr.run_clone_and_index(source_id)

    assert not cl_db.exists(), ".context-link.db must be removed after index failure"


@pytest.mark.asyncio
async def test_stderr_pat_scrubbed(test_db, monkeypatch):
    """PAT literal must not appear in any persisted error message."""
    source_id = await _create_source("https://github.com/o/r.git", None, None)

    errors_persisted: list[str] = []

    original_update = mgr.update_code_source_status

    async def capturing_update(sid, *, status, error=None, **kw):
        if error:
            errors_persisted.append(error)
        return await original_update(sid, status=status, error=error, **kw)

    monkeypatch.setattr(mgr, "update_code_source_status", capturing_update)
    monkeypatch.setattr(mgr, "_publish", lambda sid, ev: None)

    pat_in_stderr = b"remote: https://x-access-token:ghp_SuperSecret@github.com/o/r\nfatal: bad\n"
    fake_exec = _make_exec_factory({"returncode": 1, "stderr": pat_in_stderr})
    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_exec)

    await mgr.run_clone_and_index(source_id)

    for err in errors_persisted:
        assert "ghp_SuperSecret" not in err, f"PAT found in persisted error: {err!r}"


@pytest.mark.asyncio
async def test_pat_never_in_sse_events(test_db, monkeypatch):
    """PAT must not appear in any SourceEvent published during a failed clone."""
    source_id = await _create_source("https://github.com/o/r.git", None, None)

    published: list[mgr.SourceEvent] = []
    monkeypatch.setattr(mgr, "_publish", lambda sid, ev: published.append(ev))

    pat_in_stderr = b"x-access-token:ghp_VerySecret@github.com -- connection refused\n"
    fake_exec = _make_exec_factory({"returncode": 1, "stderr": pat_in_stderr})
    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_exec)

    await mgr.run_clone_and_index(source_id)

    for event in published:
        for field in (event.message, event.error or ""):
            assert "ghp_VerySecret" not in field, f"PAT found in event field: {field!r}"


@pytest.mark.asyncio
async def test_sha_ref_skips_depth_flag(test_db, monkeypatch):
    """SHA refs must not receive --depth 1 so full history is available."""
    source_id = await _create_source(
        "https://github.com/o/r.git", ref="abc1234def5678901234567890123456789012ab", pat=None
    )

    called_args: list[list[str]] = []

    async def recording_exec(*args, **kwargs):
        called_args.append(list(args))
        return _FakeProcess(returncode=0, stdout=b"abc1234\n", stderr=b"")

    monkeypatch.setattr(asyncio, "create_subprocess_exec", recording_exec)
    monkeypatch.setattr(mgr, "_resolve_context_link_binary", lambda: None)
    monkeypatch.setattr(mgr, "_publish", lambda sid, ev: None)

    await mgr.run_clone_and_index(source_id)

    # The first subprocess call is git clone.
    clone_call = next((a for a in called_args if "clone" in a), None)
    assert clone_call is not None
    assert "--depth" not in clone_call
    checkout_call = next((a for a in called_args if "checkout" in a), None)
    assert checkout_call is not None
    assert checkout_call[-2:] == ["abc1234def5678901234567890123456789012ab", "--"]


async def _record_clone_args(monkeypatch, ref: str | None) -> list[list[str]]:
    source_id = await _create_source("https://github.com/o/r.git", ref=ref, pat=None)
    called_args: list[list[str]] = []

    async def recording_exec(*args, **kwargs):
        called_args.append(list(args))
        return _FakeProcess(returncode=0, stdout=b"abc1234\n", stderr=b"")

    monkeypatch.setattr(asyncio, "create_subprocess_exec", recording_exec)
    monkeypatch.setattr(mgr, "_resolve_context_link_binary", lambda: None)
    monkeypatch.setattr(mgr, "_publish", lambda sid, ev: None)
    await mgr.run_clone_and_index(source_id)
    return called_args


@pytest.mark.asyncio
async def test_branch_ref_clones_with_branch_flag_and_no_checkout(test_db, monkeypatch):
    """A shallow clone only has the default branch, so the ref goes on the clone (C1)."""
    called_args = await _record_clone_args(monkeypatch, "feature")

    clone_call = called_args[0]
    assert "clone" in clone_call
    assert "--branch=feature" in clone_call
    depth_at = clone_call.index("--depth")
    assert clone_call[depth_at : depth_at + 2] == ["--depth", "1"]
    assert not any("checkout" in a for a in called_args)


@pytest.mark.asyncio
async def test_clone_ends_option_parsing_before_url(test_db, monkeypatch):
    called_args = await _record_clone_args(monkeypatch, None)

    clone_call = called_args[0]
    assert clone_call[-3] == "--"
    assert clone_call[-2] == "https://github.com/o/r.git"
    assert not any(a.startswith("--branch") for a in clone_call)


@pytest.mark.asyncio
async def test_stored_option_like_ref_fails_without_running_git(test_db, monkeypatch):
    """A row stored before refs were validated must not reach git's argv (S1)."""
    source_id = await _create_source("https://github.com/o/r.git", ref="--orphan", pat=None)
    events: list[mgr.SourceEvent] = []
    monkeypatch.setattr(mgr, "_publish", lambda sid, ev: events.append(ev))

    async def no_exec(*args, **kwargs):
        raise AssertionError(f"git must not run: {args}")

    monkeypatch.setattr(asyncio, "create_subprocess_exec", no_exec)

    await mgr.run_clone_and_index(source_id)

    assert events[-1].status == "failed"
    assert events[-1].phase == "validate"
    assert "Invalid ref" in (events[-1].error or "")


def _git(cwd, *args: str) -> str:
    result = subprocess.run(  # noqa: S603 - fixed git args on a test-owned repo
        ["git", "-c", "user.email=t@example.com", "-c", "user.name=t", *args],  # noqa: S607
        cwd=cwd,
        check=True,
        capture_output=True,
        text=True,
    )
    return result.stdout.strip()


@pytest.fixture
def two_branch_repo(tmp_path):
    """A local repo whose default branch is main, plus a feature branch and a tag on it."""
    repo = tmp_path / "origin"
    repo.mkdir()
    _git(repo, "init", "-q", "-b", "main")
    _git(repo, "commit", "-q", "--allow-empty", "-m", "on main")
    _git(repo, "checkout", "-q", "-b", "feature")
    _git(repo, "commit", "-q", "--allow-empty", "-m", "on feature")
    _git(repo, "tag", "v-feature")
    _git(repo, "checkout", "-q", "main")
    shas = {name: _git(repo, "rev-parse", name) for name in ("main", "feature")}
    return repo, shas


@pytest.mark.skipif(shutil.which("git") is None, reason="git not on PATH")
@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("ref", "expected"), [("feature", "feature"), ("v-feature", "feature"), (None, "main")]
)
async def test_real_git_clones_non_default_branch(
    test_db, monkeypatch, two_branch_repo, ref, expected
):
    """Regression for C1: a branch or tag off the default branch used to fail checkout."""
    repo, shas = two_branch_repo
    monkeypatch.setattr(mgr, "validate_git_url", lambda url: None)
    monkeypatch.setattr(mgr, "_resolve_context_link_binary", lambda: None)
    events: list[mgr.SourceEvent] = []
    monkeypatch.setattr(mgr, "_publish", lambda sid, ev: events.append(ev))

    # The manager blocks the file transport; allow it only for this local fixture.
    real_run = mgr._run_subprocess

    async def allow_file_transport(args, *a, **kw):
        args = [
            "protocol.file.allow=always" if x == "protocol.file.allow=never" else x for x in args
        ]
        return await real_run(args, *a, **kw)

    monkeypatch.setattr(mgr, "_run_subprocess", allow_file_transport)

    source_id = await _create_source(repo.as_uri(), ref=ref, pat=None)
    await mgr.run_clone_and_index(source_id)

    assert events[-1].status == "ready", events[-1].error
    from backend.db.crud import get_code_source

    row = await get_code_source(source_id)
    assert row["resolved_sha"] == shas[expected]


@pytest.mark.asyncio
async def test_cancel_stops_background_task(test_db, monkeypatch):
    """Setting the cancel event causes run_clone_and_index to exit early."""
    source_id = await _create_source("https://github.com/o/r.git", None, None)

    communicate_started = asyncio.Event()

    class _SlowProcess:
        returncode = 0

        async def communicate(self):
            communicate_started.set()
            await asyncio.sleep(60)
            return b"", b""

        def kill(self):
            pass

        async def wait(self):
            return 0

    async def slow_exec(*args, **kwargs):
        return _SlowProcess()

    monkeypatch.setattr(asyncio, "create_subprocess_exec", slow_exec)
    monkeypatch.setattr(mgr, "_publish", lambda sid, ev: None)

    # Register cancel event and task so cancel_and_wait can find them.
    cancel_ev = asyncio.Event()
    mgr._cancel_events[source_id] = cancel_ev
    task = asyncio.create_task(mgr.run_clone_and_index(source_id))
    mgr._active_tasks[source_id] = task

    await communicate_started.wait()

    # Signal cancel and wait up to 3 s for the task to finish.
    stopped = await mgr.cancel_and_wait(source_id, timeout=3.0)
    assert stopped
    assert task.done()


@pytest.mark.asyncio
async def test_reindex_while_running_lock_is_held(test_db):
    """The per-source lock is held while the background task runs."""
    source_id = await _create_source("https://github.com/o/r.git", None, None)
    lock = mgr.get_lock(source_id)

    async with lock:
        assert lock.locked() is True


@pytest.mark.asyncio
async def test_pat_expiry_detection_across_git_versions(test_db, monkeypatch):
    """Each auth-failure stderr pattern maps to the 'rotate the PAT' message."""
    auth_stderrs = [
        b"remote: HTTP Basic: Access denied\nfatal: Authentication failed\n",
        b"remote: Invalid username or password.\nfatal: Authentication failed\n",
        b"remote: HTTP 403\nfatal: Authentication failed for 'https://github.com/'\n",
        b"fatal: Access denied\n",
        b"remote: Bad credentials\n",
    ]
    for i, auth_stderr in enumerate(auth_stderrs):
        source_id = await _create_source(f"https://github.com/o/private{i}.git", None, None)

        events: list[mgr.SourceEvent] = []

        def _capture(sid, ev, _buf=events):
            _buf.append(ev)

        monkeypatch.setattr(mgr, "_publish", _capture)

        fake_exec = _make_exec_factory({"returncode": 128, "stderr": auth_stderr})
        monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_exec)

        await mgr.run_clone_and_index(source_id)

        failure = events[-1]
        assert failure.status == "failed", f"Expected failed for stderr={auth_stderr!r}"
        assert "rotate the PAT" in (failure.error or ""), (
            f"Expected 'rotate the PAT' message for stderr={auth_stderr!r}, got {failure.error!r}"
        )
        events.clear()


# ---------------------------------------------------------------------------
# Live runs: the index's state and events in the DB (Phase 2 A2)
# ---------------------------------------------------------------------------


class _PinnedProcess:
    """A subprocess that runs until released or killed."""

    def __init__(self, started: asyncio.Event, release: asyncio.Event, killed: list[bool]):
        self.returncode = 0
        self._started = started
        self._release = release
        self._killed = killed

    async def communicate(self):
        self._started.set()
        await self._release.wait()
        return b"abc1234\n", b""

    def kill(self):
        self._killed.append(True)
        self._release.set()

    async def wait(self):
        return 0


def _pin_subprocesses(monkeypatch) -> tuple[asyncio.Event, asyncio.Event, list[bool]]:
    started, release, killed = asyncio.Event(), asyncio.Event(), []

    async def pinned_exec(*args, **kwargs):
        return _PinnedProcess(started, release, killed)

    monkeypatch.setattr(asyncio, "create_subprocess_exec", pinned_exec)
    monkeypatch.setattr(mgr, "_resolve_context_link_binary", lambda: None)
    return started, release, killed


@pytest.fixture
async def _stop_runs(test_db):
    yield
    await live_runs.cancel_all_runs()


@pytest.mark.asyncio
@pytest.mark.usefixtures("_stop_runs")
async def test_background_task_survives_follower_disconnect(test_db, monkeypatch):
    """A follower leaving (the SSE client closing) doesn't stop the index."""
    source_id = await _create_source("https://github.com/o/r.git", None, None)
    started, release, _ = _pin_subprocesses(monkeypatch)

    run = await mgr.schedule_clone_and_index(source_id)
    await asyncio.wait_for(started.wait(), timeout=3.0)

    follower = live_runs.follow_run(run.run_id)
    first = await asyncio.wait_for(anext(follower), timeout=3.0)
    await follower.aclose()

    assert "Cloning" in first
    assert not run.task.done(), "Background task was killed by follower disconnect"
    release.set()
    await asyncio.wait_for(run.task, timeout=3.0)
    assert (await get_code_source(source_id))["last_index_status"] == "ready"


@pytest.mark.asyncio
@pytest.mark.usefixtures("_stop_runs")
async def test_the_index_events_are_stored_in_order(test_db, monkeypatch):
    source_id = await _create_source("https://github.com/o/r.git", None, None)
    _, release, _ = _pin_subprocesses(monkeypatch)
    release.set()

    run = await mgr.schedule_clone_and_index(source_id)
    await asyncio.wait_for(run.task, timeout=3.0)

    events = await crud_live_runs.list_events(run.run_id)
    statuses = [json.loads(p.removeprefix("data: "))["status"] for _, p in events]
    assert [seq for seq, _ in events] == list(range(1, len(events) + 1))
    assert statuses == ["cloning", "indexing", "ready"]
    assert (await crud_live_runs.get_run_row(run.run_id))["status"] == "completed"
    assert source_id not in mgr._queues
    assert source_id not in mgr._active_tasks


@pytest.mark.asyncio
@pytest.mark.usefixtures("_stop_runs")
async def test_a_second_index_of_a_running_source_is_refused(test_db, monkeypatch):
    source_id = await _create_source("https://github.com/o/r.git", None, None)
    started, release, _ = _pin_subprocesses(monkeypatch)
    run = await mgr.schedule_clone_and_index(source_id)
    await asyncio.wait_for(started.wait(), timeout=3.0)

    with pytest.raises(live_runs.RunAlreadyActiveError):
        await mgr.schedule_clone_and_index(source_id, requeue=True)

    assert (await get_code_source(source_id))["last_index_status"] == "cloning"
    release.set()
    await asyncio.wait_for(run.task, timeout=3.0)


@pytest.mark.asyncio
async def test_shutdown_kills_the_subprocess_and_fails_the_source(test_db, monkeypatch):
    """cancel_all_runs (server shutdown) stops the index through its cancel event,
    so git is killed rather than orphaned, and the source says why it failed."""
    source_id = await _create_source("https://github.com/o/r.git", None, None)
    started, _, killed = _pin_subprocesses(monkeypatch)
    run = await mgr.schedule_clone_and_index(source_id)
    await asyncio.wait_for(started.wait(), timeout=3.0)

    await asyncio.wait_for(live_runs.cancel_all_runs(), timeout=10.0)

    assert killed == [True]
    row = await get_code_source(source_id)
    assert row["last_index_status"] == "failed"
    assert "interrupted" in row["last_index_error"]
    assert (await crud_live_runs.get_run_row(run.run_id))["status"] == "interrupted"
    _, last = (await crud_live_runs.list_events(run.run_id))[-1]
    assert json.loads(last.removeprefix("data: "))["status"] == "failed"


@pytest.mark.asyncio
async def test_cancel_and_wait_waits_for_the_live_run_too(test_db, monkeypatch):
    source_id = await _create_source("https://github.com/o/r.git", None, None)
    started, _, killed = _pin_subprocesses(monkeypatch)
    run = await mgr.schedule_clone_and_index(source_id)
    await asyncio.wait_for(started.wait(), timeout=3.0)

    assert await mgr.cancel_and_wait(source_id, timeout=3.0)

    assert killed == [True]
    assert run.task.done()
    assert not mgr.is_task_active(source_id)


def test_publish_without_a_live_run_drops_the_event():
    mgr._publish("no-run", mgr.SourceEvent("no-run", "cloning", "cloning", "msg"))
    assert "no-run" not in mgr._queues


def test_forget_clears_all_state():
    """forget() purges all module-level dicts for the given source_id."""
    mgr._locks["del-src"] = asyncio.Lock()
    mgr._cancel_events["del-src"] = asyncio.Event()
    mgr._queues["del-src"] = asyncio.Queue()

    mgr.forget("del-src")

    assert "del-src" not in mgr._locks
    assert "del-src" not in mgr._cancel_events
    assert "del-src" not in mgr._queues


async def _stale_index_row(source_id: str) -> str:
    """A 'running' index row of a server that stopped heart-beating."""
    run_id = await crud_live_runs.claim_run("code_source", source_id, "index")
    conn = await db.get()
    await conn.execute(
        "UPDATE live_runs SET heartbeat_at = '2000-01-01T00:00:00+00:00' WHERE id = ?", (run_id,)
    )
    await conn.commit()
    return run_id


@pytest.mark.asyncio
async def test_the_sweep_fails_the_source_of_a_dead_index(test_db):
    source_id = await _create_source("https://github.com/o/r.git", None, None)
    await update_code_source_status(source_id, status="indexing")
    run_id = await _stale_index_row(source_id)

    assert await crud_live_runs.sweep_stale_runs() == 1

    row = await get_code_source(source_id)
    assert row["last_index_status"] == "failed"
    assert row["last_index_error"] == crud_live_runs.SOURCE_INTERRUPTED_MESSAGE
    _, last = (await crud_live_runs.list_events(run_id))[-1]
    event = json.loads(last.removeprefix("data: "))
    # Source-shaped, so the sources page shows it (it reads status, not step).
    assert event["status"] == "failed"
    assert event["source_id"] == source_id
    assert "step" not in event


@pytest.mark.asyncio
async def test_the_sweep_leaves_a_finished_source_alone(test_db):
    source_id = await _create_source("https://github.com/o/r.git", None, None)
    await _stale_index_row(source_id)
    await update_code_source_status(source_id, status="ready")

    await crud_live_runs.sweep_stale_runs()

    assert (await get_code_source(source_id))["last_index_status"] == "ready"


@pytest.mark.asyncio
async def test_startup_fails_sources_stuck_with_no_running_index(test_db):
    """Before A2 nothing reset these: a restart mid-clone left 'Cloning…' forever."""
    stuck = {}
    for status in ("queued", "cloning", "indexing"):
        stuck[status] = await _create_source(f"https://github.com/o/{status}.git", None, None)
        await update_code_source_status(stuck[status], status=status)
    ready = await _create_source("https://github.com/o/ready.git", None, None)
    await update_code_source_status(ready, status="ready")
    # Another live server is indexing this one: its row keeps a fresh heartbeat.
    elsewhere = await _create_source("https://github.com/o/elsewhere.git", None, None)
    await update_code_source_status(elsewhere, status="cloning")
    other_run = await crud_live_runs.claim_run("code_source", elsewhere, "index")

    assert await crud_live_runs.fail_interrupted_sources() == 3

    for source_id in stuck.values():
        row = await get_code_source(source_id)
        assert row["last_index_status"] == "failed"
        assert row["last_index_error"] == crud_live_runs.SOURCE_INTERRUPTED_MESSAGE
    assert (await get_code_source(ready))["last_index_status"] == "ready"
    assert (await get_code_source(elsewhere))["last_index_status"] == "cloning"
    await crud_live_runs.finish_run(other_run, "completed")


# ---------------------------------------------------------------------------
# Private helpers
# ---------------------------------------------------------------------------


async def _create_source(
    git_url: str,
    ref: str | None,
    pat: str | None,
) -> str:
    from backend.db.crud import create_code_source

    return await create_code_source(
        name="test",
        git_url=git_url,
        ref=ref,
        pat=pat,
    )


# ---------------------------------------------------------------------------
# Bug-bash §7.4 (run order item 23): a stored PAT never leaves in clear text
# ---------------------------------------------------------------------------

_REAL_LOOKING_PAT = "ghp_bugbashToken0123456789abcdefABCDEF"


@pytest.mark.asyncio
async def test_stored_pat_echoed_by_git_is_scrubbed_everywhere(test_db, monkeypatch, caplog):
    """git echoes the authenticated URL on a failed clone; the PAT must not
    reach the stored error, the SSE events or the log."""
    source_id = await _create_source("https://github.com/o/r.git", None, _REAL_LOOKING_PAT)
    events: list[mgr.SourceEvent] = []
    monkeypatch.setattr(mgr, "_publish", lambda sid, ev: events.append(ev))
    stderr = (
        f"fatal: unable to access 'https://x-access-token:{_REAL_LOOKING_PAT}@github.com/o/r.git/': "
        "The requested URL returned error: 500\n"
    ).encode()
    monkeypatch.setattr(
        asyncio, "create_subprocess_exec", _make_exec_factory({"returncode": 128, "stderr": stderr})
    )

    with caplog.at_level("DEBUG"):
        await mgr.run_clone_and_index(source_id)

    from backend.db.crud import get_code_source

    row = await get_code_source(source_id)
    assert row["last_index_status"] == "failed"
    outputs = [row.get("last_index_error") or "", caplog.text]
    outputs += [f"{e.message} {e.error or ''}" for e in events]
    for text in outputs:
        assert _REAL_LOOKING_PAT not in text
    assert "x-access-token:***@" in (row.get("last_index_error") or "")


@pytest.mark.asyncio
async def test_stored_pat_is_not_on_the_git_command_line(test_db, monkeypatch):
    source_id = await _create_source("https://github.com/o/r.git", None, _REAL_LOOKING_PAT)
    monkeypatch.setattr(mgr, "_publish", lambda sid, ev: None)
    monkeypatch.setattr(mgr, "_resolve_context_link_binary", lambda: None)
    calls: list[tuple] = []
    fake = _make_exec_factory({"returncode": 0}, {"returncode": 0, "stdout": b"abc123\n"})

    async def recording_exec(*args, **kwargs):
        calls.append(args)
        return await fake(*args, **kwargs)

    monkeypatch.setattr(asyncio, "create_subprocess_exec", recording_exec)

    await mgr.run_clone_and_index(source_id)

    clone_argv = next(args for args in calls if "clone" in args)
    assert not any(_REAL_LOOKING_PAT in str(arg) for arg in clone_argv)


# ---------------------------------------------------------------------------
# PR 10: PAT as an HTTP header (BB-74), minimal subprocess env (S8), walk (A3)
# ---------------------------------------------------------------------------


def _recording(monkeypatch, *specs):
    calls: list[tuple[tuple, dict]] = []
    fake = _make_exec_factory(*specs)

    async def recording_exec(*args, **kwargs):
        calls.append((args, kwargs))
        return await fake(*args, **kwargs)

    monkeypatch.setattr(asyncio, "create_subprocess_exec", recording_exec)
    return calls


@pytest.mark.asyncio
async def test_the_pat_goes_to_git_as_a_host_scoped_header(test_db, monkeypatch):
    import base64

    source_id = await _create_source("https://github.com/o/r.git", None, _REAL_LOOKING_PAT)
    monkeypatch.setattr(mgr, "_publish", lambda sid, ev: None)
    monkeypatch.setattr(mgr, "_resolve_context_link_binary", lambda: None)
    calls = _recording(monkeypatch, {"returncode": 0}, {"returncode": 0, "stdout": b"abc\n"})

    await mgr.run_clone_and_index(source_id)

    args, kwargs = next(c for c in calls if "clone" in c[0])
    assert "https://github.com/o/r.git" in args
    env = kwargs["env"]
    assert env["GIT_CONFIG_COUNT"] == "1"
    assert env["GIT_CONFIG_KEY_0"] == "http.https://github.com/.extraHeader"
    encoded = base64.b64encode(f"x-access-token:{_REAL_LOOKING_PAT}".encode()).decode()
    assert env["GIT_CONFIG_VALUE_0"] == f"Authorization: Basic {encoded}"


def test_the_header_key_keeps_a_custom_port():
    env = mgr.pat_header_env("https://git.example.com:8443/o/r.git", "tok")
    assert env["GIT_CONFIG_KEY_0"] == "http.https://git.example.com:8443/.extraHeader"


@pytest.mark.asyncio
async def test_git_and_context_link_get_no_server_secrets(test_db, monkeypatch):
    for name, value in (
        ("ANTHROPIC_API_KEY", "sk-ant-secret"),
        ("OPENAI_API_KEY", "sk-openai-secret"),
        ("JWT_SECRET", "jwt-secret"),
        ("CONFIG_SECRET", "config-secret"),
        ("AWS_SECRET_ACCESS_KEY", "aws-secret"),
    ):
        monkeypatch.setenv(name, value)
    source_id = await _create_source("https://github.com/o/r.git", None, None)
    monkeypatch.setattr(mgr, "_publish", lambda sid, ev: None)
    monkeypatch.setattr(mgr, "_resolve_context_link_binary", lambda: "/fake/context-link")
    calls = _recording(
        monkeypatch,
        {"returncode": 0},
        {"returncode": 0, "stdout": b"abc\n"},
        {"returncode": 0},
    )

    await mgr.run_clone_and_index(source_id)

    assert len(calls) == 3  # clone, rev-parse, context-link index
    for args, kwargs in calls:
        env = kwargs["env"]
        assert env is not None, args
        leaked = {"ANTHROPIC_API_KEY", "OPENAI_API_KEY", "JWT_SECRET", "CONFIG_SECRET"} & set(env)
        assert not leaked, (args[0], leaked)
        assert not any(k.startswith("AWS_") for k in env), args[0]
        assert "GIT_CONFIG_VALUE_0" not in env  # no PAT on this source
    assert calls[2][0][0] == "/fake/context-link"
    assert "PATH" in calls[2][1]["env"]
    index_argv = calls[2][0]
    assert index_argv[1] == "index"
    assert index_argv[index_argv.index("--project-root") + 1] == str(mgr.clone_dir_for(source_id))
    assert index_argv[index_argv.index("--db-path") + 1] == str(mgr.index_db_for(source_id))


def test_subprocess_env_keeps_only_what_git_needs(monkeypatch):
    monkeypatch.setenv("PATH", "/usr/bin")
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy:3128")
    monkeypatch.setenv("JWT_SECRET", "x")

    env = mgr.subprocess_env(EXTRA="1")

    assert env["PATH"] == "/usr/bin"
    assert env["HTTPS_PROXY"] == "http://proxy:3128"
    assert env["GIT_TERMINAL_PROMPT"] == "0"
    assert env["EXTRA"] == "1"
    assert "JWT_SECRET" not in env


def test_scrub_pat_also_removes_the_given_secrets():
    text = "fatal: header Authorization: Basic eC1hY2Nlc3M= rejected for ghp_abc"
    assert mgr.scrub_pat(text, "eC1hY2Nlc3M=", "ghp_abc") == (
        "fatal: header Authorization: Basic *** rejected for ***"
    )


def test_find_escaping_path_reports_a_link_out_of_the_clone(tmp_path):
    clone = tmp_path / "clone"
    (clone / "src").mkdir(parents=True)
    (clone / "src" / "ok.py").write_text("x")
    assert mgr._find_escaping_path(clone) is None

    outside = tmp_path / "secret.txt"
    outside.write_text("s")
    try:
        (clone / "src" / "link").symlink_to(outside)
    except OSError:
        pytest.skip("symlinks not permitted here")
    assert mgr._find_escaping_path(clone) == clone / "src" / "link"


@pytest.mark.skipif(shutil.which("git") is None, reason="git not on PATH")
def test_real_git_sends_the_header_only_to_the_sources_host():
    """git reads GIT_CONFIG_COUNT (2.31+) and matches the URL-scoped key."""
    env = {**os.environ, **mgr.pat_header_env("https://github.com/o/r.git", "tok")}

    def header_for(url: str) -> str:
        r = subprocess.run(  # noqa: S603 - fixed git args, test-owned URLs
            ["git", "config", "--get-urlmatch", "http.extraHeader", url],  # noqa: S607
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        return r.stdout.strip()

    assert header_for("https://github.com/o/r.git").startswith("Authorization: Basic ")
    assert header_for("https://evil.example/o/r.git") == ""
