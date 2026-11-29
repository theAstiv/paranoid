"""scripts/install_hooks.py: installs both hooks, replaces only its own, uninstalls.

Uses temp dirs for the source and hooks dirs; git is never called.
"""

import importlib.util
import sys
from pathlib import Path


_SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "install_hooks.py"
_spec = importlib.util.spec_from_file_location("install_hooks_script", _SCRIPT)
install_hooks = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = install_hooks
_spec.loader.exec_module(install_hooks)

_REPO_HOOKS = _SCRIPT.parent / "git-hooks"


def _sources(tmp_path: Path) -> Path:
    src = tmp_path / "src"
    src.mkdir()
    # pre-commit as a core.autocrlf=true checkout leaves it.
    (src / "pre-commit").write_bytes(_PRE_COMMIT_LF.replace(b"\n", b"\r\n"))
    (src / "pre-push").write_bytes(_PRE_PUSH_LF)
    return src


_PRE_COMMIT_LF = b"#!/bin/sh\n# Install with: scripts/install_hooks.py\necho fast\n"
_PRE_PUSH_LF = b"#!/bin/sh\n# Install with: scripts/install_hooks.py\necho full\n"


def test_installs_both_hooks_with_lf_endings(tmp_path):
    src, hooks = _sources(tmp_path), tmp_path / "hooks"
    assert install_hooks.install(src, hooks, force=False) == 0
    assert (hooks / "pre-commit").read_bytes() == _PRE_COMMIT_LF
    assert (hooks / "pre-push").exists()


def test_replaces_an_older_copy_of_its_own_hook_without_force(tmp_path):
    # What scripts/install-hooks.sh used to copy: the test-only pre-push.
    src, hooks = _sources(tmp_path), tmp_path / "hooks"
    hooks.mkdir()
    (hooks / "pre-push").write_bytes(
        b"#!/bin/sh\n# Install with: scripts/install-hooks.sh\nrun_tests\n"
    )
    assert install_hooks.install(src, hooks, force=False) == 0
    assert b"echo full" in (hooks / "pre-push").read_bytes()


def test_refuses_to_replace_someone_elses_hook_unless_forced(tmp_path):
    src, hooks = _sources(tmp_path), tmp_path / "hooks"
    hooks.mkdir()
    (hooks / "pre-push").write_bytes(b"#!/bin/sh\nmy-own-thing\n")
    assert install_hooks.install(src, hooks, force=False) == 1
    assert (hooks / "pre-push").read_bytes() == b"#!/bin/sh\nmy-own-thing\n"
    assert (hooks / "pre-commit").exists()  # the other hook still goes in
    assert install_hooks.install(src, hooks, force=True) == 0
    assert b"echo full" in (hooks / "pre-push").read_bytes()


def test_uninstall_removes_only_its_own_hooks(tmp_path):
    src, hooks = _sources(tmp_path), tmp_path / "hooks"
    install_hooks.install(src, hooks, force=False)
    (hooks / "pre-commit").write_bytes(b"#!/bin/sh\nmy-own-thing\n")
    assert install_hooks.uninstall(hooks, force=False) == 1
    assert not (hooks / "pre-push").exists()
    assert (hooks / "pre-commit").exists()


def test_repo_hooks_carry_the_marker_and_pre_push_runs_codeql():
    # An installed copy must stay recognisable, or the next install refuses it.
    for name in install_hooks.HOOK_NAMES:
        assert install_hooks._is_ours(_REPO_HOOKS / name), name
    pre_push = (_REPO_HOOKS / "pre-push").read_text(encoding="utf-8")
    assert "scripts/run_tests.py" in pre_push
    assert "codeql_check.py --pre-push" in pre_push
    # stdin is read once, up front, and handed to the CodeQL step.
    assert pre_push.index("PUSH_REFS=$(cat)") < pre_push.index("run_tests.py")
