"""Runs `semgrep --test` against every rule file in the dependency-scanner packs.

Each rule file (backend/deps/rules/<pack>/<name>.yaml) has a same-named fixture
next to it with ruleid:/ok:/todoruleid: annotations, <name>.js in the js pack and
<name>.py in the python pack — Semgrep pairs rule and fixture by basename in the
same directory.

Each pair is tested in its own temporary directory rather than pointing
`semgrep --test` at the whole rules directory: with several pairs in one run,
Semgrep's concurrent test runner races on ~/.semgrep/settings.yml and crashes
with PermissionError on Windows. One pair per run avoids that, so this test
runs on every platform instead of being skipped on Windows.
"""

import shutil
import subprocess
from pathlib import Path

import pytest

from backend.deps.scanner import RULES_DIRS, resolve_semgrep_binary


# Fixture extension per pack folder. A new pack has to be added here on
# purpose, a missing entry fails loudly instead of leaving its rules untested.
_FIXTURE_SUFFIX = {"js": ".js", "python": ".py"}

_RULE_FILES = []
for rules_dir in RULES_DIRS.values():
    _RULE_FILES += sorted(rules_dir.glob("*.yaml"))


def _fixture_for(rule_file: Path) -> Path:
    return rule_file.with_suffix(_FIXTURE_SUFFIX[rule_file.parent.name])


def _pack_id(rule_file: Path) -> str:
    # js/process and python/process, the bare stem would collide across packs
    return f"{rule_file.parent.name}/{rule_file.stem}"


def test_every_rule_file_has_a_fixture():
    missing = [_pack_id(p) for p in _RULE_FILES if not _fixture_for(p).is_file()]
    assert not missing, f"Rule files without a same-named fixture: {missing}"


@pytest.mark.skipif(resolve_semgrep_binary() is None, reason="semgrep binary not installed")
@pytest.mark.timeout(120)
@pytest.mark.parametrize("rule_file", _RULE_FILES, ids=_pack_id)
def test_semgrep_rule_fixtures_pass(rule_file, tmp_path):
    fixture = _fixture_for(rule_file)
    shutil.copy(rule_file, tmp_path / rule_file.name)
    shutil.copy(fixture, tmp_path / fixture.name)

    result = subprocess.run(  # noqa: S603
        [resolve_semgrep_binary(), "--test", "--metrics=off", str(tmp_path)],
        capture_output=True,
        text=True,
        timeout=110,
        check=False,
    )
    assert result.returncode == 0, (
        f"semgrep --test failed for {rule_file.name}:\n"
        f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}"
    )
