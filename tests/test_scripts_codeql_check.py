"""scripts/codeql_check.py: SARIF diffing, archive safety, exit codes, pre-push trigger.

No network and no CodeQL binary: only the pure parts are exercised.
"""

import importlib.util
import io
import sys
import tarfile
from pathlib import Path

import pytest


_SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "codeql_check.py"
_spec = importlib.util.spec_from_file_location("codeql_check_script", _SCRIPT)
codeql_check = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = codeql_check  # dataclasses resolve their module by name
_spec.loader.exec_module(codeql_check)

ZERO = "0" * 40
SHA_A = "a" * 40
SHA_B = "b" * 40
SHA_C = "c" * 40


def _result(
    rule: str = "py/polynomial-redos",
    path: str = "backend/pipeline/contradictions.py",
    line: int = 10,
    message: str = "This regex may run slow on strings starting with 'a'.",
    line_hash: str | None = "abc123:1",
    snippet: str | None = None,
) -> dict:
    region: dict = {"startLine": line}
    if snippet is not None:
        region["snippet"] = {"text": snippet}
    result: dict = {
        "ruleId": rule,
        "message": {"text": message},
        "locations": [{"physicalLocation": {"artifactLocation": {"uri": path}, "region": region}}],
    }
    if line_hash is not None:
        result["partialFingerprints"] = {"primaryLocationLineHash": line_hash}
    return result


def _sarif(*results: dict) -> dict:
    return {"runs": [{"tool": {"driver": {"rules": []}}, "results": list(results)}]}


def _diff(branch: dict, baseline: dict) -> list:
    return codeql_check.new_findings(
        codeql_check.parse_sarif(branch), codeql_check.parse_sarif(baseline)
    )


# ── SARIF diffing ────────────────────────────────────────────────────────────


def test_a_result_absent_from_the_baseline_is_new():
    added = _diff(_sarif(_result(), _result(rule="py/path-injection", line_hash="x:1")), _sarif())
    assert {f.rule_id for f in added} == {"py/polynomial-redos", "py/path-injection"}


def test_the_same_result_on_both_sides_is_not_new():
    assert _diff(_sarif(_result()), _sarif(_result())) == []


def test_a_result_that_only_moved_lines_is_not_new():
    assert _diff(_sarif(_result(line=40)), _sarif(_result(line=10))) == []


def test_a_line_shifted_result_without_fingerprints_is_not_new():
    branch = _sarif(_result(line=40, line_hash=None, snippet="re.compile(r'(a+)+$')"))
    baseline = _sarif(_result(line=10, line_hash=None, snippet="re.compile(r'(a+)+$')"))
    assert _diff(branch, baseline) == []


def test_the_same_rule_in_another_file_is_new():
    added = _diff(_sarif(_result(path="backend/other.py")), _sarif(_result()))
    assert [f.path for f in added] == ["backend/other.py"]


def test_a_changed_line_hash_is_new():
    assert len(_diff(_sarif(_result(line_hash="def456:1")), _sarif(_result()))) == 1


def test_a_second_identical_alert_counts_once_as_new():
    added = _diff(_sarif(_result(), _result(line=30)), _sarif(_result()))
    assert len(added) == 1


def test_suppressed_results_are_ignored():
    suppressed = _result()
    suppressed["suppressions"] = [{"kind": "inSource"}]
    assert codeql_check.parse_sarif(_sarif(suppressed)) == []


def test_rule_id_falls_back_to_the_rule_index():
    result = _result()
    del result["ruleId"]
    result["ruleIndex"] = 1
    sarif = {
        "runs": [
            {
                "tool": {"driver": {"rules": [{"id": "js/xss"}, {"id": "py/path-injection"}]}},
                "results": [result],
            }
        ]
    }
    assert codeql_check.parse_sarif(sarif)[0].rule_id == "py/path-injection"


def test_paths_are_normalized_to_forward_slashes():
    finding = codeql_check.parse_sarif(_sarif(_result(path="backend\\code\\x.py")))[0]
    assert finding.path == "backend/code/x.py"


# ── fingerprint fallback ────────────────────────────────────────────────────


def test_fingerprint_prefers_the_line_hash():
    fp = codeql_check.result_fingerprint("r", "p", _result(line_hash="h:1"))
    assert fp == "plh:h:1"


def test_fallback_fingerprint_ignores_digits_and_whitespace_in_the_message():
    one = _result(line_hash=None, message="Flows to   here at line 12.")
    two = _result(line_hash=None, message="Flows to here at line 97.")
    fp = codeql_check.result_fingerprint
    assert fp("r", "p", one) == fp("r", "p", two)


def test_fallback_fingerprint_differs_by_message_text():
    one = _result(line_hash=None, message="Flows from a user value.")
    two = _result(line_hash=None, message="Flows from a file name.")
    fp = codeql_check.result_fingerprint
    assert fp("r", "p", one) != fp("r", "p", two)


def test_fallback_fingerprint_prefers_the_snippet_to_the_message():
    one = _result(line_hash=None, snippet="x = 1", message="first")
    two = _result(line_hash=None, snippet="x = 1", message="second")
    fp = codeql_check.result_fingerprint
    assert fp("r", "p", one) == fp("r", "p", two)


def test_fallback_fingerprint_includes_rule_and_path():
    result = _result(line_hash=None)
    fp = codeql_check.result_fingerprint
    assert fp("r1", "p", result) != fp("r2", "p", result)
    assert fp("r", "p1", result) != fp("r", "p2", result)


# ── exit codes and output ────────────────────────────────────────────────────


def test_exit_code_is_1_with_new_results_and_0_without():
    findings = codeql_check.parse_sarif(_sarif(_result()))
    assert codeql_check.exit_code_for(findings) == 1
    assert codeql_check.exit_code_for([]) == 0


def test_format_is_path_line_rule_message():
    finding = codeql_check.parse_sarif(_sarif(_result(line=7, message="Bad\n  regex.")))[0]
    assert codeql_check.format_finding(finding) == (
        "backend/pipeline/contradictions.py:7 py/polynomial-redos Bad regex."
    )


def test_filter_rules_narrows_to_the_given_ids():
    findings = codeql_check.parse_sarif(_sarif(_result(), _result(rule="js/xss")))
    assert [f.rule_id for f in codeql_check.filter_rules(findings, {"js/xss"})] == ["js/xss"]
    assert len(codeql_check.filter_rules(findings, None)) == 2


def test_a_tool_error_exits_2(monkeypatch):
    def boom(args):
        raise codeql_check.ToolError("no git")

    monkeypatch.setattr(codeql_check, "run", boom)
    assert codeql_check.main([]) == 2


def test_an_unknown_language_is_a_tool_error(monkeypatch, tmp_path):
    monkeypatch.setattr(codeql_check, "repo_root", lambda: tmp_path)
    assert codeql_check.main(["--languages", "cobol"]) == 2


# ── archive extraction safety ───────────────────────────────────────────────


def _tar(path: Path, members: list[tuple[tarfile.TarInfo, bytes | None]]) -> Path:
    with tarfile.open(path, "w:gz") as tar:
        for info, data in members:
            if data is not None:
                info.size = len(data)
                tar.addfile(info, io.BytesIO(data))
            else:
                tar.addfile(info)
    return path


def _file(name: str) -> tarfile.TarInfo:
    return tarfile.TarInfo(name)


def _link(name: str, target: str, kind: bytes = tarfile.SYMTYPE) -> tarfile.TarInfo:
    info = tarfile.TarInfo(name)
    info.type = kind
    info.linkname = target
    return info


def test_a_normal_archive_extracts(tmp_path):
    archive = _tar(
        tmp_path / "ok.tar.gz",
        [(_file("codeql/codeql"), b"bin"), (_link("codeql/alias", "codeql"), None)],
    )
    dest = tmp_path / "out"
    assert codeql_check.safe_extract(archive, dest) == 2
    assert (dest / "codeql" / "codeql").read_bytes() == b"bin"


@pytest.mark.parametrize(
    "member",
    [
        _file("../evil.txt"),
        _file("codeql/../../evil.txt"),
        _file("/etc/evil.txt"),
        _file("C:/evil.txt"),
        _file("codeql\\..\\..\\evil.txt"),
    ],
    ids=["parent", "nested-parent", "absolute", "drive", "backslash-parent"],
)
def test_a_member_escaping_the_dir_is_refused(tmp_path, member):
    archive = _tar(tmp_path / "bad.tar.gz", [(member, b"x")])
    with pytest.raises(codeql_check.UnsafeArchiveError):
        codeql_check.safe_extract(archive, tmp_path / "out")
    assert not (tmp_path / "evil.txt").exists()


@pytest.mark.parametrize(
    "member",
    [
        _link("codeql/up", "../../outside"),
        _link("codeql/abs", "/etc/passwd"),
        _link("codeql/hard", "../outside", tarfile.LNKTYPE),
    ],
    ids=["symlink-relative", "symlink-absolute", "hardlink"],
)
def test_a_link_escaping_the_dir_is_refused(tmp_path, member):
    archive = _tar(tmp_path / "bad.tar.gz", [(member, None)])
    with pytest.raises(codeql_check.UnsafeArchiveError):
        codeql_check.safe_extract(archive, tmp_path / "out")


def test_a_device_member_is_refused():
    info = tarfile.TarInfo("codeql/dev")
    info.type = tarfile.CHRTYPE
    assert codeql_check.unsafe_member_reason(info) == "device or fifo"


def test_a_symlink_climbing_within_the_dir_is_allowed():
    link = _link("codeql/tools/bin/java", "../../jdk/bin/java")
    assert codeql_check.unsafe_member_reason(link) is None


# ── pre-push trigger ────────────────────────────────────────────────────────


def _line(local_sha: str, remote_sha: str, ref: str = "refs/heads/feat/x") -> str:
    return f"{ref} {local_sha} {ref} {remote_sha}"


def _changes(*paths: str):
    calls = []

    def changed(remote_sha, local_sha):
        calls.append((remote_sha, local_sha))
        return list(paths)

    changed.calls = calls
    return changed


def test_publishing_a_new_branch_is_scanned():
    decision = codeql_check.decide_pre_push([_line(SHA_A, ZERO)], None, _changes())
    assert decision.scan
    assert decision.target_sha == SHA_A


def test_a_push_to_an_existing_branch_is_skipped_under_publish():
    changed = _changes("backend/x.py")
    decision = codeql_check.decide_pre_push([_line(SHA_A, SHA_B)], "publish", changed)
    assert not decision.scan
    assert changed.calls == []


def test_a_push_to_an_existing_branch_with_source_changes_is_scanned_under_always():
    changed = _changes("README.md", "backend/x.py")
    decision = codeql_check.decide_pre_push([_line(SHA_A, SHA_B)], "always", changed)
    assert decision.scan
    assert decision.target_sha == SHA_A
    assert changed.calls == [(SHA_B, SHA_A)]


@pytest.mark.parametrize(
    "path",
    ["frontend/src/App.svelte", "frontend/src/lib/api.js", "x.ts", ".github/workflows/c.yml"],
)
def test_each_source_kind_counts_as_a_change(path):
    decision = codeql_check.decide_pre_push([_line(SHA_A, SHA_B)], "always", _changes(path))
    assert decision.scan


def test_a_push_without_source_changes_is_skipped_under_always():
    changed = _changes("README.md", "docs/x.md", "seeds/a.json")
    decision = codeql_check.decide_pre_push([_line(SHA_A, SHA_B)], "always", changed)
    assert not decision.scan


def test_an_unknown_diff_counts_as_a_change_under_always():
    decision = codeql_check.decide_pre_push(
        [_line(SHA_A, SHA_B)], "always", lambda remote, local: None
    )
    assert decision.scan


def test_a_deletion_is_skipped():
    for mode in ("publish", "always"):
        decision = codeql_check.decide_pre_push([_line(ZERO, SHA_B)], mode, _changes("a.py"))
        assert not decision.scan


def test_a_tag_push_is_skipped():
    line = f"refs/tags/v1 {SHA_A} refs/tags/v1 {ZERO}"
    for mode in ("publish", "always"):
        assert not codeql_check.decide_pre_push([line], mode, _changes("a.py")).scan


def test_several_refs_give_one_scan_preferring_head():
    lines = [
        _line(SHA_A, ZERO, "refs/heads/one"),
        _line(SHA_B, ZERO, "refs/heads/two"),
        _line(ZERO, SHA_C, "refs/heads/gone"),
    ]
    decision = codeql_check.decide_pre_push(lines, None, _changes(), head_sha=SHA_B)
    assert decision.scan
    assert decision.target_sha == SHA_B
    assert "refs/heads/one" in decision.reason
    assert "refs/heads/two" in decision.reason


def test_several_refs_without_head_scan_the_first():
    lines = [_line(SHA_A, ZERO, "refs/heads/one"), _line(SHA_B, ZERO, "refs/heads/two")]
    decision = codeql_check.decide_pre_push(lines, None, _changes(), head_sha=SHA_C)
    assert decision.target_sha == SHA_A


def test_an_unknown_mode_warns_and_falls_back_to_publish():
    changed = _changes("backend/x.py")
    decision = codeql_check.decide_pre_push([_line(SHA_A, SHA_B)], "sometimes", changed)
    assert not decision.scan
    assert len(decision.warnings) == 1
    assert "sometimes" in decision.warnings[0]
    assert codeql_check.decide_pre_push([_line(SHA_A, ZERO)], "sometimes", changed).scan


def test_blank_and_malformed_lines_are_ignored():
    decision = codeql_check.decide_pre_push(["", "garbage"], None, _changes())
    assert not decision.scan
