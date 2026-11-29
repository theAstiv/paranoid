"""Local CodeQL check: report the CodeQL alerts a branch adds over its base.

GitHub runs CodeQL default setup on every PR (python, javascript-typescript,
actions; the `default` suite = the *-code-scanning.qls suites). This script runs
the same suites locally with a pinned CodeQL bundle and prints only the results
that are not already on the base (the merge-base with origin/main), so an alert
is caught before a push instead of failing the PR's "CodeQL" check.

    python scripts/codeql_check.py                 # working tree vs origin/main
    python scripts/codeql_check.py --rules py/polynomial-redos,py/path-injection
    python scripts/codeql_check.py --commit HEAD   # a commit instead of the tree

Exit codes: 0 no new results, 1 new results, 2 tool error.

Stdlib only. The bundle (~700 MB download) and the databases live in a cache dir
outside the repo: PARANOID_CODEQL_CACHE, else %LOCALAPPDATA%\\paranoid-codeql or
~/.cache/paranoid-codeql. See CONTRIBUTING.md ("Local CodeQL check").
"""

import argparse
import hashlib
import json
import os
import platform
import posixpath
import re
import shutil
import subprocess
import sys
import tarfile
import time
import urllib.request
from collections import Counter
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path


CODEQL_VERSION = "2.27.4"
_RELEASE_URL = (
    "https://github.com/github/codeql-action/releases/download/codeql-bundle-v{version}/{asset}"
)
# SHA-256 from the release's published *.checksum.txt files (they match the
# GitHub asset digests). Pinned here so the check doesn't trust a file fetched
# from the same place as the archive.
BUNDLE_SHA256 = {
    "codeql-bundle-win64.tar.gz": (
        "d67fead75936c55a241d26c25342747b07f94664b104f719dfe291b665508c4d"
    ),
    "codeql-bundle-linux64.tar.gz": (
        "89ed56c8ec6bfccef6a0d2e7fe86da0469ca24b4db08b88016ec134b942c17a4"
    ),
    "codeql-bundle-linux-arm64.tar.gz": (
        "7dd066f805dfed19c9c4323d5f2003cd24fabd6e7304cdf799b94a84509fe92b"
    ),
    "codeql-bundle-osx64.tar.gz": (
        "cfdf539260af57a18b50e56909ed94721844a99b195a1e492a9d901aae2899e5"
    ),
}

# Default setup's languages and its `default` query suite for each.
LANGUAGE_SUITES = {
    "python": "codeql/python-queries:codeql-suites/python-code-scanning.qls",
    "javascript-typescript": (
        "codeql/javascript-queries:codeql-suites/javascript-code-scanning.qls"
    ),
    "actions": "codeql/actions-queries:codeql-suites/actions-code-scanning.qls",
}

EXIT_CLEAN = 0
EXIT_NEW_RESULTS = 1
EXIT_TOOL_ERROR = 2

ZERO_SHA = "0" * 40
_SOURCE_SUFFIXES = (".py", ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".svelte")
_HOOK_MODES = ("publish", "always")


class ToolError(Exception):
    """Anything that stops the check from producing an answer (exit 2)."""


class UnsafeArchiveError(ToolError):
    """An archive member would land outside the extraction dir."""


# ─────────────────────────────────────────────────────────────────────────────
# SARIF diffing (pure)
# ─────────────────────────────────────────────────────────────────────────────


@dataclass(frozen=True)
class Finding:
    rule_id: str
    path: str
    line: int
    message: str
    fingerprint: str

    @property
    def key(self) -> tuple[str, str, str]:
        # No line number: a result that only moved must match its baseline.
        return (self.rule_id, self.path, self.fingerprint)


def _normalize_text(text: str) -> str:
    return re.sub(r"\s+", " ", re.sub(r"\d+", "N", text)).strip()


def _rule_id(result: dict, rules: list[dict]) -> str:
    if result.get("ruleId"):
        return str(result["ruleId"])
    rule = result.get("rule") or {}
    if rule.get("id"):
        return str(rule["id"])
    index = rule.get("index", result.get("ruleIndex"))
    if isinstance(index, int) and 0 <= index < len(rules):
        return str(rules[index].get("id", "unknown"))
    return "unknown"


def result_fingerprint(rule_id: str, path: str, result: dict) -> str:
    """A line-independent identity for a result.

    CodeQL's `primaryLocationLineHash` hashes the text around the alert, not its
    line number. Without it, fall back to the snippet, then the message, with
    digits and whitespace normalized (messages embed line numbers).
    """
    partial = result.get("partialFingerprints") or {}
    if partial.get("primaryLocationLineHash"):
        return "plh:" + str(partial["primaryLocationLineHash"])
    if partial:
        return "pf:" + json.dumps(partial, sort_keys=True)
    region = _primary_region(result)
    snippet = ((region.get("snippet") or {}).get("text")) or ""
    basis = snippet if snippet.strip() else ((result.get("message") or {}).get("text") or "")
    digest = hashlib.sha256(f"{rule_id}\0{path}\0{_normalize_text(basis)}".encode()).hexdigest()
    return "fb:" + digest[:20]


def _primary_location(result: dict) -> dict:
    locations = result.get("locations") or [{}]
    return locations[0].get("physicalLocation") or {}


def _primary_region(result: dict) -> dict:
    return _primary_location(result).get("region") or {}


def _normalize_path(uri: str) -> str:
    path = uri.replace("\\", "/")
    if path.startswith("file:///"):
        path = path[len("file:///") :]
    return posixpath.normpath(path) if path else path


def parse_sarif(sarif: dict) -> list[Finding]:
    findings: list[Finding] = []
    for run in sarif.get("runs") or []:
        rules = ((run.get("tool") or {}).get("driver") or {}).get("rules") or []
        for result in run.get("results") or []:
            if result.get("suppressions"):
                continue
            rule_id = _rule_id(result, rules)
            path = _normalize_path(
                (_primary_location(result).get("artifactLocation") or {}).get("uri", "")
            )
            line = int(_primary_region(result).get("startLine") or 0)
            message = (result.get("message") or {}).get("text") or ""
            findings.append(
                Finding(
                    rule_id=rule_id,
                    path=path,
                    line=line,
                    message=" ".join(message.split()),
                    fingerprint=result_fingerprint(rule_id, path, result),
                )
            )
    return findings


def new_findings(branch: list[Finding], baseline: list[Finding]) -> list[Finding]:
    """Findings in `branch` not matched by one in `baseline` (multiset difference).

    Two identical alerts on the branch against one on the base is one new alert.
    """
    remaining = Counter(f.key for f in baseline)
    added: list[Finding] = []
    for finding in sorted(branch, key=lambda f: (f.path, f.line, f.rule_id)):
        if remaining[finding.key] > 0:
            remaining[finding.key] -= 1
        else:
            added.append(finding)
    return added


def filter_rules(findings: list[Finding], rule_ids: set[str] | None) -> list[Finding]:
    if not rule_ids:
        return findings
    return [f for f in findings if f.rule_id in rule_ids]


def format_finding(finding: Finding) -> str:
    return f"{finding.path}:{finding.line} {finding.rule_id} {finding.message}"


def exit_code_for(added: list[Finding]) -> int:
    return EXIT_NEW_RESULTS if added else EXIT_CLEAN


# ─────────────────────────────────────────────────────────────────────────────
# Safe archive extraction
# ─────────────────────────────────────────────────────────────────────────────


def _is_absolute(name: str) -> bool:
    return name.startswith("/") or re.match(r"^[A-Za-z]:", name) is not None


def _escapes(parts: list[str]) -> bool:
    """Whether a relative path, given as components, climbs above its start."""
    depth = 0
    for part in parts:
        if part == "..":
            depth -= 1
            if depth < 0:
                return True
        elif part not in ("", "."):
            depth += 1
    return False


def unsafe_member_reason(member: tarfile.TarInfo) -> str | None:
    """Why `member` must not be extracted, or None if it stays inside the dir."""
    name = member.name.replace("\\", "/")
    reason = None
    if _is_absolute(name):
        reason = "absolute path"
    elif ".." in name.split("/"):
        reason = "parent-directory component"
    elif member.isdev() or member.isfifo():
        reason = "device or fifo"
    elif member.issym() or member.islnk():
        link = member.linkname.replace("\\", "/")
        # A symlink resolves from its own directory, a hardlink from the root.
        start = name.split("/")[:-1] if member.issym() else []
        if _is_absolute(link):
            reason = "absolute link target"
        elif _escapes(start + link.split("/")):
            reason = "link target escapes the extraction dir"
    return reason


def safe_extract(archive: Path, dest: Path) -> int:
    """Extract a .tar.gz into `dest`, refusing any unsafe member. Returns member count."""
    dest.mkdir(parents=True, exist_ok=True)
    count = 0
    # Seekable mode: where symlinks can't be created (Windows without the
    # privilege) tarfile copies the target instead, which reads backwards.
    with tarfile.open(archive, mode="r:gz") as tar:
        for member in tar:
            reason = unsafe_member_reason(member)
            if reason:
                raise UnsafeArchiveError(f"refusing archive member {member.name!r}: {reason}")
            # The stdlib "data" filter is a second check of the same rules.
            tar.extract(member, dest, filter="data")
            count += 1
    return count


# ─────────────────────────────────────────────────────────────────────────────
# pre-push trigger (pure)
# ─────────────────────────────────────────────────────────────────────────────


@dataclass
class HookDecision:
    scan: bool
    reason: str
    target_sha: str | None = None
    warnings: list[str] = field(default_factory=list)


def is_source_path(path: str) -> bool:
    path = path.replace("\\", "/")
    return path.endswith(_SOURCE_SUFFIXES) or path.startswith(".github/workflows/")


def decide_pre_push(
    lines: Iterable[str],
    mode: str | None,
    changed_files: Callable[[str, str], list[str] | None],
    head_sha: str | None = None,
) -> HookDecision:
    """Decide whether a push should be scanned, from pre-push's stdin and the mode.

    `changed_files(remote_sha, local_sha)` lists the files the push changes, or
    None when git can't tell (the remote commit isn't local); None counts as a change.
    """
    warnings: list[str] = []
    mode = (mode or "publish").strip().lower()
    if mode not in _HOOK_MODES:
        warnings.append(f"unknown PARANOID_CODEQL_ON={mode!r}; using 'publish'")
        mode = "publish"

    targets: list[tuple[str, str]] = []  # (local_sha, why)
    for line in lines:
        parts = line.split()
        if len(parts) != 4:
            continue
        local_ref, local_sha, remote_ref, remote_sha = parts
        if local_sha == ZERO_SHA:
            continue  # deletion
        if local_ref.startswith("refs/tags/") or remote_ref.startswith("refs/tags/"):
            continue
        if remote_sha == ZERO_SHA:
            targets.append((local_sha, f"publishing {remote_ref}"))
            continue
        if mode == "always":
            changed = changed_files(remote_sha, local_sha)
            if changed is None or any(is_source_path(p) for p in changed):
                targets.append((local_sha, f"source changes on {remote_ref}"))

    if not targets:
        why = (
            "no new branch is being published"
            if mode == "publish"
            else "the push changes no source files"
        )
        return HookDecision(scan=False, reason=why, warnings=warnings)
    # One scan per push: prefer the checked-out commit when it is among the targets.
    shas = [sha for sha, _ in targets]
    target = head_sha if head_sha in shas else shas[0]
    reasons = "; ".join(why for _, why in targets)
    return HookDecision(scan=True, reason=reasons, target_sha=target, warnings=warnings)


# ─────────────────────────────────────────────────────────────────────────────
# Environment: cache, git, bundle
# ─────────────────────────────────────────────────────────────────────────────


def cache_dir() -> Path:
    override = os.environ.get("PARANOID_CODEQL_CACHE")
    if override:
        return Path(override).expanduser()
    if sys.platform == "win32" and os.environ.get("LOCALAPPDATA"):
        return Path(os.environ["LOCALAPPDATA"]) / "paranoid-codeql"
    base = os.environ.get("XDG_CACHE_HOME") or str(Path.home() / ".cache")
    return Path(base) / "paranoid-codeql"


def bundle_asset() -> str:
    machine = platform.machine().lower()
    if sys.platform == "win32":
        return "codeql-bundle-win64.tar.gz"
    if sys.platform == "darwin":
        return "codeql-bundle-osx64.tar.gz"
    if sys.platform.startswith("linux"):
        if machine in ("aarch64", "arm64"):
            return "codeql-bundle-linux-arm64.tar.gz"
        return "codeql-bundle-linux64.tar.gz"
    raise ToolError(f"no CodeQL bundle for platform {sys.platform}/{machine}")


def _git(repo: Path, *args: str) -> str:
    try:
        proc = subprocess.run(
            ["git", *args],  # noqa: S607 - git from PATH, as every hook does
            cwd=repo,
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError as exc:
        raise ToolError(f"git not runnable: {exc}") from exc
    if proc.returncode != 0:
        raise ToolError(f"git {' '.join(args)} failed: {proc.stderr.strip()}")
    return proc.stdout.strip()


def repo_root() -> Path:
    return Path(_git(Path.cwd(), "rev-parse", "--show-toplevel"))


def _download(url: str, out: Path, expected_sha256: str) -> None:
    out.parent.mkdir(parents=True, exist_ok=True)
    part = out.with_suffix(out.suffix + ".part")
    digest = hashlib.sha256()
    if not url.startswith("https://"):
        raise ToolError(f"refusing a non-https download: {url}")
    request = urllib.request.Request(url, headers={"User-Agent": "codeql-local-check"})  # noqa: S310
    print(f"Downloading {url}", flush=True)
    try:
        with (
            urllib.request.urlopen(request, timeout=60) as response,  # noqa: S310
            part.open("wb") as fh,
        ):
            total = int(response.headers.get("Content-Length") or 0)
            done = 0
            next_report = 100 << 20
            while chunk := response.read(1 << 20):
                fh.write(chunk)
                digest.update(chunk)
                done += len(chunk)
                if done >= next_report:
                    pct = f" ({100 * done // total}%)" if total else ""
                    print(f"  {done >> 20} MB{pct}", flush=True)
                    next_report += 100 << 20
    except OSError as exc:
        part.unlink(missing_ok=True)
        raise ToolError(f"download failed: {exc}") from exc
    if digest.hexdigest() != expected_sha256:
        part.unlink(missing_ok=True)
        raise ToolError(f"checksum mismatch for {url}: got {digest.hexdigest()}")
    part.replace(out)


def ensure_codeql(cache: Path, timings: dict[str, float]) -> Path:
    """Return the path of the pinned `codeql` binary, downloading it once."""
    home = cache / f"codeql-{CODEQL_VERSION}"
    exe = home / "codeql" / ("codeql.exe" if sys.platform == "win32" else "codeql")
    if (home / ".complete").exists() and exe.exists():
        return exe
    asset = bundle_asset()
    archive = cache / "downloads" / asset
    started = time.monotonic()
    if not archive.exists():
        _download(
            _RELEASE_URL.format(version=CODEQL_VERSION, asset=asset),
            archive,
            BUNDLE_SHA256[asset],
        )
    timings["download"] = time.monotonic() - started
    started = time.monotonic()
    staging = cache / f"codeql-{CODEQL_VERSION}.staging"
    shutil.rmtree(staging, ignore_errors=True)
    shutil.rmtree(home, ignore_errors=True)
    print(f"Extracting {archive.name} ...", flush=True)
    try:
        safe_extract(archive, staging)
    except (tarfile.TarError, OSError) as exc:
        raise ToolError(f"extracting {archive}: {exc}") from exc
    staging.replace(home)
    (home / ".complete").write_text(CODEQL_VERSION, encoding="utf-8")
    archive.unlink(missing_ok=True)
    timings["extract"] = time.monotonic() - started
    if not exe.exists():
        raise ToolError(f"bundle has no codeql binary at {exe}")
    return exe


def _run_codeql(codeql: Path, *args: str) -> str:
    env = dict(os.environ)
    if sys.platform == "win32":
        # The actions extractor's autobuild is a PowerShell script; Windows'
        # default execution policy refuses it. Process scope only: nothing
        # outside this CodeQL run is affected.
        env["PSExecutionPolicyPreference"] = "Bypass"
    proc = subprocess.run(
        [str(codeql), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
        env=env,
    )
    if proc.returncode != 0:
        tail = "\n".join((proc.stderr or proc.stdout).strip().splitlines()[-15:])
        raise ToolError(f"codeql {args[0]} {args[1] if len(args) > 1 else ''} failed:\n{tail}")
    return proc.stdout


# ─────────────────────────────────────────────────────────────────────────────
# Sources, databases, analysis
# ─────────────────────────────────────────────────────────────────────────────


def _working_tree_files(repo: Path) -> list[str]:
    """Tracked plus untracked-not-ignored files: what a push of this tree would hold."""
    out = _git(repo, "ls-files", "-z", "-co", "--exclude-standard")
    return sorted(p for p in set(out.split("\0")) if p and (repo / p).is_file())


def working_tree_key(repo: Path, files: list[str]) -> str:
    digest = hashlib.sha256()
    for rel in files:
        digest.update(rel.encode() + b"\0")
        digest.update(hashlib.sha256((repo / rel).read_bytes()).digest())
    return "w-" + digest.hexdigest()[:16]


def _stage_working_tree(repo: Path, files: list[str], dest: Path) -> None:
    shutil.rmtree(dest, ignore_errors=True)
    for rel in files:
        target = dest / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(repo / rel, target)


def _resolve_queries(codeql: Path, suite: str, rule_ids: set[str] | None) -> list[str]:
    if not rule_ids:
        return [suite]
    paths = json.loads(_run_codeql(codeql, "resolve", "queries", "--format=json", suite))
    picked = []
    for path in paths:
        text = Path(path).read_text(encoding="utf-8", errors="replace")
        match = re.search(r"@id\s+(\S+)", text)
        if match and match.group(1) in rule_ids:
            picked.append(path)
    return picked


def _queryset_tag(rule_ids: set[str] | None) -> str:
    if not rule_ids:
        return "full"
    return "r-" + hashlib.sha256(",".join(sorted(rule_ids)).encode()).hexdigest()[:10]


@dataclass
class ScanTarget:
    """One side of the comparison: a commit (via a temporary worktree) or the tree."""

    label: str  # "baseline" / "branch": the database slot
    key: str  # cache key of the source content
    commit: str | None  # None = working tree


def _db_lang_dir(cluster: Path, language: str) -> Path:
    direct = cluster / language
    if direct.exists():
        return direct
    alias = {"javascript-typescript": "javascript"}.get(language, language)
    return cluster / alias


def scan(
    codeql: Path,
    repo: Path,
    cache: Path,
    target: ScanTarget,
    languages: list[str],
    rule_ids: set[str] | None,
    timings: dict[str, float],
) -> list[Finding]:
    """Findings for `target`, from cached SARIF where possible."""
    sarif_dir = cache / "sarif"
    sarif_dir.mkdir(parents=True, exist_ok=True)
    tag = _queryset_tag(rule_ids)

    def cached_sarif(language: str) -> Path | None:
        for candidate in (tag, "full"):
            path = sarif_dir / f"{target.key}-{language}-{candidate}.sarif"
            if path.exists():
                return path
        return None

    missing = [lang for lang in languages if cached_sarif(lang) is None]
    if missing:
        cluster = cache / "db" / target.label
        cluster.parent.mkdir(parents=True, exist_ok=True)
        key_file = cache / "db" / f"{target.label}.key"
        db_key = f"{target.key} {','.join(sorted(languages))}"
        have_db = (
            key_file.exists()
            and key_file.read_text(encoding="utf-8").strip() == db_key
            and all(_db_lang_dir(cluster, lang).exists() for lang in languages)
        )
        if not have_db:
            _build_database(codeql, repo, cache, target, languages, cluster, timings)
            key_file.write_text(db_key, encoding="utf-8")
        else:
            print(f"Reusing cached {target.label} database ({target.key})", flush=True)
        started = time.monotonic()
        for language in missing:
            queries = _resolve_queries(codeql, LANGUAGE_SUITES[language], rule_ids)
            out = sarif_dir / f"{target.key}-{language}-{tag}.sarif"
            if not queries:
                out.write_text(json.dumps({"runs": []}), encoding="utf-8")
                continue
            print(f"Analyzing {target.label} {language} ...", flush=True)
            _run_codeql(
                codeql,
                "database",
                "analyze",
                str(_db_lang_dir(cluster, language)),
                *queries,
                "--format=sarif-latest",
                f"--output={out}",
                "--threads=0",
                "--no-print-diagnostics-summary",
                "--no-print-metrics-summary",
            )
        timings[f"{target.label} analysis"] = time.monotonic() - started
    else:
        print(f"Using cached {target.label} results ({target.key})", flush=True)

    findings: list[Finding] = []
    for language in languages:
        path = cached_sarif(language)
        assert path is not None
        findings.extend(parse_sarif(json.loads(path.read_text(encoding="utf-8"))))
    return filter_rules(findings, rule_ids)


def _build_database(
    codeql: Path,
    repo: Path,
    cache: Path,
    target: ScanTarget,
    languages: list[str],
    cluster: Path,
    timings: dict[str, float],
) -> None:
    started = time.monotonic()
    src = cache / "tmp" / f"src-{target.label}"
    worktree_added = False
    shutil.rmtree(src, ignore_errors=True)
    src.parent.mkdir(parents=True, exist_ok=True)
    try:
        if target.commit:
            _git(repo, "worktree", "add", "--detach", "--force", str(src), target.commit)
            worktree_added = True
        else:
            _stage_working_tree(repo, _working_tree_files(repo), src)
        print(f"Building {target.label} database ({', '.join(languages)}) ...", flush=True)
        shutil.rmtree(cluster, ignore_errors=True)
        _run_codeql(
            codeql,
            "database",
            "create",
            str(cluster),
            "--db-cluster",
            f"--language={','.join(languages)}",
            f"--source-root={src}",
            "--overwrite",
            "--threads=0",
        )
    finally:
        if worktree_added:
            try:
                _git(repo, "worktree", "remove", "--force", str(src))
            except ToolError as exc:
                print(f"warning: {exc}", file=sys.stderr)
            _git(repo, "worktree", "prune")
        shutil.rmtree(src, ignore_errors=True)
    timings[f"{target.label} db"] = time.monotonic() - started


# ─────────────────────────────────────────────────────────────────────────────
# CLI
# ─────────────────────────────────────────────────────────────────────────────


def _parse_args(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--base", default="origin/main", help="base ref (default origin/main)")
    parser.add_argument("--rules", help="comma-separated query ids to run, e.g. py/path-injection")
    parser.add_argument("--languages", default=",".join(LANGUAGE_SUITES), help="default: all")
    parser.add_argument("--commit", help="scan this commit instead of the working tree")
    parser.add_argument("--refresh-baseline", action="store_true", help="rebuild the baseline")
    parser.add_argument("--no-baseline", action="store_true", help="report every result")
    parser.add_argument(
        "--pre-push",
        action="store_true",
        help="hook mode: read pre-push stdin and decide whether to scan",
    )
    return parser.parse_args(argv)


def _changed_files_fn(repo: Path) -> Callable[[str, str], list[str] | None]:
    def changed(remote_sha: str, local_sha: str) -> list[str] | None:
        try:
            return _git(repo, "diff", "--name-only", remote_sha, local_sha).splitlines()
        except ToolError:
            return None

    return changed


def run(args: argparse.Namespace) -> int:
    started = time.monotonic()
    timings: dict[str, float] = {}
    repo = repo_root()
    commit = args.commit

    if args.pre_push:
        if os.environ.get("SKIP_CODEQL") == "1":
            print("codeql: SKIP_CODEQL=1, not scanning")
            return EXIT_CLEAN
        head = _git(repo, "rev-parse", "HEAD")
        decision = decide_pre_push(
            sys.stdin.read().splitlines(),
            os.environ.get("PARANOID_CODEQL_ON"),
            _changed_files_fn(repo),
            head_sha=head,
        )
        for warning in decision.warnings:
            print(f"codeql: warning: {warning}", file=sys.stderr)
        if not decision.scan:
            print(f"codeql: not scanning ({decision.reason})")
            return EXIT_CLEAN
        print(f"codeql: scanning {decision.target_sha[:12]} ({decision.reason})")
        commit = decision.target_sha

    languages = [lang.strip() for lang in args.languages.split(",") if lang.strip()]
    unknown = [lang for lang in languages if lang not in LANGUAGE_SUITES]
    if unknown:
        raise ToolError(f"unknown languages: {', '.join(unknown)}")
    rule_ids = {r.strip() for r in args.rules.split(",") if r.strip()} if args.rules else None

    cache = cache_dir()
    cache.mkdir(parents=True, exist_ok=True)
    codeql = ensure_codeql(cache, timings)

    if commit:
        sha = _git(repo, "rev-parse", f"{commit}^{{commit}}")
        branch = ScanTarget("branch", f"c-{sha}", sha)
    else:
        branch = ScanTarget("branch", working_tree_key(repo, _working_tree_files(repo)), None)
    branch_findings = scan(codeql, repo, cache, branch, languages, rule_ids, timings)

    if args.no_baseline:
        added = branch_findings
        base_label = "no baseline"
    else:
        base_sha = _git(repo, "merge-base", args.base, commit or "HEAD")
        base_label = f"{args.base} merge-base {base_sha[:12]}"
        baseline = ScanTarget("baseline", f"c-{base_sha}", base_sha)
        if args.refresh_baseline:
            for stale in (cache / "sarif").glob(f"{baseline.key}-*.sarif"):
                stale.unlink()
            (cache / "db" / "baseline.key").unlink(missing_ok=True)
        base_findings = scan(codeql, repo, cache, baseline, languages, rule_ids, timings)
        added = new_findings(branch_findings, base_findings)

    timings["total"] = time.monotonic() - started
    print()
    for finding in added:
        print(format_finding(finding))
    print(
        f"\ncodeql {CODEQL_VERSION}: {len(added)} new result(s) vs {base_label} "
        f"({len(branch_findings)} on the branch)"
    )
    print("timings: " + ", ".join(f"{name} {secs:.1f}s" for name, secs in timings.items()))
    return exit_code_for(added)


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)
    try:
        return run(args)
    except ToolError as exc:
        print(f"codeql check error: {exc}", file=sys.stderr)
        return EXIT_TOOL_ERROR
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"codeql check error: {type(exc).__name__}: {exc}", file=sys.stderr)
        return EXIT_TOOL_ERROR


if __name__ == "__main__":
    sys.exit(main())
