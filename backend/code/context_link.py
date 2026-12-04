"""Code context from context-link's ``extract`` command.

context-link (a Go binary) indexes a repository incrementally, ranks its symbols
against a few queries and prints one JSON document (``schema_version`` 2): the
HTTP routes, the best files packed into a byte budget (with symbol line numbers
and direct dependencies) and index health. One subprocess call replaces the
MCP session and three-tier funnel this module's predecessor ran.

Any failure raises ``CodeContextUnavailable``. Code context is optional input:
callers log the error and run the pipeline without it.
"""

import asyncio
import contextlib
import hashlib
import json
import logging
import os
import shutil
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ValidationError

from backend.config import settings
from backend.models.extended import CodeContext, CodeDependency, CodeFile, CodeRoute, CodeSymbol
from backend.sources.manager import subprocess_env


logger = logging.getLogger(__name__)

SCHEMA_VERSION = 2
DEFAULT_MAX_BYTES = 50_000
# The first extract on a repo (or after a restart wiped the index) is a full
# index; ~20 s for 350 files, minutes for a large monorepo.
DEFAULT_TIMEOUT_SECONDS = 300.0
# The description becomes one --query. Embeddings dilute over long text, and
# Windows caps a command line at 32,767 characters.
_MAX_QUERY_CHARS = 2000
_MAX_ERROR_CHARS = 300
_REPO_ROOT = Path(__file__).resolve().parent.parent.parent


class CodeContextUnavailable(Exception):  # noqa: N818 - reads as a state, like TimeoutError
    """context-link could not produce code context; run without it."""


class ContextLinkNotFoundError(CodeContextUnavailable):
    """No context-link binary was found."""


# The extract JSON as context-link prints it. Go encodes a nil slice as null,
# so every list is optional here and normalised when mapped onto CodeContext.
class _RawSymbol(BaseModel):
    name: str
    kind: str = ""
    start_line: int = 0
    end_line: int = 0
    dependencies: list[CodeDependency] | None = None


class _RawFile(BaseModel):
    path: str
    tier: str | None = None
    symbols: list[_RawSymbol] | None = None
    content: str = ""


class _RawIndex(BaseModel):
    files_discovered: int = 0
    files_indexed: int = 0
    symbols: int = 0
    parse_failures: list[Any] | None = None


class _RawExtract(BaseModel):
    schema_version: int
    repository: str = ""
    index: _RawIndex = _RawIndex()
    entry_points: list[CodeRoute] | None = None
    files: list[_RawFile] | None = None
    warnings: list[str] | None = None


def resolve_context_link_binary(explicit: str | None = None) -> str | None:
    """Find the context-link binary: explicit or CONTEXT_LINK_BINARY → ./bin/ → PATH.

    ``./bin/`` is the source checkout's own directory, never the current
    directory (the image installs the package, so its ``/app/bin`` is found on
    PATH instead): ``paranoid run --code`` inside an untrusted checkout
    must not execute that checkout's ``bin/context-link``.
    """
    configured = (settings.context_link_binary if explicit is None else explicit).strip()
    if configured:
        if Path(configured).is_file():
            return configured
        logger.warning("context-link binary not found at %s; trying ./bin/ and PATH", configured)
    for name in ("context-link", "context-link.exe"):
        candidate = _REPO_ROOT / "bin" / name
        if candidate.is_file():
            return str(candidate)
    return shutil.which("context-link")


def code_index_db_for(project_root: str | Path, deps_cache_dir: str | Path) -> Path:
    """Index DB for a local repo: ``<data>/code_index/<hash of its path>.db``.

    ``<data>`` is the parent of ``DEPS_CACHE_DIR`` (``./data`` by default). Keeping
    the index out of the repo is BB-121: context-link's default is
    ``.context-link.db`` in the project root.
    """
    key = os.path.normcase(str(Path(project_root).resolve()))
    digest = hashlib.sha256(key.encode("utf-8")).hexdigest()[:16]
    return Path(deps_cache_dir).resolve().parent / "code_index" / f"{digest}.db"


def _last_error_line(stderr: bytes) -> str:
    """The most useful line of context-link's stderr (its ``Error: …`` line if any)."""
    lines = [line.strip() for line in stderr.decode("utf-8", "replace").splitlines()]
    lines = [line for line in lines if line]
    if not lines:
        return ""
    error_lines = [line for line in lines if line.startswith("Error:")]
    return (error_lines or lines)[-1][:_MAX_ERROR_CHARS]


async def _run_extract(
    args: list[str], cwd: Path, timeout_seconds: float
) -> tuple[int, bytes, bytes]:
    """Run context-link; kill it on a timeout or when the caller is cancelled."""
    try:
        proc = await asyncio.create_subprocess_exec(
            *args,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            # Its own minimal environment: no provider keys or server secrets (#227).
            env=subprocess_env(),
            cwd=str(cwd),
        )
    except OSError as exc:
        raise CodeContextUnavailable(f"could not start context-link: {exc}") from exc
    try:
        stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=timeout_seconds)
    except TimeoutError:
        raise CodeContextUnavailable(f"context-link extract timed out after {timeout_seconds:g}s")
    finally:
        if proc.returncode is None:
            with contextlib.suppress(ProcessLookupError):
                proc.kill()
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(proc.wait(), timeout=5.0)
    return proc.returncode or 0, stdout, stderr


def _parse_output(stdout: bytes) -> _RawExtract:
    try:
        data = json.loads(stdout)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise CodeContextUnavailable(f"context-link printed invalid JSON: {exc}") from exc
    version = data.get("schema_version") if isinstance(data, dict) else None
    if version != SCHEMA_VERSION:
        logger.warning(
            "context-link extract printed schema_version %r; this Paranoid reads %d. "
            "Install context-link 1.5.x (CONTEXT_LINK_BINARY).",
            version,
            SCHEMA_VERSION,
        )
        raise CodeContextUnavailable(
            f"unsupported context-link output (schema_version {version!r}, "
            f"expected {SCHEMA_VERSION}); install context-link 1.5.x"
        )
    try:
        return _RawExtract.model_validate(data)
    except ValidationError as exc:
        raise CodeContextUnavailable(
            f"unexpected context-link output: {exc.error_count()} invalid field(s)"
        ) from exc


def _to_code_context(raw: _RawExtract, repository: str, max_bytes: int) -> CodeContext:
    """Map the extract JSON onto CodeContext, holding the content total to ``max_bytes``.

    context-link already packs to ``--budget-bytes``; the check here keeps the
    cap a guarantee rather than a request.
    """
    files: list[CodeFile] = []
    used = 0
    dropped = 0
    for raw_file in raw.files or []:
        size = len(raw_file.content.encode("utf-8"))
        if not raw_file.content or used + size > max_bytes:
            dropped += 1
            continue
        used += size
        files.append(
            CodeFile(
                path=raw_file.path,
                content=raw_file.content,
                tier=raw_file.tier if raw_file.tier in ("code", "skeleton") else None,
                symbols=[
                    CodeSymbol(
                        name=sym.name,
                        kind=sym.kind,
                        start_line=sym.start_line,
                        end_line=sym.end_line,
                        dependencies=sym.dependencies or [],
                    )
                    for sym in raw_file.symbols or []
                ],
            )
        )
    if dropped:
        logger.info("Dropped %d empty or over-budget context-link file(s)", dropped)
    return CodeContext(repository=repository, files=files, routes=raw.entry_points or [])


async def extract_code_context(
    project_root: str | Path,
    *,
    db_path: str | Path,
    query: str,
    max_bytes: int = DEFAULT_MAX_BYTES,
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
    binary: str | None = None,
    repository: str | None = None,
) -> CodeContext:
    """Index ``project_root`` incrementally and extract a budgeted code context.

    Args:
        project_root: Repository to read.
        db_path: context-link index DB. Always explicit, so nothing is written
            into the repository (BB-121). A second index run on the same DB
            waits on context-link's ``<db>.lock``.
        query: Usually the system description; ``--profile threat-model`` adds
            five security queries and boosts route handlers.
        max_bytes: Cap on the summed size of the files' content.
        timeout_seconds: Wall-clock limit for the subprocess, index step included.
        binary: context-link binary; resolved by ``resolve_context_link_binary``
            when None.
        repository: Name shown to the LLM; defaults to the repo directory's name.

    Raises:
        ContextLinkNotFoundError: no binary.
        CodeContextUnavailable: the run failed, timed out, or printed output
            this version can't read.
    """
    cl_binary = binary or resolve_context_link_binary()
    if cl_binary is None:
        raise ContextLinkNotFoundError(
            "context-link binary not found; set CONTEXT_LINK_BINARY or put it in ./bin/"
        )
    root = Path(project_root).resolve()
    if not root.is_dir():
        raise CodeContextUnavailable(f"code path is not a directory: {root}")
    db = Path(db_path).resolve()
    db.parent.mkdir(parents=True, exist_ok=True)

    args = [
        cl_binary,
        "extract",
        "--project-root",
        str(root),
        "--db-path",
        str(db),
        "--profile",
        "threat-model",
        "--budget-bytes",
        str(max_bytes),
        "--log-level",
        "warn",
    ]
    text = " ".join(query.split())[:_MAX_QUERY_CHARS]
    if text:
        # The = form: a description starting with "-" must not parse as a flag.
        args.append(f"--query={text}")

    # Run from the index's directory, not the repo: context-link reads
    # .context-link.yaml from its working directory, and a cloned repo's copy
    # could point it at an ONNX runtime library to load.
    rc, stdout, stderr = await _run_extract(args, cwd=db.parent, timeout_seconds=timeout_seconds)
    if rc != 0:
        reason = _last_error_line(stderr) or "no error output"
        if rc == 2:
            raise CodeContextUnavailable(f"context-link has no usable index (exit 2): {reason}")
        raise CodeContextUnavailable(f"context-link extract failed (exit {rc}): {reason}")

    raw = _parse_output(stdout)
    failures = len(raw.index.parse_failures or [])
    if failures:
        logger.warning("context-link could not parse %d file(s) in %s", failures, root)
    for warning in raw.warnings or []:
        logger.info("context-link: %s", warning)

    context = _to_code_context(raw, repository or raw.repository or root.name, max_bytes)
    logger.info(
        "Extracted %d files and %d routes (%d bytes) from %s",
        len(context.files),
        len(context.routes),
        sum(len(f.content.encode("utf-8")) for f in context.files),
        root,
    )
    return context
