"""Shared test fixtures for the paranoid test suite."""

import tempfile
from pathlib import Path
from unittest.mock import AsyncMock, patch

import aiosqlite
import pytest

import backend.security.rate_limit as _rl
from backend.db.connection import db
from backend.db.schema import init_database_with_connection
from backend.models.enums import Framework
from tests.fixtures.db import close_reader_pool, open_reader_pool
from tests.fixtures.pipeline import make_stride_threats
from tests.mock_provider import MockProvider


@pytest.fixture
async def test_db():
    """Create a fresh temporary database per test via connection manager.

    Opens a real aiosqlite connection with foreign keys enabled and tables
    created, plus a pool of read-only readers, but skips sqlite-vec extension
    loading (tests/test_vectors_project_scope.py has its own fixture for it).
    Sets the singleton ConnectionManager state directly.
    """
    with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as f:
        db_path = f.name

    # Reset manager state in case a previous test left it initialized
    for leftover in (db._connection, db._tx_connection):
        if leftover is not None:
            await leftover.close()
    db._connection = None
    db._tx_connection = None
    db._initialized = False
    db._db_path = None

    # Open real connection, skip extension loading. WAL and busy_timeout as in
    # ConnectionManager.initialize: db.writer() opens a second read-write
    # connection, and without them the two fail with "database is locked".
    conn = await aiosqlite.connect(db_path)
    conn.row_factory = aiosqlite.Row
    await conn.execute("PRAGMA journal_mode = WAL;")
    await conn.execute("PRAGMA busy_timeout = 5000;")
    await conn.execute("PRAGMA foreign_keys = ON;")
    await conn.commit()
    await init_database_with_connection(conn)

    # Set manager state manually, with real read-only readers so a read through
    # db.reader() only sees committed rows, as in the app.
    db._connection = conn
    db._db_path = db_path
    db._initialized = True
    db._reader_pool = await open_reader_pool(db_path)

    yield db_path

    # Cleanup
    await close_reader_pool(db._reader_pool)
    for leftover in (db._connection, db._tx_connection):
        if leftover is not None:
            await leftover.close()
    db._connection = None
    db._tx_connection = None
    db._initialized = False
    db._db_path = None
    db._reader_pool = None
    for suffix in ("", "-wal", "-shm"):
        Path(db_path + suffix).unlink(missing_ok=True)


@pytest.fixture
def mock_provider() -> MockProvider:
    """MockProvider configured for STRIDE framework."""
    return MockProvider(framework=Framework.STRIDE)


@pytest.fixture
def mock_provider_maestro() -> MockProvider:
    """MockProvider configured for MAESTRO framework."""
    return MockProvider(framework=Framework.MAESTRO)


@pytest.fixture
def stride_threats():
    """Pre-built STRIDE threats fixture."""
    return make_stride_threats()


@pytest.fixture(autouse=True)
def reset_rate_limit_buckets():
    """Clear all rate-limit buckets before every test.

    Without this, the pipeline_rate_limit bucket (5/60s) fills up across
    tests that call POST /run, causing later tests to receive 429 instead of
    the expected response.
    """
    _rl._reset_for_tests()
    yield
    _rl._reset_for_tests()


@pytest.fixture(autouse=True)
def mock_load_seeds():
    """Suppress fastembed model download during FastAPI lifespan in all tests.

    TestClient(app) triggers the lifespan which calls load_all_seeds() →
    embed_text() → get_embedding_model() → HuggingFace download. This hangs
    indefinitely in CI (no internet access). Patching load_all_seeds to a
    no-op prevents the download while leaving all other lifespan logic intact.
    """
    with patch("backend.main.load_all_seeds", new=AsyncMock(return_value=None)):
        yield


@pytest.fixture(autouse=True)
def isolated_deps_cache(request, tmp_path_factory, monkeypatch):
    """Point DEPS_CACHE_DIR at a fresh temp directory for every test.

    Tests that stub out the registry (e.g. a fake `resolve_npm`) still run
    `analyze_package`'s real cache writes, so without this every run left
    fake `pkg0@1.0.0`-style metadata in the developer's real
    `data/deps_cache/_resolved/`, where an offline run would trust it.
    Skipped for tests marked `live`, which manage the cache themselves.
    """
    if request.node.get_closest_marker("live"):
        yield
        return
    from backend.config import settings

    monkeypatch.setattr(settings, "deps_cache_dir", str(tmp_path_factory.mktemp("deps_cache")))
    yield


def _mock_technique_embed(text: str) -> list[float]:
    """Deterministic hash-based embedding, mirrors tests/test_dedup.py's.

    Must match bge-small's 384 dimensions: seeds/techniques/*.json carries
    real precomputed 384-dim embeddings (scripts/build_techniques.py), and
    cosine_similarity's zip(..., strict=True) raises ValueError on a
    length mismatch against a mocked threat embedding of any other size.
    """
    import hashlib

    h = hashlib.md5(text.encode()).hexdigest()
    base = [int(c, 16) / 15.0 for c in h]
    return (base * 12)[:384]


@pytest.fixture(autouse=True)
def mock_technique_embeddings(request):
    """Suppress fastembed model download from the map_techniques pipeline step.

    PipelineRunner.run() calls map_threat_techniques() unconditionally on
    every cumulative threat, which embeds any llm/seeded-sourced threat via
    backend.rules.techniques.embed_text() → the same HuggingFace-download
    hang mock_load_seeds exists to prevent.

    Skipped for tests marked `live` (tests/live/test_attack_mapping_golden.py)
    — those explicitly want the real model to measure real precision, and
    mocking it there silently produced an empty result instead of a
    meaningful (if noisy) one, since the mocked threat vector has nothing in
    common with the catalog's real precomputed embeddings.
    """
    if request.node.get_closest_marker("live"):
        yield
        return
    with patch("backend.rules.techniques.embed_text", side_effect=_mock_technique_embed):
        yield


@pytest.fixture(autouse=True)
def mock_review_carry_embeddings(request):
    """Suppress fastembed model download when a run's COMPLETE carries review
    decisions (backend/db/review_carry.py matches the new threats to the last
    version's by embedding). Identical text embeds identically, as with the
    real model. Skipped for tests marked `live`.
    """
    if request.node.get_closest_marker("live"):
        yield
        return
    with patch("backend.db.review_carry._embed", side_effect=_mock_technique_embed):
        yield
