# Testing and CI/CD Guide

This document explains the testing automation setup for the Paranoid project.

## 🎯 Quick Start

```bash
# Install dev dependencies
pip install -e ".[dev]"

# Run all tests
python scripts/run_tests.py

# Run tests in fast mode (skip slow tests)
python scripts/run_tests.py --fast

# Run only linting
python scripts/run_tests.py --lint

# Run only tests
python scripts/run_tests.py --tests
```

## 📋 Test Scripts Overview

### 1. `scripts/run_tests.py` - Fast Test Runner

**Purpose:** Quick validation during development and in Git hooks.

**Features:**
- Runs ruff linting and formatting checks
- Runs pytest test suite
- Fast mode (`--fast`) for quick feedback
- Colored output for easy reading

**Usage:**
```bash
python scripts/run_tests.py           # Full validation
python scripts/run_tests.py --fast    # Fast mode (skip slow tests)
python scripts/run_tests.py --lint    # Only linting
python scripts/run_tests.py --tests   # Only tests
```

### 2. `scripts/build_test.py` - Pre-Release Validation

**Purpose:** Comprehensive validation before GitHub releases.

**Features:**
- Version consistency check
- Full test suite
- Code quality checks
- PyPI package build + validation
- Binary build (PyInstaller)
- Binary smoke test
- Dependency verification
- Install test in fresh virtualenv

**Usage:**
```bash
python scripts/build_test.py
# or
./scripts/build-test.sh   # Linux/Mac
scriptsuild-test.bat    # Windows
```

**When to use:** Before tagging a release or pushing to main.

## 🪝 Git Hooks (Local Validation)

Git hooks automatically run tests before commits and pushes.

### Installation

**Linux/macOS:**
```bash
./scripts/install-hooks.sh
```

**Windows:**
```bash
scripts\install-hooks.bat
```

Both call `python scripts/install_hooks.py`, which you can also run directly (`--uninstall` removes the hooks).

### What Gets Installed

1. **pre-commit hook**
   - Runs before every `git commit`
   - Executes: `python scripts/run_tests.py --fast`
   - Fast tests only (< 30 seconds)
   - Bypass with: `git commit --no-verify`

2. **pre-push hook**
   - Runs before every `git push`
   - Executes: `python scripts/run_tests.py`, then `python scripts/codeql_check.py --pre-push`
   - Full test suite, then the local CodeQL check when the push publishes a new branch (or on every source-changing push with `PARANOID_CODEQL_ON=always`). The CodeQL step blocks only on alerts new over `origin/main`; see CONTRIBUTING.md "Local CodeQL check"
   - Bypass with: `git push --no-verify` (everything) or `SKIP_CODEQL=1 git push` (CodeQL only)

### Hook Behavior

```bash
# Normal commit - runs fast tests
git commit -m "Fix bug"
# → Runs linting + fast tests

# Commit with --no-verify - skips tests
git commit --no-verify -m "WIP: testing"
# → Skips all checks

# Normal push - runs full tests
git push origin main
# → Runs linting + full test suite

# Push with --no-verify - skips tests
git push --no-verify
# → Skips all checks (use sparingly!)
```

## 🚀 GitHub Actions (CI/CD)

### 1. CI Workflow (`.github/workflows/ci.yml`)

**Triggers:**
- Push to `main`
- Pull requests to `main`

**Concurrency:** cancels in-progress runs for the same ref on rapid pushes.

**Jobs (8 total):**

| Job | Needs | What it does |
|-----|-------|-------------|
| `lint` | — | `ruff check` + `ruff format --check` on `backend/`, `cli/`, `tests/` |
| `test` | `lint` | `pytest` excluding E2E test (requires live LLM + context-link binary) |
| `build-check` | — | `python -m build` + `twine check` |
| `frontend-test` | — | `npm ci && npm test` (Vitest) |
| `frontend-build` | — | `npm ci && npm run build`; uploads `frontend/dist/` artifact (1 day) |
| `action-version-sync` | — | Asserts `ARG PARANOID_VERSION` in `action/Dockerfile` matches `pyproject.toml` version |
| `action-docker-build` | `action-version-sync` | Builds `action/` Docker image (no push) to catch Dockerfile/entrypoint regressions |
| `docker` | `frontend-test`, `frontend-build` | Builds `--target frontend-builder` (hard fail); then builds full multi-stage image |

**Notes:**
- `tests/test_pipeline_e2e.py` is excluded from the `test` job — it requires a live LLM provider and the `context-link` binary, neither of which are present in CI runners. It is also marked `live`, so it only runs with `-m live`: on the direct Anthropic API by default (`ANTHROPIC_API_KEY`), or on any provider via `BENCH_LIVE_MODEL` / `BENCH_LIVE_PROVIDER` (e.g. `BENCH_LIVE_MODEL=SONNET_55 pytest -m live tests/test_pipeline_e2e.py -v -rs` for Bedrock; see `tests/live/_provider.py`)
- The Docker `frontend-builder` stage build also validates Dockerfile syntax across all stages
- The full Docker build includes the `context-link` binary download from GitHub Releases; if that URL becomes unreachable, update `CONTEXT_LINK_VERSION` in the Dockerfile
- **`action-docker-build`** builds a local wheel from the checkout via `build-contexts: wheels-ctx=dist`, so it never depends on PyPI — version-bump PRs go green before the release is published

### 2. Release Workflow (`.github/workflows/release.yml`)

**Triggers:**
- Git tag push: `v*.*.*` (e.g., `v1.2.1`)

**What it does:**
- **Build binaries:**
  - Linux (x86_64)
  - macOS (arm64)
  - Windows (x64)
  - Tests each binary with `--help` and `version`

- **Build PyPI packages:**
  - Wheel (`.whl`)
  - Source distribution (`.tar.gz`)
  - Validates with `twine check`

- **Publish to PyPI:**
  - Uses trusted publishing (OIDC)
  - Requires PyPI environment configured in repo settings

- **Create GitHub Release:**
  - Attaches all binaries
  - Attaches PyPI packages
  - Extracts changelog from CHANGELOG.md
  - Marks as non-draft, non-prerelease

**Artifact names:**
```
paranoid-linux-x64
paranoid-macos-arm64
paranoid-windows-x64.exe
paranoid_cli-1.2.1-py3-none-any.whl
paranoid_cli-1.2.1.tar.gz
```

## 📊 Test Coverage

The per-category counts below go stale fast — get an exact current count with:

```bash
pytest --collect-only -q | tail -1          # backend
cd frontend && npx vitest run --reporter=dot 2>&1 | tail -5   # frontend
```

As of the Week 5a merge (2026-10-07): **2,070 passed, 7 skipped** backend (default `-m "not live"` selection), **591/591** frontend (Vitest). Backend coverage spans the pipeline nodes (including `attack_mapping`/`map_techniques` and CVSS scoring), all four providers (Anthropic/OpenAI/Ollama/Bedrock), the dependency capability engine (`backend/deps/`), exports (Markdown/PDF/SARIF, including ATT&CK tags and CVSS `security-severity`), routes/API, seeds integrity, sources manager, and security/auth.

### Opt-in `live` tests

Tests marked `@pytest.mark.live` hit real network/APIs and are **excluded by default** (`addopts = -m "not live"` in `pyproject.toml`). Run them explicitly with `pytest -m live`:

- `tests/live/test_deps_benchmark.py` + `tests/live/test_deps_pipeline_live.py`: dependency engine — real npm registry resolution + GitHub source fetch + a real Semgrep scan (requires `semgrep` on `PATH` — `pip install semgrep`) against `examples/arsenal-deps/`
- `tests/live/test_pipeline_live.py`: real pipeline runs against the **Anthropic** API only (needs `ANTHROPIC_API_KEY`); not run in CI. There's no equivalent live suite for OpenAI/Ollama/Bedrock yet
- `tests/live/test_attack_mapping_golden.py`: the ATT&CK/ATLAS golden-set precision check (embedding-based, needs `fastembed`'s model cached but no network once warm)

On Windows, run the dependency-engine rule fixtures via `pytest tests/test_deps_rules.py` rather than invoking `semgrep --test` directly — concurrent Semgrep invocations racing on the same `settings.yml` is a real failure mode on that platform.

### Test modules added in v1.5.0

Four new test modules cover the Docker UX and code-source features:

**`tests/test_security_source_key.py`** — Fernet key derivation and encryption
- PBKDF2 path (CONFIG_SECRET env var)
- File-fallback path (writable data dir, no env var)
- No key material available → `SourceKeyUnavailableError`
- Wrong key → `PATDecryptionError`
- Key-source switch detection → 409-mapped error

**`tests/test_sources_manager.py`** — Git clone + index lifecycle
- Full `queued → cloning → indexing → ready` event sequence
- Re-index overwrites clone dir cleanly
- PAT scrubbed from `last_index_error` before persisting
- PAT never appears in any SSE event payload
- Concurrent re-index while lock held → 409
- Auth failure detection across git 2.35 / 2.40 / 2.45 stderr formats
- Host allowlist: built-in hosts pass, non-listed hosts rejected, `ADDITIONAL_GIT_HOSTS` exact-match
- Hex SHA ref triggers full clone (no `--depth 1`)
- Resolved SHA hex-validated before storing (tag names produce `None`)

**`tests/test_routes_sources.py`** — HTTP layer for `/api/sources`
- `GET /api/sources` empty list and populated list
- `POST /api/sources` creates row + schedules background task
- Duplicate URL + ref returns 409 (UNIQUE constraint)
- PAT submitted with no key material → 409
- `POST /api/sources/{id}/reindex` → 202; locked source → 409
- `DELETE /api/sources/{id}` removes row + clone dir
- SSE stream closes cleanly on client disconnect without killing background task

**`tests/test_routes_run_code_source.py`** — `code_source_id` in `POST /api/models/{id}/run`
- Unknown `code_source_id` → 422 before SSE stream opens
- Non-ready source (e.g. `cloning`) → 422 with status in detail
- Whitespace-only `code_source_id` normalised to empty (pipeline runs without code context)
- Ready source + successful extraction → SSE emits `summarize_code` started/completed events with source name
- Extraction raises `RuntimeError` → SSE emits `summarize_code` failed event; pipeline continues
- `ContextLinkNotFoundError` → SSE emits failed event with "context-link binary not found"
- `tests/test_code_context_link.py` runs `backend/code/context_link.py` against a fake `context-link` (a script printing context-link v1.5.0's golden `extract` JSON, `tests/fixtures/context_link/`): parsing, flags, the byte cap, and each failure (missing binary, timeout, non-zero exit, wrong `schema_version`, bad JSON). `CONTEXT_LINK_BINARY=<real 1.5.x binary>` also runs one test against the real binary

## 🔍 Test Types

### Unit Tests
- Test individual functions/classes in isolation
- Fast (< 0.1s per test)
- Mock external dependencies
- Example: `test_models.py`, `test_dedup.py`

### Integration Tests
- Test multiple components together
- Slower (0.1-1s per test)
- May use real SQLite, real file I/O
- Example: `test_pipeline_nodes.py`, `test_db_crud.py`

### CLI Tests
- Test CLI commands end-to-end
- Use temporary directories
- Example: `test_cli_run_code.py`, `test_cli_run_diagram.py`

### Slow Tests (marked with `@pytest.mark.slow`)
- Integration tests requiring external services
- A real context-link binary
- Currently skipped in `--fast` mode

### Visual baseline (Playwright, local only)

Screenshots of six pages (Home, the New Model wizard, Results, Review, Review Context, Settings)
compared against committed baselines in `frontend/visual/__screenshots__/`. It is the gate for
UI-wide changes such as the Tailwind 4 upgrade (plan D11) and palette edits.

```bash
cd frontend
npx playwright install --only-shell chromium   # once per machine
npm run test:visual                            # builds, serves on :5180, compares
npm run test:visual:update                     # rewrite baselines after an intended change
```

- **No backend.** `vite preview` serves a fresh build, and every `/api` and `/health` call is
  answered from `frontend/visual/fixtures.js` (shapes captured from a real rule-engine-only run,
  then given fixed ids and timestamps). A call missing from the fixtures fails the test and names
  the call, rather than screenshotting an error state. This is more deterministic than a seeded
  database: no embedding model, no rule-engine run, no server-generated ids or times.
- **Determinism:** fixed 1440×900 viewport at scale 1, UTC, `en-US`, `prefers-reduced-motion`, the
  page clock frozen at 2026-11-29T12:00Z, all CSS animations, transitions and the caret switched
  off, fonts awaited (`document.fonts.ready`; IBM Plex is bundled by `@fontsource`), and anything
  that looks like a date or a relative time masked.
- **Tolerance:** a per-pixel `threshold` of 0.05 and **zero** differing pixels. Playwright's default
  (0.2) let the whole BB-103 palette change through; 0.05 fails all six pages on it, and exact
  matching (0) flaked on anti-aliased edges of the wizard's scrolling step rail.
- **Windows only.** The baselines are `*-win32.png`; Chromium renders text differently on
  Linux and macOS, so the suite isn't in CI. On another OS, `npm run test:visual:update` writes
  that platform's baselines beside them (don't commit them unless CI gains a matching job).
- **Adding a page or an endpoint:** run once against a live backend to see what the page calls:
  `VISUAL_PROXY=http://127.0.0.1:8130 VISUAL_MODEL_ID=<a real model id> npx playwright test`
  logs each request as `[visual] GET /api/...` and answers it from that backend. Add the routes to
  `fixtures.js`, then update the baselines in normal mode. Never commit baselines taken in proxy
  mode.
- **Updating:** review the diff images Playwright writes to `frontend/test-results/` first; only
  update when every change is intended, and commit the new PNGs with the change that caused them.

## 🛠️ Development Workflow

### 1. Local Development

```bash
# Make changes
vim backend/pipeline/nodes.py

# Run fast tests frequently
python scripts/run_tests.py --fast

# Run full tests before committing
python scripts/run_tests.py

# Commit (pre-commit hook runs automatically)
git commit -m "feat: add new pipeline step"

# Push (pre-push hook runs automatically)
git push origin feature-branch
```

### 2. Creating a Pull Request

1. **Push your branch:**
   ```bash
   git push origin feature-branch
   ```

2. **Create PR on GitHub:**
   - GitHub Actions runs PR validation automatically
   - Check status at: `https://github.com/theAstiv/paranoid/actions`

3. **Wait for CI:**
   - All 8 CI jobs must pass
   - PR validation must pass
   - Review any failures and push fixes

4. **Merge:**
   - Once approved and CI passes, merge to main
   - GitHub Actions runs test suite on main

### 3. Creating a Release

1. **Update version:**
   ```bash
   # Edit pyproject.toml
   version = "1.3.0"

   # Update CHANGELOG.md
   ## [1.3.0] - 2026-XX-XX
   ### Added
   - New feature X
   ```

2. **Run build test:**
   ```bash
   python scripts/build_test.py
   # or
   ./scripts/build-test.sh
   ```

3. **Commit and tag:**
   ```bash
   git add pyproject.toml CHANGELOG.md
   git commit -m "chore: bump version to 1.3.0"
   git tag -a v1.3.0 -m "Release v1.3.0"
   git push origin main
   git push origin v1.3.0
   ```

4. **GitHub Actions automatically:**
   - Builds binaries for all platforms
   - Builds PyPI packages
   - Publishes to PyPI
   - Creates GitHub release with all artifacts

## 🚨 Troubleshooting

### Tests fail locally but pass in CI
- Check Python version: `python --version` (must be 3.12+)
- Clean install: `pip install -e ".[dev]" --force-reinstall`
- Clear pytest cache: `rm -rf .pytest_cache`

### Pre-commit hook is too slow
- Use `git commit --no-verify` sparingly
- Or modify `.git/hooks/pre-commit` to use `--fast` mode (already enabled)

### GitHub Actions fail on specific platform
- Check the specific job logs in GitHub Actions tab
- Test locally on that platform (or use a VM/container)
- Common issues:
  - Windows path separators (`\` vs `/`)
  - macOS permission issues (use `chmod +x`)

### PyPI publish fails
- Check that `PYPI_API_TOKEN` secret is configured in repo settings
- Verify version isn't already published: https://pypi.org/project/paranoid-cli/
- Check trusted publishing is configured: https://pypi.org/manage/account/publishing/

### Binary build fails
- Check `paranoid.spec` has all necessary `hiddenimports`
- Test manually: `pyinstaller --clean --noconfirm paranoid.spec`
- Check binary runs: `./dist/paranoid --help`

## 📝 Adding New Tests

### Where to put tests

```
tests/
├── test_models.py           # Pydantic model tests
├── test_pipeline_nodes.py   # Pipeline step tests
├── test_providers_*.py      # LLM provider tests
├── test_db_crud.py          # Database CRUD tests
├── test_export_*.py         # Export format tests
├── test_cli_*.py            # CLI command tests
└── fixtures/                # Test fixtures and helpers
```

### Test naming conventions

```python
# Good test names (descriptive, behavior-focused)
def test_summarize_returns_summary_state()
def test_extract_assets_raises_on_provider_error()
def test_dedup_removes_identical_threats()

# Bad test names (implementation-focused)
def test_function_returns_dict()
def test_call_api()
```

### Running specific tests

```bash
# Run one test file
pytest tests/test_models.py -v

# Run one test function
pytest tests/test_models.py::test_threat_creation -v

# Run tests matching pattern
pytest -k "threat" -v

# Run with verbose output
pytest tests/test_pipeline_nodes.py -vv
```

## 🎓 Best Practices

1. **Run tests before committing** - The pre-commit hook helps, but run manually during development
2. **Write tests for bug fixes** - Add a failing test, then fix it
3. **Keep tests fast** - Mock external services, use small test data
4. **Use descriptive test names** - Test names are documentation
5. **One assertion per test** - Makes failures easier to debug
6. **Don't skip CI** - Never use `--no-verify` without good reason

## 📚 Related Documentation

- [scripts/README.md](scripts/README.md) - Build and release process
- [CONTRIBUTING.md](CONTRIBUTING.md) - Contribution guidelines
- [.github/workflows/](.github/workflows/) - CI/CD workflow definitions
