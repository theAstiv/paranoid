# Contributing to Paranoid

## Dev environment setup

**Backend:**

```bash
git clone https://github.com/theAstiv/paranoid && cd paranoid
pip install -c constraints.txt -e ".[dev]"   # the exact versions CI tests
uvicorn backend.main:app --reload   # http://localhost:8000
```

`constraints.txt` pins every dependency to the versions CI, Docker and the release binaries use. After changing a dependency in `pyproject.toml`, regenerate it with [uv](https://docs.astral.sh/uv/) (the command is in its header) and run the CI checklist. The dependency engine's tests need Semgrep at the version in the `Dockerfile` (`ARG SEMGREP_VERSION`), on `PATH` or via `SEMGREP_BINARY`; ideally in its own venv, since its pins can clash with the app's.

**Frontend:**

```bash
cd frontend
npm install
npm run dev     # http://localhost:5173
```

**With Docker (full stack):**

```bash
cp .env.example .env   # add at least one API key
docker compose up --build
```

**Run the test suite:**

```bash
# Full CI check (run this before every PR)
ruff check backend/ cli/ tests/
ruff format --check backend/ cli/ tests/
pytest tests/ -v --tb=short --ignore=tests/test_pipeline_e2e.py
npm test --prefix frontend
npm run build --prefix frontend
```

See [TESTING.md](TESTING.md) for details on the test suite and CI jobs.

**Windows notes for the dependency capability engine** (`backend/deps/`):

- Run Semgrep rule-fixture tests via `pytest tests/test_deps_rules.py -v`, not
  a one-shot `semgrep --test` — concurrent Semgrep invocations racing on the
  same `settings.yml` is a real failure mode on this platform, and the
  pytest wrapper avoids it.
- Enable the `LongPathsEnabled` registry key
  (`HKLM\SYSTEM\CurrentControlSet\Control\FileSystem`) and point
  `DEPS_CACHE_DIR` at a short path (e.g. `C:\deps-cache`) before scanning
  real monorepos (Babel, Jest) — otherwise their extracted trees trip the
  classic 260-character `MAX_PATH` limit even after scoped extraction
  narrows it to one package's subdirectory.
- The live benchmark (`pytest -m live tests/live/test_deps_benchmark.py -v`)
  hits the real npm registry and `codeload.github.com` for ~40 packages and
  runs real Semgrep — it's excluded from the default test run
  (`-m "not live"` in `pyproject.toml`) and can take several minutes.
  Requires the Semgrep binary; skips automatically if it isn't installed.

### Local CodeQL check (optional)

Every PR runs GitHub's CodeQL default setup (python, javascript-typescript,
actions; the `default` suite). `scripts/codeql_check.py` runs the same suites
locally with a pinned CodeQL bundle and prints only the alerts your branch adds
over the merge-base with `origin/main`, as `path:line rule-id message`. Exit 0
means none, 1 means new alerts, 2 means the check itself failed. Python only,
no install needed:

```bash
python scripts/codeql_check.py                       # working tree vs origin/main
python scripts/codeql_check.py --rules py/polynomial-redos,py/path-injection
python scripts/codeql_check.py --commit HEAD         # a commit, not the tree
python scripts/codeql_check.py --languages python    # one language
python scripts/codeql_check.py --no-baseline         # every alert, not only new ones
python scripts/codeql_check.py --refresh-baseline    # rebuild the cached base results
```

- **First run** downloads the CodeQL bundle once (about 700 MB, checksum
  pinned in the script; about 1.3 GB extracted, plus about 400 MB of
  databases) and builds two databases: the base, from a temporary
  `git worktree` of the merge-base, and your branch. The base results are
  cached by commit, so later runs only rebuild the branch side, and an
  unchanged tree reuses its results outright. On a 16-core Windows laptop:
  download + extract about 3 min, each database about 30 s, each full analysis
  about 1 min; so about 6 min the first time, about 1.5 min per run after that
  (baseline cached), and under a second for an unchanged tree. Timings are
  printed at the end of each run. `--languages python` with a few `--rules`
  takes about 50 s; narrowing the rules alone saves less than you'd think,
  since the shared data-flow libraries are most of the analysis time.
- **Cache**: `%LOCALAPPDATA%\paranoid-codeql` on Windows,
  `~/.cache/paranoid-codeql` elsewhere; set `PARANOID_CODEQL_CACHE` to move it.
  Delete the folder to reclaim the space.
- **What is scanned**: the tracked and untracked-but-not-ignored files, the
  same set a push would carry plus your uncommitted changes (`--commit`
  scans exactly one commit).
- **Windows**: the actions extractor is a PowerShell script, so CodeQL runs
  with a process-scoped `PSExecutionPolicyPreference=Bypass`; nothing outside
  that run changes.

**Pre-push hook.** The repo's `pre-push` hook (`scripts/git-hooks/pre-push`)
runs the full test suite and then this check. Install both hooks with
`python scripts/install_hooks.py` (or `scripts/install-hooks.sh` /
`scripts\install-hooks.bat`, which call it). It copies them into the repo's
hooks dir (`git rev-parse --git-path hooks`, so `core.hooksPath` is honoured;
worktrees share one hooks dir, so installing from any of them covers all).
Re-running it replaces an older copy of these hooks; it refuses to replace a
hook that isn't one of ours unless you pass `--force`, and `--uninstall`
removes them. The CodeQL step scans the commit being pushed, not your working
tree, and blocks a push only on new alerts; if the check fails to run it warns
and lets the push through. `SKIP_CODEQL=1 git push` skips the CodeQL step only;
`git push --no-verify` skips the whole hook.

When it scans is set by `PARANOID_CODEQL_ON`:

- `publish` (default): only when the push creates a branch on the remote, so
  a PR's first push is checked and later pushes cost nothing. **Known gap:**
  follow-up pushes to a branch that is already on the remote are not scanned
  (the #249 follow-up failure was one of these).
- `always`: any push whose commits change `.py`, `.js`, `.ts`, `.svelte` (and
  `.mjs`/`.cjs`/`.jsx`/`.tsx`) or `.github/workflows/*` files; pushes that change
  none pass straight through. Use it while you are fixing CodeQL alerts, or for
  pushes that touch request handling, regexes or file paths after the PR is open.

A push of several branches is scanned once. Deletions and tags are never scanned.

**What it doesn't cover.** An alert dismissed on GitHub that also exists on
`main` is in the baseline, so it isn't reported; an alert that exists only on
your branch is reported even if a similar one was dismissed elsewhere. Results
can differ from GitHub when GitHub's default setup moves to a newer CodeQL than
the pinned one (bump `CODEQL_VERSION` and the checksums in the script). Two
runs at once share the cache and can clash: run one at a time.

---

## Branch and PR workflow

1. Fork the repo and create a feature branch from `main`:
   ```bash
   git checkout -b feat/my-feature
   ```
2. Keep commits small and focused — one logical change per commit.
3. Write tests for new behavior. See [TESTING.md](TESTING.md) for where to put them.
4. Run the full CI checklist (see above) before pushing.
5. Open a PR against `main`. GitHub Actions runs all CI jobs automatically.
6. All CI jobs must be green before merge.

**Commit convention:** `feat:`, `fix:`, `refactor:`, `docs:`, `test:`, `chore:`

```
feat: add gap_analysis node to pipeline
fix: prevent truncated JSON output from OpenAI provider
docs: add authentication guide
```

**Never push directly to `main`.** All work lands via PR.

---

## Where to add things

### New LLM provider

1. Create `backend/providers/new_provider.py`
2. Implement the `LLMProvider` protocol from `backend/providers/base.py` — one method: `generate_structured(prompt, response_model, max_tokens)`
3. Register in `backend/providers/__init__.py`
4. Add the provider name to `backend/config.py` and `backend/models/enums.py`
5. Add env var(s) to `backend/config.py` and `.env.example`
6. Write tests in `tests/test_providers_new_provider.py` — mock all HTTP calls

### New pipeline step

1. Add an `async def` function in `backend/pipeline/nodes/`
2. Accept and return Pydantic models from `backend/models/`
3. Wire it into `backend/pipeline/runner.py` and add an SSE event type
4. Write tests — one with mock provider returning valid output, one with malformed output

### New export format

1. Create `backend/export/new_format.py`
2. Add a route in `backend/routes/export.py`
3. Add a CLI option in `cli/main.py`
4. Write tests in `tests/test_export_new_format.py`

### New frontend page

1. Create `frontend/src/routes/NewPage.svelte`
2. Add the route in `App.svelte` — all authenticated routes automatically get chrome (sidebar + topbar)
3. Add API calls to `frontend/src/lib/api.js` (stub missing endpoints that return `[]` or `{}`)
4. Add stores to `frontend/src/lib/stores.js` if shared state is needed
5. **Read [docs/frontend-design.md](docs/frontend-design.md)** before writing any styles — it documents the design token system, spacing rules, and component classes. Use `c-*` color tokens from `tailwind.config.js`, `chip-*` classes, and `.btn-primary` / `.btn-ghost` from `app.css`

### New seed patterns

Add entries to the appropriate file in `seeds/`. Embeddings regenerate on next startup. Pattern files use this structure:

```json
[
  {
    "name": "Pattern Name",
    "category": "Tampering",
    "description": "...",
    "target": "component type",
    "impact": "...",
    "likelihood": "Medium",
    "mitigations": ["..."]
  }
]
```

### Schema change (database migration)

1. Create `backend/db/migrations/NNNN_description.py`
2. Implement `async def up(conn: aiosqlite.Connection) -> None`
3. Use idempotent SQL (`CREATE TABLE IF NOT EXISTS`, `INSERT OR IGNORE`) — migrations may run against partially-applied state
4. Do **not** call `BEGIN` or `COMMIT` — the runner owns the transaction
5. Do **not** edit `backend/db/schema.py`: it only calls the migration runner

---

## Coding standards

Full standards are in [.claude/rules/RULES.md](.claude/rules/RULES.md). Short version:

- Python 3.12+, type hints on all signatures, Pydantic v2 for all data models
- `async def` for all IO (DB, LLM, MCP, filesystem)
- No bare `except` — catch specific exceptions and log before re-raising
- No raw SQL in routes or pipeline nodes — all queries in `backend/db/crud*.py`
- No wildcard imports; no re-exports from `__init__.py` unless it's the public API
- No inline `style=` in Svelte — use Tailwind utilities and `app.css` component classes

---

## Tests

- Tests mirror source: `backend/db/crud.py` → `tests/test_db_crud.py`
- Mock external dependencies (LLM APIs, MCP) at the boundary — never mock internal functions
- No test should require network access or real API keys
- Name tests by behavior: `test_generate_threats_falls_back_to_rule_engine_on_provider_timeout`

See [TESTING.md](TESTING.md) for the full test guide including CI job descriptions.

---

## Getting help

- Open an issue on GitHub for bugs or feature requests
- Check existing issues before opening a new one
- For large changes, open an issue first to discuss the approach
