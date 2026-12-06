# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.7.0] - 2026-12-06

"One model, iterated well." The changes since [1.7.0-rc1](https://github.com/theAstiv/paranoid/releases/tag/v1.7.0-rc1) are listed here. rc1's notes (also the section below in `CHANGELOG.md`) have the rest: run state in the database, a version saved by every run, review decisions kept across a re-run, code context from `context-link extract`, and the wizard's contradiction check. Upgrading from 1.6.x picks up both. Since rc1:
- Re-runs skip steps whose inputs haven't changed.
- The model warns when its context is stale.
- A Re-run keeps its code source and carries more review decisions.
- An env or `.env` setting beats `config.json` even when it equals the default.
- The Docker image installs Paranoid as a package.
- The frontend is on Tailwind CSS 4.

**Upgrading:** migration 0024 adds `pipeline_runs.cache_key` and `threat_models.context_input_hash` (both NULL for existing rows).

### Added

- **Incremental re-runs** (Phase 2 A7, D7) — every LLM step's `pipeline_runs` row gets a full cache key: its inputs plus the prompt-module version (a digest of the prompt and node source), provider, model, effort, temperature and diagram hashes; the existing `input_hash` is unchanged. Each version's snapshot keeps the system summary and the keys behind it and the code summary. A Re-run reuses the latest version's summary and code summary when the key still matches and emits `status: "reused"` with `data.from_version` (the progress log shows "↺ … reused from vN"); any change to the inputs, model, temperature, prompts or diagrams recomputes them
- **Stale-context warning** (Phase 2 A7) — the model records what its context was extracted from (description, assumptions, stored diagrams, and the code source with its indexed commit) whenever a run extracts it or it is Re-extracted. When those inputs have changed, `GET /api/models/{id}` returns `context_stale: true`, Results' Re-run asks "Re-extract the context first?" (Edit Context → Re-extract / Re-run anyway / Cancel), and a Re-run on the stored context carries a `stale_context` warning event. Models extracted before the upgrade never warn

### Changed

- **The Docker image installs Paranoid as a package** (review I3) — the final stage installed the source tree with `pip install -e .`; it now installs a wheel built in a separate stage, so the image carries no source copy and runs the same code as a PyPI install. Seeds, techniques and Semgrep rules already ship as package data. The built UI is found through the new `FRONTEND_DIST_DIR` setting (default: `frontend/dist` in a source checkout; the image sets `/app/frontend/dist`), and `/app/bin` is on the image's `PATH` for context-link
- **Tailwind CSS 4** (BB-10, Phase 2 D11; contributors) — the frontend builds with Tailwind 4.3 through `@tailwindcss/vite`; PostCSS and autoprefixer are gone. `tailwind.config.js` stays, loaded with `@config`, so the `c-*` palette and the contrast tests are unchanged. `app.css` keeps Tailwind 3's border, placeholder and button-cursor defaults and its fixed `text-*` line heights. `focus:outline-none` became `focus:outline-hidden` (same look, and the outline still shows in forced-colors mode) and `rounded-sm` became `rounded-xs`. Note for new markup: `space-x/y-*` now sets the gap as a bottom/right margin that a child's own `mb-*`/`mt-*` overrides, so three dead margins in Review, Login and Register were removed. All six screenshot baselines match unchanged
- **Re-extract reads the stored assumptions** — `POST /api/models/{id}/extract` passed no assumptions to the extraction steps, unlike the first run; it now passes the model's stored ones, so the context it produces matches what a Re-run compares against
- **A key set only in `.env` is read-only** (BB-77, D12) — the Settings page and `PATCH /api/config` treated an `ANTHROPIC_API_KEY` / `OPENAI_API_KEY` from `.env` as replaceable, and once one was saved the database copy won over `.env` at the next startup. Now a key from `.env` is handled like one from the process environment: `PATCH` answers `400`, the startup doesn't load a saved copy over it, and the source shows as `env`. The config routes and the startup share one test (`backend.config.env_key_source`). A key that is only in memory, with no environment, `.env` or saved copy behind it, is no longer reported as `env`

### Fixed

- **A re-run carries more review decisions** (A6) — a new threat took its predecessor's status only at embedding similarity ≥ 0.97, but the LLM rewords each threat on every run, so the same threat usually scores 0.86–0.95. On a Juice Shop re-run, 3 of 23 decisions carried, all of them rule-engine threats, and the mitigated one came back `pending`. The threshold is now 0.92. On the same data that carries 8, including the mitigated one, and every pair it adds is the same threat. A threat the LLM rewrites heavily, or generates in another STRIDE category, still comes back `pending`
- **An env or `.env` setting beats `config.json` even when it equals the default** — the CLI let `~/.paranoid/config.json` fill any setting whose env/`.env` value equalled the built-in default, since it compared values to tell "set" from "not set". A stale `config.json` naming the retired `claude-sonnet-4-20250514` therefore beat a `.env` that named the current default model, and `paranoid run` fell back to rules-only on the 404. A setting now counts as set when env or `.env` names it (`model_fields_set`), whatever its value. This covers the provider, model, iterations and Ollama URL. `paranoid config show` reports the same, and its note about the old exception is gone
- **Re-run keeps the model's code source** — Results' Re-run sends no `code_source_id`, and the run route only built a code context from the request, so a Re-run of a model made with a code source ran without the code: the summary was redone without it, `summarize_code` didn't run, the new version saved `code_summary: null`, and A7 could never reuse the summaries. When the request names no source, the route now extracts the code context again from the source the stored context came from (`threat_models.code_source_id`). That doesn't count as new input, so the stored context is still reused, and an unchanged Re-run shows both summaries as reused. If that source has moved to another project or isn't indexed right now, the run goes on without code and says so in a `stored_code_source_unavailable` warning
- **The wizard's Review step no longer crashes on two similar gaps** — the pre-flight panel keyed its gap list by field and severity, and the AI check can report two gaps on the same field at the same severity. The duplicate key stopped the whole step from rendering. The list is now keyed by position
- **Results shows the carried review decisions** — the "What changed" card had a slot for A6's carried count, but only the run's live `complete` event had the number. The run's version now keeps it (`snapshot.carried_review`, listed by `GET /api/models/{id}/versions`), and the card says "Carried N review decisions from vM", naming the version the decisions came from even when an extract sits between. Versions saved earlier show nothing
- **A run no longer drops the Generate usage** — a completed run or extraction replaced the model's `usage_summary`, so the tokens of attack trees and test cases generated since the last run were lost from the Results page. The run's report now keeps those Generate steps (and their refusals, counted in the new `generate_refusal_count`) and recomputes the per-model totals and the fast-model share over both. Merging the same run twice changes nothing. The CLI saves its usage the same way
- **Re-extract deletes the comments on the context it replaces** — comments on regenerated assets and flows were left pointing at deleted rows. Threat comments are still kept for the next run, which carries them to the matching threats (A6)
- **Asset extraction with no components is retried once** (BB-34) — when the extractor returns only external entities, no flow endpoint can be linked to a component. The run and Re-extract now say so in an `extract_assets` `info` event and retry the extraction once, keeping the first result if the retry finds none or fails

### Accessibility

- Diagram viewports (Results, attack tree, Review Context) can be used from the keyboard (BB-105): Tab to focus one, arrow keys pan (Shift for larger steps), `+` / `=` and `-` zoom within the mouse limits, `0` resets. A focus ring and a hint appear on focus, and the viewport is named "<diagram> diagram" with the hint as its description.
- Screen readers hear the Review result count and pipeline progress (Phase 2 D2, BB-102; WCAG 4.1.3). Each page has one hidden polite status region. On Review, changing a status tab, category, source or range says "Showing 3 of 12 threats", once the change has settled for 0.4 s, so typing in a range box isn't read per keystroke; loading the page, sorting and approving or rejecting say nothing. During a run, the progress panel announces steps, not every event: "Generate Threats started, iteration 2 of 3", "Extract Assets done", "Summarize reused from version 3", warnings and failures, the run's end (with the stop reason when it was a timeout, provider outage or satisfied gap analysis), and "The pipeline did not finish" when the stream ends without one. `info` events stay silent, the log already on screen when the page opens isn't read out, an unchanged message isn't repeated, and a burst of steps is announced once, keeping any warning in it

### Fixed (accessibility and lint)

- **Keyboard focus after an action** (Phase 2 D1, BB-99). On Review, Approve, Reject and Mark mitigated no longer drop focus to the page: it goes to the card's status chip when the card stays in the list, or, when the status tab filters the card out, to the first action of the card that took its place (else the one above, else the "No … threats" line). After Post, focus returns to the comment box. After an export downloads, it returns to the Export button, unless you moved it in the meantime. The wizard already focused each step's heading (C2)
- **Menus close when focus leaves them** (BB-100). Tabbing out of the project, user and notification menus, the Export menu or the assignee picker closes it, so it no longer stays drawn over the focused link. A click inside a menu on something that can't take focus leaves it open. The assignee picker also gained `aria-expanded` and Escape, and the DREAD and CVSS badges report `aria-expanded`
- **Skip link** (BB-108). The first Tab stop on every page with the sidebar is "Skip to content", hidden until focused, which moves focus to the page's `<main id="content">` without changing the route
- **Lint** (contributors): `eslint.config.js` uses eslint-plugin-svelte's `flat/recommended` and turns on `svelte/valid-compile`, so the compiler's a11y warnings fail `npm run lint`. The five `svelte-ignore a11y` comments are gone: the click-outside backdrops are `aria-hidden`, since the keyboard closes those menus with Escape or Tab. `require-each-key`, `infinite-reactive-loop` and `no-reactive-functions` are off, with the reasons in the config

## [1.7.0-rc1] - 2026-11-30

Release candidate for 1.7.0, "one model, iterated well": a run's state lives in the database, every run saves a version you can browse and diff, a re-run keeps your review decisions, code context comes from `context-link extract`, and the wizard checks your inputs against each other. A pre-release, so `pip install paranoid-cli` still installs 1.6.3; use `pip install --pre paranoid-cli` or `paranoid-cli==1.7.0rc1` to try it, and `theAstiv/paranoid/action@v1.7.0-rc1` for the GitHub Action (`@v1` stays on 1.6.3).

**Upgrading:**
- Migrations 0019–0023 run at startup. They back up nothing themselves, so copy `paranoid.db` first.
- Still one server worker (KL-10).
- Code sources need **context-link 1.5.0**. The Docker image downloads it; a local install must replace its binary.
- `GET /api/models/{id}/diff` with no base now answers 400, not 422.
- `paranoid config show` prints a value and its source per setting, and no longer shows the masked ends of API keys.

### Added

- **Local CodeQL check** (contributors) — `scripts/codeql_check.py` runs GitHub's CodeQL default-setup suites (python, javascript-typescript, actions) with a pinned CodeQL 2.27.4 bundle and reports only the alerts a branch adds over its merge-base with `origin/main`, so a new alert is caught before the PR's "CodeQL" check fails. The repo's existing `pre-push` hook (`scripts/git-hooks/pre-push`) now runs it after the test suite, when a push publishes a new branch, or on every source-changing push with `PARANOID_CODEQL_ON=always`; `SKIP_CODEQL=1` skips just that step. `scripts/install-hooks.sh` / `.bat` now call a new `scripts/install_hooks.py`, which finds the hooks dir from a worktree too (the old scripts assumed `.git` was a directory), replaces older copies of the repo's hooks but not anyone else's without `--force`, and has `--uninstall`. See CONTRIBUTING.md
- **Model versions** (Phase 2 A4) — every completed run, context extraction and CLI run saves a read-only snapshot of the model (threats with their status, assets, flows, trust boundaries, gap and code summaries, usage, assumptions, run configuration and diagram hashes) in the new `threat_model_versions` table (migration 0022). The snapshot is written in the same transaction as the run's threats, so a failed run saves none. Models finished before the upgrade get a `v1` of kind `imported`. `GET /api/models/{id}/versions` lists them, `GET /api/models/{id}/versions/{n}` returns one, and `GET /api/models/{id}/diff?base_version=N&head_version=M|current` diffs two versions: threats as before, plus assets, flows and trust boundaries as added / removed / renamed / changed (matched by the key the pipeline generated them with). `/diff` now answers `400` instead of `422` when neither `base_id` nor `base_version` is given. The CLI has `paranoid models versions <id>` and `paranoid models diff <id> --from N --to M`. `MODEL_VERSION_RETENTION` (default 20, `0` = all) caps the versions kept per model
- **A re-run keeps review decisions** (Phase 2 A6, D6). Before, every threat of a re-run came back `pending`. Now each new threat that matches one of the previous version's threats (same STRIDE/MAESTRO category, embedding similarity ≥ 0.97) takes its status. Its comments and notifications follow it to the new threat id, and approved and mitigated threats keep their RAG embedding. The run's `complete` event reports `carried_review` (`from_version`, `decisions`, `matched`), and its message says "carried N review decisions from vM". Before the old threats are cleared (by a Re-run or a Re-extract), their final statuses, edits and comment threads are saved into their version, in the same transaction as the clear. A version therefore shows the review it ended with, not the one it had at COMPLETE, and a run that fails part-way loses no approvals. Version snapshots gain `comments`. Comment rows on threats a re-run drops are deleted; they stay readable in the old version. The threat vector rows the clear used to orphan are deleted too
- **Version picker and "What changed" card** (Phase 2 A5) — the Results header has a version picker ("v4 · run · 2h ago"). Picking an earlier version shows its snapshot read-only (threats with their status at the time, context, gap notes, code summary and usage) with a banner, **Back to current**, **Compare with current** and **Download JSON**; Re-run, rename, Edit Context, review, status, assignee and comment controls are hidden there, since they apply to the current version only. The choice is in the URL (`#/models/<id>?version=3`), so it survives a reload. Once a model has two versions, Results shows **What changed in v4 since v3**: threats added / removed / changed and the context changes, each linking into the diff. The Compare page has a mode switch: **An earlier version of this model** (the default when the model has versions: from/to pickers including "Current", plus a context-changes panel) or **Another model** (as before; its 50-model list now loads only in that mode). It takes `?base_version=N&head_version=M|current&filter=added` links
- **Pre-flight contradiction check** (Phase 2 B3) — the wizard's pre-flight compares the description, the assumptions and the attached Mermaid diagrams (whose text it now sends) and shows a **Consistency** card on the Assumptions and Review steps, quoting both sides of each clash. Deterministic rules (`backend/pipeline/contradictions.py`): bcrypt/argon2 vs MD5/SHA-1, TLS vs `http://`, "no authentication" vs an auth mechanism, internet-facing vs internal-only, a data store named in one input but not another, and a diagram node the description never mentions. The existing description gap LLM call also returns a `contradictions` list (no extra call); its quotes must be found in the inputs they name, and it is merged with the rules' findings. `POST /api/analyze/` takes `mermaid_diagrams` and returns `contradictions` and `llm_skipped`. Strict mode also blocks on an error-severity contradiction. Code is not compared yet (D8)
- **Editable context diagram** (Phase 2 B2, D9) — Review Context has a **Diagram** tab that renders the Mermaid generated from the model's context (`GET /api/models/{id}/context-diagram`, the exports' generator). With a code source, the last run's HTTP routes are drawn as a "Code entry points" group (first 15 by path, then "+N more"), reached from "External callers" across a dotted boundary and linked to the component the context's boundaries join to an external entity; the routes are now saved with the code summary. **Edit** (editors and owners) opens the source with a live, sanitized preview; **Save** (`PUT /api/models/{id}/diagrams/generated`) stores it as the input diagram `generated`, checked like an uploaded `.mmd` and within the 5-diagram / 200 KB limits, `409` during a run, and the next Re-extract uses it. One-way: the edit never rewrites the context rows. Markdown and PDF exports show the edit once, as the context diagram, instead of the generated one; JSON adds `context_diagram_edited`

### Changed

- **Wizard pre-flight uses the fast model and gives up after 30 s** (Phase 2 B3) — `POST /api/analyze/` runs on the provider's fast model when one is configured (`FAST_MODEL` / `FAST_MODEL_OPENAI` / …), and an LLM call still running after 30 s is cancelled: that part of the response holds the deterministic results, with `llm_skipped: "timeout"` and a note in the wizard. Before, it used the main model with the SDK's retries, and a slow API looked like a hang. Malformed LLM output (not just a provider error) also falls back to the deterministic results

- **Run state and events live in the database** (KL-10 narrowed, BB-72) — a pipeline run or context extraction is a row in the new `live_runs` table (migrations 0019 and 0020) with its events in `live_run_events`. Deleting a model with a run in progress returns 409. Starting a second run of a model is refused by a partial unique index, so two simultaneous `POST /run` give one 202 and one 409. `GET /api/models/{id}/run/events?after=<seq>` resumes from the last event (each event carries an SSE `id:`) and, once the run has ended, replays it with its final status instead of returning 404. The UI re-attaches once after a dropped connection. A run whose heartbeat stopped for 45 s is marked interrupted with a final "the server stopped" event and its model failed, at startup, every 30 s and when the model is run again; a run of another live server on the same database is left alone. The Results page shows why a failed run failed, and no longer labels a lost run "Complete". `GET /api/models/{id}` returns `active_run` and `last_run_failure`. One worker is still required: see KL-10
- **Code-source indexing progress lives in the database too** (Phase 2 A2) — a clone + index is a `live_runs` row (kind `index`) with its events stored, replacing the in-memory ring buffer (last 20 events, forgotten 60 s after the index finished) and the 8-subscriber cap. `GET /api/sources/{id}/events` replays the whole index and resumes with `?after=<seq>` or `Last-Event-ID`. Two re-index requests at once give one 202 and one 409 even across servers on the same database, and a refused re-index no longer resets the running source to `queued`. Deleting a source deletes its stored runs (migration 0021)
- **Code context comes from `context-link extract`; context-link 1.5.0 is required** (Phase 2 B4) — one subprocess per run (`backend/code/context_link.py`) replaces the MCP session and its three-tier search/body/skeleton funnel, and the `mcp` Python dependency is gone (with `mcp-types`, `sse-starlette` and, on Windows, `pywin32`). The extract output (`schema_version` 2) adds each symbol's line range and direct callees (`CodeFile.symbols`) and the HTTP routes context-link parses (`CodeContext.routes`: FastAPI, Flask, Express, Django, Spring, Go and more). With routes found, the code summary's entry points are those routes, `METHOD path → handler (file:line)`, rather than the LLM's guess, and the summarize prompts list them. Any other `schema_version`, a timeout (300 s), a non-zero exit or a missing binary is logged and the run continues without code context. The image downloads context-link 1.5.0 (was 1.0.0) and CI checks its version. context-link now runs from its index's directory, so a cloned repo's `.context-link.yaml` is never read, and `CONTEXT_LINK_BINARY` lookup no longer tries the current directory's `bin/`

### Fixed

- **Review has a heading outline and buttons have accessible names** (BB-109, BB-110, Phase 2 D5) — Review gains a screen-reader-only H2 "Threats" above the list, so the page reads H1 > H2 > H3 (threat title) > H4 (the card's Comments heading, now an H4 when compact; Results' "Discussion" stays an H2). The threat card's Approve, Reject and Mark mitigated buttons are named after the threat ("Approve threat: …"), the model card's delete icon after the model, the Settings "Test" buttons after their provider ("Test Anthropic connection", "Test AWS Bedrock connection"), and the Review Context add buttons "Add asset" / "Add flow" / "Add boundary". Visible text and layout are unchanged
- **Low-emphasis text is readable and selected states don't rely on colour** (BB-103, BB-106, Phase 2 D3) — `c-faint` text is now `#738196` (4.54:1 on panels, was 3.13:1) and `c-faint2` icons `#586578` (3.03:1, was 2.20:1), same hue; `frontend/src/lib/contrast.test.js` checks both on every surface token. The Review status, category and source filters, the Home status and framework filters, the ModelDiff change filters and the New Model scoring choice (DREAD / CVSS / Both) now set `aria-pressed` and show a check mark when selected; the selected diagram tab is underlined; the sidebar marks the current page with `aria-current="page"`, the wizard rail the current step with `aria-current="step"`, and the Library rows their `aria-expanded` state. The sidebar highlight also follows navigation again: it stayed on the page the app was first opened on. A local Playwright screenshot baseline of six pages (`npm run test:visual`, Windows baselines, see TESTING.md) guards later UI-wide changes such as Tailwind 4
- **`paranoid config show` shows what `run` uses** — it printed the config file's model and iterations even when `.env` or an environment variable set others, which `run` silently used. It now prints each setting's effective value and its source (`env`, `.env`, `config.json`, `default`), resolved by the same code as `run` (moved to `cli/settings_sources.py`), and has `--json`. API keys show only set / not set and the source; the masked first and last characters are no longer printed. `paranoid config init` warns when an environment variable or `.env` overrides a value it just saved
- **CLI filters cover every status and source** (BB-118) — `paranoid models prune --status` accepts every model status (`in_progress`, `in_review`, `approved`, `archived` were missing) and `paranoid models review --source` accepts `dependency` and `seeded`; both lists come from the enums (`ModelStatus`, `ThreatStatus`, the new `ThreatOrigin`). Prune's preview marks a model with a run in progress as skipped and doesn't delete it, so `--status in_progress` only removes models whose run is no longer running
- **`run --code` no longer writes `.context-link.db` into your repo** (BB-121) — the CLI's index goes in `<data>/code_index/<hash of the repo path>.db`, beside `DEPS_CACHE_DIR`, and is reused by the next run on the same repo

- **A stale model is announced once, not every day and after every restart** (Phase 2 C5) — the daily check only skipped models notified in the last 23 hours, and compared the ISO `T` timestamps against SQLite's space form as strings. `threat_models.stale_notified_at` (migration 0023) records the notice for the current stale episode; an update to the model (a re-run, an edit) starts a new one, and the next notice comes only once it is stale again. The notice is claimed with one conditional `UPDATE`, so two overlapping checks (or two servers on one database) send it once; a failed send releases the claim for the next check. Upgrading marks models already notified since their last update, so existing notices aren't repeated. Timestamps are compared with `julianday()`
- **The New Model wizard keeps your input** (BB-124, Phase 2 C2) — text and choices are kept for the tab and restored after a refresh or a trip out of the wizard, with a note and **Discard draft**; files can't be kept, so the steps that had them name them to attach again. Each step is in the URL (`?step=N`), so the browser's Back and Forward move between steps instead of leaving; a step typed past what the input allows lands on the furthest allowed one. Closing or reloading with unsaved input asks first. The draft is forgotten once the run starts and kept if it's refused
- **Enter can't start a run by accident** (BB-111) — **Next** and **Create & Run** are separate buttons, and focus moves to the new step's heading after every step change; the one button used to change from Next to Create & Run under the focus, so a second Enter started the run
- **Descriptions are capped at 50,000 characters** (BB-126) — on `POST`/`PATCH /api/models` (422 over it), in the wizard (with a counter) and in the CLI, which says how long the file is; 2 MB used to be stored and sent to the model on every step
- **Diagrams in every export; the CLI export matches the web one** (BB-69, Phase 2 B1) — Markdown and PDF exports have a *Diagrams* section: the uploaded diagrams (Mermaid fenced in Markdown and as source text in the PDF; images embedded, as a `data:` URI in Markdown and scaled to the page in the PDF) and a context diagram generated from the assets, flows and trust boundaries (`backend/export/context_diagram.py`: deterministic, so two exports diff cleanly; labels escaped so a name can't inject diagram syntax; trust boundaries drawn as dotted links). The JSON export carries `diagrams` and `context_diagram`. `paranoid models export --format markdown|pdf` now loads exactly what the web export does, so its report gains the assets, flows, trust boundaries, attack trees, test cases, dependency findings and diagrams it left out; `run -o report.md|.pdf` includes the context, dependencies and diagrams too. `models export --format sarif` gains `--manifest-path` for the `package.json` dependency findings anchor to
- **Pages notice a run started elsewhere** (BB-129) — Review, Review Context and Results check every 5 s, while the tab is visible, for a run or extraction of the model started in another tab, by another user or from the CLI. Review and Review Context then say "A re-run (or context extraction) is in progress; changes are paused", hide approve/reject, bulk actions, comments and context edits, follow the run, and reload when it ends; before, Approve hit threats the run had already replaced and returned 404. Review Context follows an extraction already in flight, with its log, instead of offering Re-extract. Results follows an extraction too (it never sets the model `in_progress`), and shows the pipeline panel instead of an empty or stale threat list. The server enforces it: while a run is in progress, threat and context edits, bulk status changes and attack-tree / test-case generation return 409. New `GET /api/models/{id}/active-run`
- **Sources stuck "Cloning…" after a restart** — a server that stopped mid-clone left the source queued, cloning or indexing forever. At startup such sources are marked failed ("Indexing interrupted"), and so is the source of an index whose server stopped heart-beating. On shutdown, a running index now kills its git or context-link subprocess instead of orphaning it
- **A run cancelled mid-write could block every later database write** — a task cancelled while `writer()`'s `BEGIN IMMEDIATE` was in flight left the transaction open, so each later write failed with "cannot start a transaction within a transaction". A run cancelled while storing an event also left its event stream open, so its cleanup never ran

- **Mermaid sanitizer and diagram loading** (BB-60, KL-5, BB-58, BB-59, BB-125) — the event-handler strip only matches at the start of a word, so label text like `connectionError = x` or `buttonOnclick = 1` is no longer cut (nested payloads that rebuild a handler are still caught: the strips repeat until the text stops changing). HTML tags other than Mermaid's label formatting (`<br>`, `<b>`, `<i>`, `<u>`, `<sub>`, `<sup>`) are removed, so a plain `<img>` in a label no longer makes a same-origin request; `List<String>`, `<<interface>>` and `<--` arrows are untouched. A diagram chunk that fails to download now says so and offers **Reload page** (Retry could never work: the browser caches the failed module), and no longer blames the sanitizer. An upload that isn't Mermaid (a `.txt` of prose) is rejected with a 422 on the web and in the CLI, and the wizard shows the parse error in the file's row
- **Role-gated UI** (BB-42, BB-136, BB-138, BB-140, BB-145) — signing in over another user's session drops that user's project, open menu and toast first, so the next page no longer loads their project and gets 403s. Instance Settings is linked only for instance admins; anyone else who opens it sees the configuration read-only, with no Save or Test, and is told an admin manages it. The user menu's "Account & tokens" link (which opened the instance Settings) is now "Instance settings", admin-only. The model-card Delete on Home is shown only to project owners and admins, and it has its own slot in the card header instead of covering the framework chip. A fresh browser opens the project whose models changed most recently, then the Default Project, instead of the newest project (`GET /api/projects` returns `last_activity_at`)
- **Dependency engine leftovers** (BB-54, BB-83) — a lockfile pin outside the manifest's version range (a stale lockfile, or one from another project) is flagged instead of used silently. The pinned version is still the one analysed, since it is what gets installed; the scan record carries `lockfile_out_of_range` with the range it misses, the dependency heatmap shows a `lock-mismatch` flag and explains it, exports list the flag, and `paranoid deps scan-manifest` prints a warning. The range check (`backend/deps/semver.py`) understands exact versions, comparators, `^`, `~`, x-ranges, hyphen ranges and `||`; anything else (git/file/url specs, `npm:` aliases, prerelease pins) is never flagged. A staging directory left in `DEPS_CACHE_DIR` by a fetch that was killed mid-download is deleted once it is an hour old, even with `DEPS_CACHE_MAX_GB=0`, and a live fetch's staging directory now counts toward the cache budget
- **Review polish** (BB-130, BB-144, BB-139, BB-65, Phase 2 C4) — Review has a **mitigated** tab, so the status counts add up to the total, and owners and editors get **Mark mitigated** on each threat; a mitigated threat keeps its attack-tree and test-case links and stays in the RAG corpus (it used to be dropped like a rejected one). Owners and editors can rename a model from the Results title (Enter saves, Escape cancels, an empty title is refused, paused during a run). Review's "← Results" link keeps working after switching models by URL. Clicking a notification opens what it is about (the model, or Review for a threat or a threat comment) and closes the panel; `GET /api/notifications` returns each row's `model_id` and, for a comment, `comment_entity_type`. A reply notifies the author of the comment it answers (`comment_reply`), once even if they are also assigned, and not if they replied to themselves or have left the project. Counts read "1 threat", not "1 threats", in the UI and the bulk-status notification

## [1.6.3] - 2026-11-14

Runs without `DEFAULT_MODEL` set used a retired model and fell back to rules-only; the default is now `claude-sonnet-5-5`. The GitHub Action's `sarif-file` output now works in the next step. Use `uses: theAstiv/paranoid/action@v1.6.3` (or `@v1`).

### Fixed

- **The default Anthropic model is `claude-sonnet-5-5`** — it was `claude-sonnet-4-20250514`, which the API retired on 2026-06-15. Anything without `DEFAULT_MODEL` set got a 404 on every LLM call and ran rules-only: the GitHub Action without a `model` input, `docker-compose.yml` (whose fallback was the same ID), and a fresh `pip install`. Also updated in `.env.example`, the docs and the Settings placeholders. Found in the 1.6.2 release check (0 iterations, 17 rules-only threats)
- **The Action's `sarif-file` output works in the next step** — it was the container path (`/github/workspace/…`), which doesn't exist on the runner, so `upload-sarif` failed with "Path does not exist". It is now relative to the workspace. The docs and the example workflow use `github/codeql-action/upload-sarif@v4` (v3 is deprecated in December 2026)

## [1.6.2] - 2026-11-14

Makes the GitHub Action work. Use `uses: theAstiv/paranoid/action@v1.6.2` (or `@v1`); see [docs/github-action.md](https://github.com/theAstiv/paranoid/blob/main/docs/github-action.md). Nothing changes for the CLI, the web app or the Docker image.

### Fixed

- **The GitHub Action runs** — it failed on every real run, in every release so far, for two reasons. (1) The docs said `uses: theAstiv/paranoid@<tag>`, but the action is in `action/`: GitHub then built the repository-root `Dockerfile` (the web app), ignored the inputs and served `/health` until the job timed out. The path is `theAstiv/paranoid/action@<tag>`; the docs and the example workflow now say so. (2) GitHub passes a Docker action's inputs with the hyphen kept (`INPUT_DESCRIPTION-FILE`), which the entrypoint's `${INPUT_DESCRIPTION_FILE}` never saw, so every run stopped at "Input 'description-file' is required" and `api-key`, `sarif-output`, `fail-on-findings`, `aws-region`, `deps-source`, `scoring-method` and `fast-model` were ignored. The entrypoint now reads both forms. The tests had set the underscore names themselves and CI only built the image; CI now also runs it with GitHub's variable names. Found in the 1.6.1 release check against a real repository
- **Dependabot alert #95** — the frontend's dev-only `minimatch` (via ESLint) is overridden to `^11.0.1` (#234)

## [1.6.1] - 2026-11-13

The rest of the fixes from the 2026-11-02 code review, on top of [1.6.1-rc1](#161-rc1---2026-11-03), whose security and data-loss fixes are listed in its own section below. Upgrading from 1.6.0 picks up both.

**Upgrading:** database migrations `0016`–`0018` run automatically at startup; back up `data/paranoid.db` first. With auth on, everyone signs in once more after the upgrade: sessions created before it have no stored token hash (BB-47), so the next refresh fails. That happens when the user's current access token expires (within 15 minutes of the upgrade), not at once; the old session rows are refused and expire on their own.

### Security

- **Small hardening fixes** (review S6, S7) — the source-key file (`data/.source_key`, used when `CONFIG_SECRET` is unset) is created with mode 0600 instead of written and then chmod-ed, and two processes starting at once can't both write one; PAT hashes are compared in constant time
- **Pinned dependencies for our own builds, raised floors for everyone else** (BB-86, review I2) — `pyproject.toml` only set minimum versions, so long-lived installs kept versions of `python-multipart`, `Pillow`, `cryptography` and `PyJWT` with known CVEs, and fresh installs could pull a breaking major (the cause of BB-142). Those four now require the versions CI tests (`python-multipart>=0.0.33`, `Pillow>=13.0`, `cryptography>=50.0`, `PyJWT>=2.15`). A new `constraints.txt` pins every dependency for Docker, CI and the release binaries; PyPI installs keep open upper bounds so they still get fixes
- **Code-source PATs stay out of git's command line and the clone** (BB-74) — the PAT went into the clone URL, so it showed in the process list while git ran and git wrote it in clear text to the clone's `.git/config`. It now reaches git as an HTTP header in git's environment, scoped to the source's host (needs git 2.31+, which the Docker image's Debian git has)
- **git and context-link no longer inherit the server's secrets** (review S8) — they ran with the full environment, including provider API keys, `CONFIG_SECRET` and `JWT_SECRET`. They now get a minimal environment
- **A refresh token's secret is checked** (BB-47) — `/api/auth/refresh` looked the session up by the token's id half and never checked the random half, so `<session id>:anything` refreshed. Sessions now store a SHA-256 of the whole token (migration `0017`), compared in constant time before the reuse check, so a forged token for an old session id also can't revoke the user's other sessions. Logout and a password change's "keep this session" check it too
- **A project always keeps an owner** (BB-48, BB-49) — the only owner could be demoted through `PATCH` on the member, re-adding them with a lower role, or accepting a lower-role invite to their own project, and two concurrent removals of a project's two owners both succeeded. Each path now counts owners and changes the role in one transaction and answers `409`; a refused invite stays pending
- **Removing a member cleans up after them** (BB-64) — their assignments on the project's models (which kept notifying them) and their notifications from that project are deleted with the membership
- **Project-scoped tokens see only their project's notifications** (KL-4) — `GET /api/notifications`, marking one read and mark-all-read now honour a PAT's project scope; notifications record their project (migration `0018`, backfilled)

### Added

- **`PARANOID_REGISTRATION=open|admin_only`** — with auth on, registration was open to anyone who could reach the server, and every account could create projects and run models on the instance's provider keys. `admin_only` lets only an instance admin create accounts (new **Create user** form under Admin → Users) and projects; the Register page and the Login page's link say registration is closed. Default `open`, as before. New unauthenticated `GET /api/auth/options` tells the login pages which mode is on

### Fixed

- **Direct Anthropic runs work on `anthropic` 2.x** (BB-142 follow-up) — 1.6.0's fix sent `temperature` in the request body when the SDK no longer took it as an argument, but `anthropic` 2.0 and later send API version `2026-10-21`, which rejects `temperature` on every model ("Extra inputs are not permitted"). Every LLM call failed and every run fell back to rules-only, on fresh `pip install`s, in the Action and in the Docker image (`constraints.txt` pins 2.6.0). Found in a live run on 2.8.0; the unit tests mock the client. `temperature` is now sent only by a 0.x/1.x SDK, and that error is also recognised as a temperature rejection, so a call retries without it. Current models (Sonnet, Haiku and Opus 5.5) already accept only the default temperature; older models such as Sonnet 4.6 now run at the API default on a 2.x SDK
- **A re-index can't be scheduled twice** (review C5) — two requests arriving together both passed the in-progress check and queued two full clone + index runs; the second now gets `409`
- **`GET /api/models?limit=` is bounded to 1–500** (review C6) — a negative limit returned every model (SQLite treats a negative `LIMIT` as unlimited)
- **A startup warning when auth is on and `TRUSTED_PROXIES` is empty** (review A4) — behind a reverse proxy every user then shares one rate-limit bucket (10 logins and 5 pipeline runs a minute for the whole team)
- **SARIF output is valid against the OASIS 2.1.0 schema** (BB-70) — each mitigation was a `fixes[]` entry without the required `artifactChanges`, so strict validators rejected every result that had one (GitHub accepts it). Mitigations are now in `result.properties.mitigations` as `{type, text}`. `automationDetails.guid` is only set when the model ID is a real UUID. A test validates exports against the vendored OASIS schema
- **Markdown threat details render one item per line** (BB-67) — Target, DREAD, CVSS and ATT&CK/ATLAS ran together into one paragraph; they are a list now
- **Markdown and PDF show where a dependency finding was found** (BB-68) — a dependency threat's package, file and line were only in SARIF and JSON
- **Attack trees and test cases count toward a model's usage** (BB-78 follow-up) — the web Generate buttons didn't add their tokens, or refusals, to the model's usage summary (the CLI's `--enrich` did)
- **Semgrep in CI is the version the Docker image ships** (review I3) — CI installed the newest Semgrep into the app's environment while the image pinned 1.178.0, so rule-pack tests could pass in one and fail in the other. CI now installs `SEMGREP_VERSION` from the Dockerfile into its own venv, and fails if the scanner tests can't find it instead of skipping them
- **An unusable data directory stops the server with one line** (BB-141) — on Docker, the "not writable by uid 1000" fix was followed by a ~100-line startup traceback on every restart; the server now logs the fix and exits with status 1
- **Cloning a large repository no longer stalls the server** (review A3) — the post-clone path check, the indexing progress count and deleting a clone ran on the event loop, blocking every request and SSE stream for seconds on a big monorepo. They run in a thread now
- **An archived project is read-only** (BB-50, BB-135) — archiving only hid a project from its members' lists: editors could still change models, threats and comments, run pipelines and move sources into it. Every content change in an archived project now answers `403`, for every role, admins and auth-off mode included; member management still works. New `POST /api/projects/{id}/unarchive`, and `GET /api/projects?include_archived=true` lets an owner find an archived project. Project Settings gets Archive / Unarchive, the switcher marks archived projects (it said "personal" under every project), and edit controls (including context Add/edit/delete and comment Post/Reply/Edit/Delete) are hidden while a project is archived. The context Add/edit/delete buttons on Results are also hidden from viewers now, who could never use them
- **Re-extract keeps context you edited or added** — nothing ever marked a row as user-edited, so Re-extract deleted renamed, edited and hand-added assets, flows and trust boundaries along with the generated ones. Adding or editing one in the Context section now marks it, and Re-extract keeps it. The new extraction doesn't save its own copy of a kept row: a renamed asset stays once under its new name, and new flows to it use that name (new column `generated_key`, migration `0016`)
- **Re-extract with the provider down no longer wipes the model** — `/extract` cleared the generated context, all threats and the dependency analysis before its first LLM call, and with the provider unavailable the pipeline fell back to the rule engine and saved rules-only threats from a step that promises none. Now a provider failure ends the extraction with a failure event and nothing saved, and the old context is only replaced once the new extraction has produced its flows, so a failure part-way leaves the model as it was. Re-extract also uses the model's iteration count and the project's default temperature, as Run does
- **Re-run uses the context as you left it, and keeps the dependency analysis** (BB-82) — Re-run cleared the model and extracted it again, so edits made on the Context page (including Edit Context → Re-run) were thrown away, and since the manifest isn't stored the Dependencies section was empty after every Re-run. Re-run now generates threats from the stored assets, flows and trust boundaries and replaces only the threats; Re-extract is the way to regenerate the context. Without a manifest it reuses the stored dependency scans (and says so), and Re-extract keeps them too. A run that uploads new diagrams or uses a code source still extracts again, keeping edited rows
- **A rejected wizard run no longer leaves an empty model or loses the form** (BB-122) — the wizard created the model, started the run and navigated away at once, so a run the server rejected (a bad diagram or manifest) left an empty `pending` model and lost everything typed. The wizard now waits for the server to accept the run before leaving; on a rejection it stays put with its input and shows the reason. It sends the new `discard_model_on_reject` form field, so the server deletes the model it just created when the run is rejected, if that model never held data. Error messages from a `422` now read as `field: message` instead of `[object Object]`
- **A model left "in progress" by a server stop or crash is marked failed at startup** (BB-72) — runs live in the server process, so one cut off by a restart showed as running forever
- **Choosing a provider no longer keeps another provider's model** (BB-97) — `paranoid run --provider ollama` ran Ollama with the configured Claude model ID, never read the config file's key or model for the chosen provider, and failed if the configured provider had no key. It now uses the chosen provider's key and model from the config file, else that provider's built-in default (`gpt-4.1`, `llama3.1:8b`); Bedrock asks for `--model`. The web has the same rule: a project or instance default model is only paired with the provider it belongs to (a project set to OpenAI with no model used to get the instance's Claude model)
- **Project defaults can be reset, and bad values are refused** (BB-132) — clearing a field on Project Settings failed with "[object Object]" (a cleared number box sent `0`) and an override could never go back to "inherit". A blank field now resets it. The API rejects an unknown provider and a temperature above 1.0 (the instance-wide limit)
- **Multi-step database writes are atomic under concurrency** (review C4) — `db.writer()`'s `BEGIN IMMEDIATE` ran on the connection every other query shares, so any other request committing in the middle of the block committed half of it (a diagram set's delete without its inserts), and two such blocks at once failed with "cannot start a transaction within a transaction". It now runs on its own connection behind a lock. Saving a run's threats, assets and flows is one transaction per step instead of a commit per row (review P1)
- **`PATCH /api/config` checks what it stores** (BB-133) — it accepted a blank model, a `file://` Ollama URL and a path-like AWS region, after which runs fell back to rules-only. These are now `422` with nothing applied; re-sending the current Ollama URL (as Settings does on every save) is always accepted. `test-provider` applies the same URL check

### Changed

- **Reads use the read-only connection pool** (review A1) — the pool of read-only connections was opened at startup but most reads skipped it: 52 read-only queries (models, threats, context, projects, comments, code sources, RAG search) ran on the one connection every write shares, so a read could see another request's uncommitted write. They now run on the pool and see committed rows only. A read inside `db.writer()` or inside another read is refused at once instead of reading stale rows or waiting forever for a free connection. The test database now uses real read-only connections too, so a test can catch a read that depends on uncommitted state
- **`backend/db/schema.py` holds only the init entry point** (review A2) — the 22 `CREATE TABLE` strings, the index list, `SCHEMA_VERSION` and `get/set_schema_version` were a second copy of the schema that nothing used since the migrations took over; the `schema_migrations` table is the only schema version

## [1.6.1-rc1] - 2026-11-03

Release candidate for 1.6.1: the security and data-loss fixes from the 2026-11-02 code review. A pre-release, so `pip install paranoid-cli` still installs 1.6.0; use `pip install --pre paranoid-cli` or `paranoid-cli==1.6.1rc1` to try it, and `theAstiv/paranoid@v1.6.1-rc1` for the GitHub Action (`@v1` stays on 1.6.0). No database migrations.

**Upgrading with auth on:** serve Paranoid over HTTPS or use it through localhost — on another plain-HTTP origin users are signed out every 15 minutes, and the server now warns about it at startup. A browser client on another origin that sends cookies must now be listed in `CORS_ORIGINS`.

### Security

- **`CORS_ORIGINS=*` no longer allows credentialed cross-origin requests** — with the default `*`, the server ran `CORSMiddleware` with `allow_credentials=True`, which makes Starlette echo any request Origin back with `Access-Control-Allow-Credentials: true`, so any site could read credentialed `GET` responses if a cookie ever stopped being `SameSite=Strict`. A wildcard now drops credentials; a concrete origin list keeps them for those origins only. The web UI is same-origin and is unaffected; a cross-origin browser client that sends cookies must now be listed in `CORS_ORIGINS`
- **Code-source `ref` can no longer inject git options** — `POST /api/sources` used to pass `ref` straight to `git checkout`, so an editor could submit `--orphan` or `--pathspec-from-file=…` and git parsed it as an option. A ref must now be a valid git ref name that doesn't start with `-` (`422` otherwise). The clone step checks stored rows again before running git, passes a named ref as `--branch=<ref>`, and puts `--` before the clone URL and directory
- **Rate limits on registration and the per-model LLM routes** — `POST /api/auth/register` (open, and an argon2id hash per call) is limited to 5 per minute per IP in its own bucket, so sign-up spam can't use up the logins of others behind the same address. `POST /api/models/{id}/analyze` and `/extract` make LLM calls and now share the 20/min enrichment limit; `/analyze` is viewer-level, so a viewer could previously drain the instance's API key budget
- **`GET /api/config` requires a login when auth is on** — it returned the provider, model, AWS profile, Ollama URL and where each API key comes from to anyone. With auth off nothing changes. The web UI now loads config after sign-in, so opening Register with auth on no longer bounces to Login

### Fixed

- **Code sources on a non-default branch or tag** — a branch or tag other than the remote's default always failed with `pathspec '…' did not match`, because the shallow clone only fetched the default branch before the checkout. Named refs are now cloned with `--branch`; commit SHAs still get a full clone and a checkout
- **Sidebar version** — the web UI's sidebar said `v1.5` on every release since 1.5. It now shows the server's version from `GET /api/config`, once config has loaded
- **Release workflow package check** — `release.yml` ran `twine check dist/*` and uploaded `dist/*` as the artifact PyPI publishes; anything else in `dist/` would have failed the check or been sent to PyPI. Both are now scoped to `dist/paranoid_cli-*` (as `ci.yml` already was), and the upload fails if no package was built
- **Pre-release tags** — a tag with a suffix (`v1.6.1-rc1`) now creates a GitHub pre-release instead of the repo's "Latest" release, and CI's Action version check reads a PEP 440 pre-release version (`1.6.1rc1`) whole instead of cutting it to `1.6.1` and failing
- **Re-extract no longer loses context when the tab closes** — `POST /api/models/{id}/extract` ran inside its own SSE response: it cleared the generated assets and flows first, so leaving the page mid-extraction left the model without them and nothing regenerated. It is now a background task like `/run` (`GET /run/events` follows it), and `/run` and `/extract` on the same model refuse each other with `409` instead of both writing assets
- **A run that fails to start is marked failed** — a database error while clearing the previous run or setting the status left the model `pending` or `in_progress` with no run behind it; it is now marked `failed` with a failure event
- **Auth on plain HTTP is now explained and warned about** — the refresh cookie is `Secure`, so on an `http://` origin other than localhost (a LAN IP, `http://paranoid.internal`) browsers drop it and every user is signed out when the 15-minute access token expires. The cookie stays `Secure`; `docs/authentication.md` now states that auth on needs HTTPS or localhost, and the server logs a startup warning for each plain-HTTP, non-loopback `ALLOWED_ORIGINS` entry when `PARANOID_REQUIRE_AUTH=true`. The same doc no longer says registration "can be restricted" (there is no such setting), and `SECURITY.md`'s auth section now covers the rate limits, open registration, the cookie, access-token storage, CORS and `/api/config`
- **Re-extract errors no longer end with a success toast** — the Context page showed "Context extracted successfully" after a refused (`409`) or failed extraction too

### Changed

- **Floating `v1` tag** — `v1` now exists (pointing at v1.6.0) and `release.yml` moves it to each new 1.x release after the GitHub Release is created, skipping pre-releases, so `uses: theAstiv/paranoid@v1` follows the latest 1.x. `docs/github-action.md` documents both pin styles
- **README and web UI guide refresh** — README gains a header image, the pre-flight gap check, editable context and Model Diff in Features, a "Hand off to a coding agent" section (the Markdown export) and a Roadmap; `docs/web-ui-guide.md` documents the wizard's pre-flight panels and what Re-run and Re-extract delete (both discard context edits, and Re-extract also deletes threats without regenerating them). Docs only
- **Root directory tidy** — the manual dev script `test_pipeline.py` and the `build-test.sh` / `build-test.bat` wrappers moved from the repository root to `scripts/` (the wrappers now `cd` to the repo root first, so they work from anywhere). No change to the package or the app

## [1.6.0] - 2026-10-23

### Highlights

- **Dependency capability engine** — give a run an npm `package.json` (and lockfile) and Paranoid scans each dependency's published tarball with Semgrep for what it can do (network, process, filesystem, install hooks, …), compares a release with the previous one, and checks the npm tarball against its GitHub source. The findings become dependency threats in the same model. Needs [Semgrep](https://semgrep.dev) on `PATH`; the Docker image includes it
- **Multi-user collaboration** — local accounts, projects with owner/editor/viewer roles, personal access tokens, comments, assignees and notifications. Off by default: with `PARANOID_REQUIRE_AUTH=false` every caller is the instance admin, as before
- **More providers and cheaper runs** — AWS Bedrock as a provider, per-step model routing (the extraction steps on a fast model; threat generation and gap analysis always on the main model) and effort settings for Claude and GPT models
- **Richer threat models** — several diagrams per model with ELK-rendered Mermaid, ATT&CK/ATLAS techniques on every threat, CVSS v3.1 next to DREAD, and MAESTRO applicability with a coverage check
- **CI** — GitHub Action inputs for dependencies, scoring, the fast model and Bedrock; SARIF results carry physical locations and `security-severity`; release binaries are named per platform, so the Linux binary is published (v1.5.0 had none)

**Upgrading:** database migrations `0002`–`0015` run automatically at startup; back up `data/paranoid.db` first. The dependency engine needs Semgrep installed separately when you install from PyPI.

### Added

- **`tests/test_pipeline_e2e.py` runs on any provider** — the six code-as-input and diagram E2E tests used to be hard-wired to the direct Anthropic API. They now take their provider and model from `BENCH_LIVE_MODEL` / `BENCH_LIVE_PROVIDER` like the `tests/live/` suites (`tests/live/_provider.py`; default unchanged: direct Anthropic with `DEFAULT_MODEL`), so `BENCH_LIVE_MODEL=SONNET_55 pytest -m live tests/test_pipeline_e2e.py` runs them on Bedrock. The file is now marked `live`, so a plain `pytest tests/` deselects it instead of making paid calls whenever a key is configured; the provider timeout matches the live suites (240 s, was 120 s). Tests only; no product change

- **MediaDrop checklist threshold checked on Claude** — the 0.81 match threshold (calibrated on gpt-4.1) was checked against 3 hand-graded Sonnet 5.5 runs on Bedrock and kept for both families: 0 false positives, 12 misses of 54 graded positives. The Sonnet runs had only one negative, so the false-positive side still rests on gpt-4.1, and Claude recall is approximate (the matcher was off by up to 6 items per run against the hand grades). Neither family caught MD-19 (shared webhook HMAC key lets one partner forge deliveries to others) on any run. Bench fixture and docs only; no product change

- **OpenAI reasoning effort, for GPT-6 (Sol/Luna) directly and on Bedrock** — new opt-in `OPENAI_REASONING_EFFORT` (`none`/`low`/`medium`/`high`/`xhigh`/`max`). The OpenAI provider sends it as `reasoning_effort`; OpenAI-family models on Bedrock (matched on the model ID: `openai.` or `gpt-`) get `reasoning_effort` in `additionalModelRequestFields`. Any level other than `none` omits `temperature`, which GPT-6 models reject once reasoning is on (they default to `medium`). The OpenAI provider now also drops `temperature` or `reasoning_effort`, and switches `max_tokens` to `max_completion_tokens`, after one failed call if the model rejects them, and remembers it, like the Anthropic and Bedrock providers; before this a GPT-6 model would 400 on every step and the run would fall back to the rule engine. The provider's `effort` (shown in the Run Summary) reports the level actually in effect. Unset changes nothing for `gpt-4.1`/`gpt-4o`. Never sent to the fast model, and `ANTHROPIC_EFFORT` never reaches OpenAI models. **Unverified live:** the Bedrock field name is an assumption carried over from gpt-oss, and no GPT-6 call has been made; the fallback is what keeps a wrong guess from failing a run. Bench: new slots `GPT_SOL`, `GPT_LUNA` (Bedrock) and `GPT_SOL_DIRECT`, `GPT_LUNA_DIRECT` (direct; no default model IDs), `OPENAI_REASONING_EFFORT` recorded in each run's env snapshot

- **Coverage guard and stop reporting** (B3, BB-15, BB-16) — when gap analysis says "stop" (or the STRIDE-balanced shortcut would) while a STRIDE category has **no LLM threats**, or an *applicable* MAESTRO category (from the B2 asset tags) has none, the run now takes **one** targeted extra pass per run, with a gap text naming the empty category (and, for MAESTRO, the components that made it applicable). It never fires on the last iteration (so never with `-n 1`), a MAESTRO category with no matching component never triggers it, and "unknown applicability" (no asset matched a rule) never triggers it. If the category is still empty afterwards, or dedup saturation fires, the stop is accepted and recorded. Seeded, rule-engine and dependency threats don't count as coverage. The run's usage summary (`usage` on `GET /models/{id}`, the COMPLETE event, the CLI summary and the Results "Run Summary" card) now carries `stopped_reason`, which survives a page reload, and a `coverage_guard` report: whether the guard fired, which categories still had no LLM threats, and which MAESTRO categories were N/A. **Cost:** a run that would have stopped with an empty category now spends one more iteration (one `generate_threats` call, two in a hybrid run, plus a gap call unless it was the last iteration); runs with no empty category are unchanged. No schema migration, no prompt template change

- **Real-malware recall benchmark (BM1)** — `python -m tests.bench.malware` runs the dependency engine over 20 real malicious npm packages from DataDog's `malicious-software-packages-dataset` (`tests/bench/fixtures/bm1-samples.json`, fetched as encrypted zips by `scripts/fetch_bm1_samples.py`; never installed or run). Compromised releases are judged against their previous clean release, scanned as a control. First result (2026-10-15): 12/20 flagged, compromised releases 9/14 and malicious-intent packages 3/6, every miss named in `docs/benchmarks.md` §7.4. Bench code and docs only; no product change

- **MAESTRO applicability per asset** (B2, migration 0014) — `assets` gains `maestro_categories`, a JSON list of the MAESTRO categories the asset makes applicable, derived from its name and description by deterministic keyword rules in `backend/pipeline/nodes/maestro_tags.py` (no LLM call; conservative, so a miss is preferred to a wrong tag). Tags are filled on save, on asset create/edit and once at startup for older models. MAESTRO `generate_threats` now receives an `<applicable_maestro_categories>` block naming the applicable categories and those with no matching component (input only: the output schema and the cached shared context are unchanged; no block when nothing matched). New `GET /models/{id}/maestro-coverage` (viewer) and a `maestro_coverage` object plus decoded `maestro_categories` in the JSON export give each of the 13 categories a status: covered, not covered, N/A (no component in the model) or not assessed (no asset could be tagged). Results shows a MAESTRO coverage panel for MAESTRO/hybrid models. Also fixes the web pipeline's save step, which stored `maestro_category = NULL` for every threat (only the CLI path stored it), so MAESTRO runs started from the UI had no categories to report; models saved earlier keep NULL categories and show as Not covered until re-run. Rejected threats don't count as coverage. The backfill re-runs when the tagging rules change. No change to threat counts or cost; the coverage guard (B3) is what will use the applicable set. **Known limitation (10-15 live runs):** the vocabulary misses some categories that do have threats. Supply Chain only knows *model* supply chain (pretrained models, model hubs), while the rule engine also files software supply-chain threats there, so a MAESTRO run with dependencies usually shows Supply Chain as N/A in the Run Summary even though the coverage panel lists its threats. Generic monitoring and domain-implied fairness are missed too. The coverage panel is unaffected (a category with threats always counts as covered), but an N/A category gets no coverage-guard pass

- **Flows, trust boundaries and threats link to their assets** (#13, migration 0013) — `flows` and `trust_boundaries` gain `source_asset_id` / `target_asset_id`, and `threats` gains `target_asset_id` (all `ON DELETE SET NULL`, so deleting an asset falls back to the original text). Links are derived after extraction by local name matching (exact, then normalised, then the asset named earliest in the text) — the LLM prompts and schemas are unchanged and a model can't set a link. A tie between two assets stays unlinked rather than guessed. Links are filled after each pipeline save and when flows, boundaries, assets or a threat's target are edited; models saved before this release are linked once at startup. The IDs appear in the flows/trust-boundaries/threats API responses and the JSON export; Results and the threat card show a linked endpoint as an accent chip, unlinked text as before. Measured on saved models: 90% of flow endpoints and 89% of boundary endpoints resolved on the messy dev database. On fresh runs (10-15, Sonnet 5.5 / Haiku 5.5 on Bedrock, `gpt-6-luna`, gpt-4.1) most runs resolved every endpoint, but 2 of 6 Bedrock runs resolved only 20% and 46%: the extractor sometimes returns no component assets to link to, or names a flow endpoint in shorthand ("API container" for the asset "Express API container"), which the resolver deliberately doesn't guess. `scripts/measure_component_resolution.py <db copy>` reproduces the numbers

### Security

- **The provider test let any logged-in user choose the server's AWS profile and region** (BB-20) — `POST /config/test-provider` used `aws_profile` / `aws_region` from the request body for anyone, so a caller could make the server load a credentials profile the operator hadn't picked and spend a one-token Bedrock call with it. A profile or region other than the configured one now gets the same rule as a different Ollama URL: `X-Config-Secret` when `CONFIG_SECRET` is set and, with auth on, an unscoped instance admin; otherwise 403, and no AWS call is made. Sending the configured values, as the Settings page does, works for every logged-in user. Not an SSRF: botocore builds the endpoint from the region and rejects invalid region names. Auth off without `CONFIG_SECRET` is unchanged
- **Mermaid sanitizer could rebuild what it removed** (BB-12, CodeQL #10–14) — the pre-render clean-up in `mermaid_sanitize.js` ran each strip once, so `<scr<script>ipt>`, `javajavascript:script:` and double-encoded entities such as `&amp;#106;avascript:` left a live tag or scheme, and `&amp;` was decoded before `&lt;`/`&gt;`. Decoding and stripping now repeat until the text stops changing (a string that never settles is rejected as empty). This is defence in depth: Mermaid's `strict` security level, its DOMPurify pass and the CSP already neutralised these in the 10-13 browser pass
- **Generated first-run admin password stays in the log** (BB-14, CodeQL #45) — decided to keep it: with `PARANOID_ADMIN_PASSWORD` unset the server logs a random password once. `docs/authentication.md` now says anyone who can read the logs can read it, and to set the variable (and rotate after first login) for shared deployments
- **Code sources were not project-scoped, and a git URL could carry credentials** (BB-19, BB-08) — with `PARANOID_REQUIRE_AUTH=true`, `GET /sources`, `GET /sources/{id}`, `GET /sources/{id}/events` and `POST /sources` needed only a login (the list showed every project's repositories), `POST /sources` stored no project, and a model run accepted a `code_source_id` from any project, so an editor of one project could feed another project's code into their model. Sources now belong to a project (`project_id` on create, default the Default Project; `?project_id=` on the list): reads need viewer, create and re-index editor, delete owner, the list only returns your projects' sources, a project-scoped token reaches only its project, and a run refuses a source from another project (`403`, with auth off too). The `(git_url, ref)` uniqueness stays instance-wide, so adding a repository another project already has returns `409`. The Code Sources page and the wizard's source step follow the active project. **Upgrade note:** every existing source sits in the Default Project (migration 0002 put it there), and a run now refuses a source from another project, with auth off too. If your models live in other projects, move each source with `PATCH /api/sources/{id}` `{"project_id": "<project id>"}` (owner of the source's project, editor of the target; admins can do both) before running those models again. Separately, `POST /sources` rejects a URL with a username or password (they were stored and returned in plain text); migration 0012 strips existing ones and gives sources without a project the Default Project. The token is moved into the encrypted PAT field only when the source has none and the URL held `user:token@` or a token with a known prefix (`ghp_`, `github_pat_`, `glpat-` …); a bare `https://alice@host` is just a username and is dropped, and for `user:app-password@` hosts that need the username, re-enter it. If stripping makes a row a duplicate, it is renamed `…#duplicate-<id>`, marked failed and must be re-added. Auth off is unchanged
- **Source ids are validated before they become file paths** (CodeQL path-injection group) — `clone_dir_for` and `index_db_for` raise `ValueError` unless the id is exactly 32 lowercase hex characters (what the server generates), instead of trusting every caller
- **CI workflow token is read-only** (BB-13) — `ci.yml` declares `permissions: contents: read`; none of its jobs writes to the repository
- **LLM endpoints callable without a login, and a server-side probe of any URL** (BB-04, BB-11) — with `PARANOID_REQUIRE_AUTH=true`, `POST /analyze/` and `POST /models/{id}/analyze` spent the operator's LLM tokens for anonymous callers (the model route also read that model's description), and `POST /config/test-provider` made the server `GET` any caller-supplied `ollama_base_url`, a reachability and timing oracle for internal hosts. `/analyze/` now needs a login, `/models/{id}/analyze` needs viewer on the model's project, and `test-provider` needs a login; probing an Ollama URL other than the configured one needs `X-Config-Secret` when `CONFIG_SECRET` is set and, with auth on, an unscoped instance admin (otherwise 403, and the URL is never contacted). The Settings page sends the config secret with the connection test. Auth off is unchanged
- **A project-scoped PAT acted with its owner's full rights** (BB-03) — `pat_project_id` was loaded but never checked, so a token scoped to project B could change, delete and add members to project A, edit its threats and bulk-update them. A scoped token is now limited to its project on every route that resolves a project: model, threat and comment routes, source reindex/delete, project and member routes, invitations, bulk status, and the project and model lists; it cannot create projects, create models elsewhere, manage tokens (it could mint an unscoped one) or use admin routes. An instance admin's scoped token is limited too. `POST /models/` also now requires editor on the target project when auth is on (a logged-in user could previously create models in any project). Notifications are not project-scoped yet (code sources are, see the BB-19 entry). Unscoped tokens keep their owner's memberships. `POST /auth/tokens` now accepts an optional `project_id` (the caller must belong to it), so scoped tokens can be created through the API. Auth off is unchanged
- **Read routes enforced no project membership with auth on** (BB-01, BB-02) — with `PARANOID_REQUIRE_AUTH=true`, `GET /models/{id}/assets|flows|threats|trust-boundaries|stats` needed no token at all, and `GET /models/{id}`, `GET /export/{id}`, `GET /threats/{id}` (+ `/attack-trees`, `/test-cases`) and `GET /models/{id}/diff` only needed *a* login, so any user could read any project's models; `GET /models/` listed every project's models. All now require viewer on the entity's project (the diff needs viewer on both models), and the list only returns models from the caller's projects (instance admins see all). Auth off is unchanged. Non-admin users no longer see pre-v2 models in the Default Project until they are added as members of it; the `require_role` docstring no longer claims a Default Project exception (BB-05)
- **Frontend lockfile refresh** — clears 7 open Dependabot alerts: `dompurify` →3.4.16 (via mermaid; IN_PLACE sanitizer issues, a mode neither mermaid nor Paranoid uses), `devalue` →5.9.4 and `source-map-js` →1.2.2 (dev/build only)
- **Frontend dependency audit** — resolved all 19 Dependabot alerts: `mermaid` →11.16.1 (CSS injection, prototype pollution, DoS), `postcss` →8.5.23 (path traversal), `vitest` →4.1.11 (path traversal via mocker), `dompurify` →3.4.13 (XSS), plus transitive patches for `undici`, `brace-expansion`, `browserslist`, `baseline-browser-mapping`
- **Vite 5→8, Svelte 4→5** — clears remaining dev-server CVEs; Svelte 5 runs in legacy mode (all existing component syntax unchanged)

### Fixed

- **Direct Anthropic runs failed on every call with `anthropic` 2.1.0** (BB-142) — the SDK removed `temperature` from `messages.create`, so passing it raised `TypeError` before any request was made, and a fresh install picks up 2.1.0. When the installed SDK has no `temperature` argument it now goes in the request body; a model that rejects it is still handled by the existing retry. `examples/arsenal-deps/inject_incident.py` also uses the configured provider now instead of always direct Anthropic (BB-143)
- **Results stayed "In Progress" after a run started from the wizard** (BB-137) — the wizard opens Results while its run is going, and nothing reloaded the model when the run ended, so the status, the gap-analysis line and the panels stayed stale until you navigated away. Results now reloads the model and its panels when that run ends
- **Offline dependency runs failed even with a warm cache** (BB-85) — `analyze_package()` always asked the npm registry first, so with no network every package failed with `ConnectError` before the source cache was consulted. Each successful online resolve (including the GitHub ref, for `--deps-source both`) is now saved to `DEPS_CACHE_DIR/_resolved/<name>@<version>.json`, written atomically and kept out of the source cache directories that Semgrep scans and drift compares. When the registry can't be reached (connection, timeout or proxy error; never a 404 or an unknown version), that metadata is used and a complete cache entry serves the rest with no network: the GitHub ref isn't re-probed when its source is already cached. Without cached metadata the package fails with "registry unreachable and no cached metadata". `PackageAnalysis.resolved_from_cache` marks a replayed result; the dependency table shows it as a `cached-metadata` flag and the CLI prints a note. Saved metadata isn't evicted with its source entry (a few hundred bytes each; a stale one is harmless). Also: the ANALYZE_DEPENDENCIES message counted failed packages as analyzed ("Analyzed 8 direct dependencies, 0 skipped" with 8 errors). It now reads "Analyzed N direct dependencies: X ok, Y failed, Z skipped", the event's data gains `failed_count`, and a sweep where every package failed is a `warning` event (amber in the web log, yellow in the CLI) instead of `completed`. `paranoid deps scan-manifest` counts failures in its header the same way. **Demo prep:** caches warmed before this fix have no saved metadata; re-warm `DEPS_CACHE_DIR` online once (run scenario 1) before going offline
- **Web runs ignored `SIMILARITY_THRESHOLD`** (BB-79) — `POST /models/{id}/run` never passed it to the pipeline, so web runs always deduplicated at 0.85; only CLI runs used the setting (or the Settings PATCH)
- **OpenAI content-filter stops and refusals are reported as refusals** (BB-80, BB-81) — `ContentFilterFinishReasonError` (an `OpenAIError`, not an `APIError`) escaped `generate_structured` as a raw SDK error, so no `except ProviderError` fallback caught it and the run failed. It, and a `message.refusal` with no parsed output, now raise `ProviderRefusalError`, so the run falls back as for any provider error and counts the refusal in `refusal_count`
- **A password change kept the user's other sessions alive** (BB-75) — `PATCH /api/auth/me` with a new password now ends every other refresh session for the user (deleted, so a stale token is just invalid instead of tripping reuse detection). The browser session making the change keeps its refresh cookie; a bearer-only caller logs in again. Documented in `docs/authentication.md`
- **A refused `PATCH /api/config` had already applied other fields** (BB-76) — the env-managed and whitespace-only checks on the API-key fields ran after the other fields (and an earlier key) were applied, so a 400 still changed the instance's settings. Every key field is now checked first, and a refused request changes nothing
- **Small validation gaps** (BB-51, BB-52, BB-53) — `POST /api/auth/tokens` returned the stored `token_hash` next to the raw token; it no longer does. `POST /api/models/` accepted a whitespace-only title or description (`min_length` counted the spaces), and `PATCH /api/models/{id}` could blank either; both now need 1 (title) / 10 (description) non-whitespace characters, and the PATCH title keeps the 200-character cap. The text is stored as sent
- **A wrong password said "Session expired"** (BB-112) — the frontend treated a 401 from `/auth/login` as an expired access token, tried a refresh and then reported "Session expired — please log in again". Login, register and refresh themselves no longer go through refresh-and-retry, so Login shows the server's message
- **Viewers saw buttons the server refuses** (BB-44, BB-62) — with auth on, a project viewer saw "New Model" (sidebar, Home, Dashboard), Review's bulk actions, selection checkboxes, per-threat Approve/Reject and DREAD/CVSS edit pencils, and Results' Edit Context, Re-run and status buttons, all of which return 403. One helper (`canEditProject` in `frontend/src/lib/utils.js`) now hides them unless the user is an admin, owner or editor; an unknown role (auth off, not loaded yet, or a model from another project than the active one) keeps them, as Code Sources does. Comments, assignees and the attack-tree / test-case links are unchanged. The server still enforces every role. Frontend only
- **Posting the first comment on a threat hid it** (BB-63) — the inline comments collapsed to a "Show comments (1)" chip as soon as the count went from 0 to 1. They now stay open when the count goes up
- **Review had no Dependency source filter** (BB-66) — the option now appears when the model has dependency threats
- **Settings kept Test results after their inputs changed** (BB-43) — the Anthropic/OpenAI key and the Bedrock AWS profile and region now clear their result on edit (and on Replace / Clear / Undo / Cancel), as the Ollama URL already did
- **Error toasts never went away** (BB-87) — they now clear after 8 s (success stays 4 s), a timer only clears its own toast, and signing out clears any toast
- **Review's "Approve Critical+High" skipped DREAD 6.0 threats that showed a High badge** (BB-128) — Review banded high as `> 6`, the badges `>= 6`. One `dreadBand()` in `frontend/src/lib/utils.js` (critical ≥ 8, high ≥ 6, medium ≥ 4) now drives every DREAD colour, chip and label and the bulk buttons
- **Review's bulk buttons ignored the filters** (BB-127) — Approve Critical+High, Reject Low, Approve all and Reject all built their lists from every pending threat, so with a filter showing nothing "Reject all (24)" rejected 24 hidden threats. They now act on the filtered list, their counts match the screen, they read "Approve all shown" / "Reject all shown" while a filter is on, and a bulk reject asks first ("Reject 24 threats?")
- **Review kept the previous model after a hash change** (BB-88) — going from `#/models/A/review` to `#/models/B/review` kept A's threats (and Export then exported B). Review now reloads when the model ID changes and resets its filters, selection and comment counts
- **"Coverage was sufficient" on rules-only runs** (BB-131) — Results showed it whenever there were no gap summaries, including runs where the provider was offline and gap analysis never ran. Those now say "Gap analysis didn't run (rule engine only)."
- **Re-run threw away the model's assumptions and AI flag** (BB-82, partial) — Results' Re-run posted `assumptions: []` and `has_ai_components: false`, and the run route saved the empty list over the stored assumptions. It now sends the stored assumptions; the AI flag is now stored on the model (migration 0015, `threat_models.has_ai_components`) and a run that omits it reuses the stored value (false if no run stored one). Re-run still doesn't re-send a dependency manifest, so dependency analysis is dropped; its tooltip says so
- **Hover-only buttons were invisible to keyboard users** (BB-104) — the model card's delete button and the Edit/Delete buttons on asset, flow and boundary rows now also show on keyboard focus
- **A missing JS chunk reloaded the page forever** (BB-57) — the `vite:preloadError` handler reloaded on every failure, so a chunk missing after the reload too (a broken deploy, a blocked file) looped. It now reloads at most once per 10 s (a `sessionStorage` timestamp; no reload at all if storage is unavailable), and a second failure surfaces as an error, e.g. in DiagramView's error panel
- **Unnamed form controls, and toasts screen readers never heard** (BB-101, BB-102) — Review's per-threat checkboxes ("Select threat: <name>"), sort select and six range inputs, the comment and reply boxes, the wizard's assumption input and the Members invite email/role now have accessible names. The toast container is a `role="status"` live region that stays in the page, so each new toast is announced; error toasts are also `role="alert"`, as is Login's error box
- **Menus didn't close on Escape** (BB-100) — Escape now closes the project, user and notification menus and the Export menu and returns focus to the button that opened them, and closes a comment's reply box (focus back on its Reply button). The menu buttons report `aria-expanded` and `aria-haspopup="menu"`
- **Unknown pages were blank, radios ungrouped, and every tab was titled the same** (BB-113, BB-107, BB-109) — an unknown hash shows a "Page not found" page with a link home; the wizard's framework and dependency-depth radios share a `name` and sit in a `<fieldset>` with a `<legend>` (the code-source radios share a name too); the browser tab is titled per page ("Review · Paranoid", "Settings · Paranoid", …) and New Model has an H1
- **The wizard dropped an assumption that was typed but not added** (BB-123) — Next and Create & Run now add the pending text first (blank is ignored)
- **Settings' Status card kept the old provider after Save** (BB-134) — it re-reads `/health` after a successful Save

- **Every export from the UI returned 401 with auth on** (BB-61) — the Export menu used `window.open()`, a plain navigation that carries no `Authorization: Bearer` header (the token lives in localStorage), so all four formats failed with `Authentication required`. Auth-off servers never checked, which hid it. The menu now fetches through the same authed path as every other call (silent refresh included), saves the file under the server's `Content-Disposition` filename, shows an "Export failed" toast on error, and disables the button while a download is running. No backend change
- **Attack trees are no longer refused by Bedrock's content filter, and a refusal is reported as one** (BB-55) — the attack-tree prompt was written from the attacker's side and sent as a single user message, and Bedrock answered `content_filtered` for 24/36 attack trees on Opus 5.5 and 36/37 on Fable 5.1 (Fable also lost 11/37 test suites), including plain misconfiguration findings. The prompt is now framed as defensive, tactic-level analysis, and the attack-tree and test-case instructions travel as `shared_context`. A refusal on `POST /api/threats/{id}/attack-tree` or `/test-cases` now returns 422 ("the model's safety filter declined…") instead of a 503 "LLM provider error"; the `--enrich` summary counts refused attack trees and test suites; the Anthropic provider raises `ProviderRefusalError` on `stop_reason="refusal"`; and the `bm13-flagship` arms gate on a new `enrich_coverage` check (≥90% of threats have a tree and a suite) so a mass refusal fails the bench.

- **`paranoid run` wrote no file without `-o`, while the docs promised one** (BB-94) — the `--output` help said "default: {input_basename}_threats.json", `docs/cli-reference.md` said "auto" and getting-started's sample showed `Output: my-system_threats.json`, but `run` only writes a file when `-o` is given. Behaviour is unchanged (every run is saved to the database); the help and docs now say so, and a run without `-o` prints `Saved as model <id>; export with 'paranoid models export <id> --format …'`
- **Getting-started's first run failed after `pip install`** (BB-92) — the example files are in the repository, not the wheel. README and getting-started now say so and give a one-line download of the example; README's `deps scan-manifest` example points at your own project's `package.json`
- **`config init` suggested retired defaults** (BB-95) — the OpenAI default is now `gpt-4.1` (was `gpt-4`) and Ollama `llama3.1:8b` (was `llama3`); the wizard says how to set up Bedrock (environment variables, no wizard step); `config show` labels the stored version "Config schema" instead of "Version". The wizard also no longer mutates the built-in defaults (`DEFAULT_CONFIG` was shallow-copied)
- **CLI help printed a literal `\b`, and rewrapped bullet lists** (BB-96) — the `config` docstrings used `\\b` (two backslashes) instead of `\b`; `run`'s "Auto-detects" list and `version`'s list had no marker; `deps --help` cut the `scan` summary at "(e.g.". All fixed. The config-file error messages (unreadable, missing version, provider not configured) had the same escaping bug and printed literal `\n`s; they now break lines
- **CLI reference out of date** (BB-114, BB-116) — `models export` formats are `simple`, `full`, `sarif`, `markdown`, `pdf` (not `json`); the option tables now match `--help` (short flags `-n`/`-q`/`-v`/`-d`/`-y`, the iterations default from config, `prune --older-than` minimum 1, `models review`)
- **The release had no Linux binary** (BB-115) — `release.yml` uploaded the Linux and macOS builds both as `paranoid`, so the macOS one replaced the Linux one (v1.5.0's `paranoid` asset is a Mach-O binary). Binaries are now uploaded as `paranoid-linux-x64`, `paranoid-macos-arm64` and `paranoid-windows-x64.exe`; getting-started's table and README's platform matrix say what v1.5.0 has
- **CLI edge cases** (BB-117, BB-119, BB-120) — `deps scan-manifest` on a JSON-array `package.json` now fails with "expected a JSON object" instead of a traceback (a non-object lockfile is ignored); `models export -o` creates missing parent directories, as `run -o` does; answering "n" to `models review` prints "Cancelled." and exits 0 instead of "Unexpected error" and exit 1

- **A query with no matches no longer drops the run's code context** (BB-56) — context-link answers `{"results": null}` when a search query matches nothing, so `search_symbols` returned `None` and `extract_context` raised `TypeError`, losing every symbol the other queries had found. `search_symbols` now treats a null or non-list result as no matches, `extract_context` tolerates a `None` from it, and `get_code_by_symbol` / `get_file_skeleton` tolerate a null or malformed `results`, `data` or `symbol`. Reproduced on macOS and Windows with context-link 1.0.0

- **Docker crash-looped on a Linux filesystem, and the CLI from a wheel couldn't save runs** (BB-89, BB-91) — nothing created the database's directory except the web server's startup, so `paranoid run` in an empty directory saved nothing and `paranoid models list` failed with `unable to open database file`; and Docker creates a missing `./data` bind-mount source as `root:root 755`, which the app user (uid 1000) can't write to. `ConnectionManager.initialize()` now creates the directory and, if it isn't writable, logs one line naming it and the fix (`sudo chown 1000:1000 ./data`) instead of a bare `OperationalError`. The Docker quick start (README, getting-started) adds `mkdir -p data` before `docker compose up`. A named volume would avoid this altogether but moves existing users' data; left for after Arsenal
- **The PyInstaller binary failed every run** (BB-90, BB-93) — `paranoid.spec` excluded `numpy`, which fastembed needs for technique mapping since 4b-2, so every `run` failed with `No module named 'numpy'`. The spec now bundles numpy, ONNX Runtime's native libraries and the tokenizer. Technique mapping is optional enrichment, so if it can't load (`ImportError`, or an embedding model that can't be fetched) the run now completes with "Technique mapping skipped: …" instead of failing. `release.yml` and `scripts/build_test.py` run the binary once rules-only (provider on a closed port) as well as `--help`. `build_test.py`'s `run_command()` passed `check` twice to `subprocess.run` and otherwise ignored it; a failing step now stops the script, output is decoded as UTF-8, and its pytest call skips `test_pipeline_e2e.py` like CI

- **Threats now record the iteration that produced them** (BB-30) — `threats.iteration_number` was 1 for every threat, including ones a second iteration or the coverage guard's extra pass produced, because no save path set it. The runner now stamps each LLM threat with its iteration before it joins the cumulative list, and both save paths (CLI/API and the web SSE path) store it. Rule-engine, dependency and seeded threats have no iteration and keep the default of 1. Applies to new runs only; saved models keep 1. No schema change (the column already existed)

- **A diagram whose payload was stripped now says it was rejected** (BB-39) — when safety cleaning removed a script, event handler or dangerous URI scheme and what was left no longer parsed (for example a label emptied to `A[""]`), the page showed a Mermaid parse error. It now shows the same "rejected during safety cleaning" message as other rejections, without Retry. Benign repairs (fences, entities, `---`, `click` directives) don't count. Frontend only

- **Results now reloads when only the model in the URL changes** (BB-29) — going from `#/models/a` to `#/models/b` kept the first model's page (MAESTRO panel included) because the page loaded only on mount. It now loads whenever the id changes, clears the old model's assets, flows, diagrams and coverage first, and ignores a slow response for a model that is no longer open. Frontend only

- **No pointless "Retry" on a rejected or empty diagram** (BB-38) — a diagram source the safety cleaning rejects, or a blank one, rendered the same way every time, so the Retry button could not help. It is now hidden for those two cases and kept for render errors that can be transient. Frontend only

- **No stale "Session expired" toast after signing out on Code Sources** (BB-41) — signing out cleared the project, which re-ran the page's list call without a token and left a red toast that the next login still showed. The page now waits for a signed-in user before loading. Frontend only

- **A very long model title no longer widens the page** (BB-31) — a 90+ character title made Results (and any page) wider than a ~1020px window, because the content wrapper in `App.svelte` could not shrink below its text. The wrapper now has `min-w-0`, so the title truncates instead. Frontend only

- **Signing in as another user kept the previous user's project and role** (BB-40) — with auth on, logging in again without signing out left the old `currentProject` selected, so a viewer could see an editor's Add/reindex buttons on Code Sources (the server still refused them with 403), and a project the new user isn't in could stay selected. The project is now re-picked from the new user's list, keeping the same project only if they are a member, with their own role. Frontend only

- **One caller could lock everyone else out of the provider Test button** (BB-21) — the `POST /api/config/test-provider` rate limit (10 per 60 s) was one bucket for the whole process. It is now per caller: the user id with auth on, the client IP with auth off.
- **Settings had no way to test the Ollama URL** (BB-22) — the Ollama URL field now has its own Test button (shown when the field has a value); a refused custom URL shows the server's 403 message.
- **Threat generation could fail outright when its response ran past 16,384 tokens** (BB-33) — `generate_threats` asks for 16,384 output tokens up front, which was also the Anthropic and Bedrock auto-bump ceiling, so a response cut off there (adaptive thinking counts toward `max_tokens`) was never given more room: the step failed, and on 10-16 a live Sonnet 5.5 run lost its second iteration and ended `provider_offline`. The ceiling is now 32,768 (as for OpenAI and Ollama), so such a call gets one bigger attempt; a call allowed more than 16,384 tokens gets a proportionally longer timeout (480 s at 32,768, from 240 s), including `extract_flows`, which starts at 32,768; a response cut off at the new ceiling fails at once with "exceeded the 32768-token ceiling" instead of being retried at the same budget; and the truncation warning names the response's block types, so a future cut-off shows whether thinking filled the budget. Cost changes only when the bigger attempt runs.
- **A second concurrent rejection of `temperature` or `effort` failed the call instead of retrying it** (BB-32) — providers learn lazily that a model rejects a parameter: the first 400 flips a flag and the call is retried without it. When two calls were in flight on one provider (the hybrid run's STRIDE and MAESTRO threat generation), both carried the parameter, the first rejection flipped the flag, and the second then failed the "flag not set yet" check and was raised; on Sonnet 5.5, which rejects `temperature`, it cost a live run its input-context check. A rejection is now retried whenever that call sent the parameter, and the flag is flipped and the warning logged once. Same fix in the Anthropic, Bedrock and OpenAI providers (OpenAI also for `reasoning_effort` and the `max_tokens` to `max_completion_tokens` switch).

- **Code Sources showed buttons the caller's role can't use; sources and models could be created in an archived project** (BB-24, BB-25) — Add and re-index need editor and delete needs owner on the server, but the page showed all three to every role, so a viewer or editor only learned from a 403 toast. A control is now hidden when the project role is known and too low (instance admins and an unknown role keep them; the server still enforces), and a viewer's empty state says to ask an editor. `POST /api/sources` and `POST /api/models/` now return `403` for an archived project, for every role including instance admins and with auth off; before, the API accepted the create and no list a non-admin can see then showed it.

- **Component links missed shorthand endpoint names** (BB-34) — the extractor sometimes names a flow endpoint "API container" for the asset "Express API container", which no resolver tier matched; one 10-15 run scored 46% against the 85% bar because of it. A fourth tier now links text that is the *tail* of exactly one asset name (leading modifiers dropped); a prefix ("Admin" vs "Admin Credentials"), filler-only text ("container") and a tie between two assets stay unlinked. On the saved databases it adds 39 of 4000 flow and boundary endpoints and no threat targets (`paranoid.db` flow endpoints 91%, from 90%). Models saved before this change get their missing links filled once at the next startup (the backfill is now keyed on a resolver version; existing and edited links are never touched). Not fixed: an extraction that returns no component assets at all (nothing to link to), and a prefix like "Redis" for "Redis job queue".

- **`OPENAI_REASONING_EFFORT` had no effect on GPT-6 (Sol/Luna) on Bedrock** — the provider sent the flat `reasoning_effort`, which GPT-6 rejects as an unknown parameter, so after one failed call effort was dropped and every Bedrock Sol/Luna run used the model's default effort. GPT-6 now gets the nested `additionalModelRequestFields = {"reasoning": {"effort": ...}}` (live-verified on both models at `none`, `low` and `max`); gpt-oss keeps the flat field. A rejection that names `reasoning` now also triggers the one-call fallback. Earlier Bedrock Sol/Luna benchmark numbers are default-effort runs.

- **MAESTRO applicability missed software supply chain, observability and credit/hiring decisions; the Run Summary contradicted the coverage panel** — the tagger's Supply Chain rules knew only model supply chain, Monitoring only drift, and Fairness only explicit bias wording, so threats from the LLM, the rule engine and the dependency scan landed in categories reported as "N/A (no matching component)". Added precise phrases (CI/CD, GitHub Actions, npm/PyPI, container images, ML frameworks; observability, telemetry, Grafana; credit/loan/hiring decisions). Audit logs and audit trails are deliberately not Monitoring phrases: they matched databases and key stores that only mention them; saved models re-tag on the next start. The Run Summary and CLI no longer list a category as N/A when it has any threat, and the Results page also drops categories its coverage panel shows as covered, so runs saved before this fix read correctly too. A newly applicable category (Fairness on a loan or hiring system, Supply Chain on a CI/CD or package asset, Monitoring on an observability asset) that has no LLM threat when the model stops early now makes the coverage guard spend its one extra pass (about one more `generate_threats` call plus a gap call, per the B3 entry). Models that run every iteration anyway (Sonnet 5.5 in the 10-15 runs) are unaffected; models that stop after iteration 1 (gpt-4.1) are where it shows.

- **Results page wider than the window; Mermaid message and handler-strip fixes** (BB-28, BB-26, BB-27) — flow and trust-boundary endpoint chips no longer force one line (`whitespace-nowrap`), which had made Results about 2000px wide at a 1440px viewport; they wrap inside their column, and the Results header row wraps instead of widening the page at about 1024px. A Mermaid source the sanitizer rejects (never settles) now says it was rejected during safety cleaning instead of "Mermaid source is empty." The `on*` strip now matches only the standard HTML/SVG event-handler names, so label text such as "online = true" or "once=1" survives; a handler name outside that list is left to Mermaid's strict mode, DOMPurify and the CSP, which remain the real defence. The BB-12 payload tests are unchanged.

- **GPT-6 on Bedrock failed every call on `temperature`** — Bedrock GPT-6 (Sol/Luna) rejects `temperature` whatever the reasoning effort, with "This model doesn't support the temperature field", which the Bedrock provider's retry-without-temperature check didn't recognise; and after a rejected `reasoning_effort` the retry put `temperature` back, so that fallback died too. Every step fell back to the rule engine. `temperature` is now never sent to OpenAI-family Bedrock models other than gpt-oss (decided independently of effort), and the check also matches "doesn't support" / "does not support". Verified live 2026-10-15: `reasoning_effort` in `additionalModelRequestFields` is an unknown parameter for GPT-6 on Bedrock, so `OPENAI_REASONING_EFFORT` is dropped after one failed call there (logged) until the right field name is known. gpt-oss is unchanged

- **The active project was forgotten on reload, and the wizard's description box blinked** (#141) — after selecting a project, a reload landed on the newest one instead, because `App.svelte` activated the first project and `GET /api/projects` sorts newest first. The selected project id is now kept in `localStorage` and restored on load, falling back to the first project if it's gone or you're no longer a member. The New Model wizard's description textarea carried the caret-blink animation and faded in and out continuously; removed. Frontend only

- **The gap text was lost when the model said stop** (BB-16) — on a stop the text went only into the live event, so a finished run couldn't show why it stopped. It is now saved in `gap_summaries` (the model's text, or "Coverage balanced across all STRIDE categories" for the deterministic stop; nothing is invented when there is none). The Results gap card's subtitle now says the last entry records why the run stopped
- **The CLI dropped `refusal_count` and `effort` from the usage summary** when a pre-flight call was merged into it; they are carried over now, with the new `stopped_reason` and `coverage_guard`
- **PDF export: a model title could make the server fetch a URL and hang** (BB-07) — the title went into reportlab's `Paragraph` unescaped, and reportlab parses that text as markup. `<img src="http://…"/>` in a title made the export fetch the URL synchronously, with no timeout, on the event loop: a server-side request to an address the user chooses, which also blocks every other request (pointed at the server itself, it deadlocked it). Any other tag-like text (`<img src=x onerror=…>`, `<b>` without a close) made the export fail with a 500. The title, framework, source file and category heading are now escaped like every other field in the PDF; affects the web export, `paranoid models export --format pdf` and `paranoid run --format pdf`
- **`SEED_COLLECTIONS=stride,auth,cloud` crashed every command** (BB-06) — the documented comma-separated form raised a pydantic `SettingsError` at startup (the value was JSON-decoded), so only a JSON array worked. Both forms are now accepted, and an unknown name still gets the "Unknown seed collections … Valid names" error
- **A bad diagram upload leaked a process address** (P13) — a non-image renamed `.png`/`.jpg` returned Pillow's raw message, `cannot identify image file <_io.BytesIO object at 0x…>`, in the 422 body and the CLI error. The three Pillow failure messages (unreadable, decompression bomb, truncated) are now fixed text; Pillow's detail goes to the server log
- **SARIF dependency alerts anchored outside the repo in the GitHub Action** — `paranoid run --manifest` used the manifest path as given, and the action passes absolute paths (`/github/workspace/...`), which GitHub can't resolve. The manifest anchor is now made repo-relative (against `GITHUB_WORKSPACE`, then the current directory), the same way the description file's already was
- **Structured-output recovery, shared and extended (10-11 benchmark run; #138)** — the #130/#136 shape recovery moved to `backend/providers/_recovery.py` and now also covers the **direct Anthropic provider**, which had none of it and failed outright on valid-JSON-wrong-shape responses. New shapes: the whole response nested under an extra key, as a dict or JSON string (Sonnet 5 `{"input": {...}}`, DeepSeek `{"data": "{...}"}`). A validation failure now retries with the exact field paths and the schema's expectation restated (e.g. `threats.0.cvss.attack_complexity: Input should be 'L' or 'H'`, never the model's values) on both providers; out-of-range values such as CVSS v2's `M` are still rejected, not accepted. On Bedrock, a model that accepts forced tool choice but answers in text (GPT-OSS) has its JSON text accepted, or, if it's prose, the provider switches to auto tool choice and retries, the same as when forced choice is rejected. Measured on 10-12: Sonnet 5 went from 0/3 to 3/3 runs on Bedrock, DeepSeek from 1/3 to 3/3 ([docs/benchmarks.md](docs/benchmarks.md))
- **Bedrock models that reject forced tool choice** (#124) — Opus 5.5, Sonnet 5.5 and Fable 5.1 return a 400 for forced `toolChoice`, so every structured step failed and the run fell back to the rule engine. On that `ValidationException` the provider now retries with `auto` tool choice plus an instruction to call the `respond` tool, and remembers it for the rest of the provider instance's calls
- **Bedrock structured output on Claude 5.x** (#130) — a list/object field returned as a JSON-encoded string is parsed before validation when it parses to the expected shape, and an empty tool input retries once with the instruction restated instead of failing
- **A blank `STEP_MODELS=` crashed every command** (#127) — `.env.example` ships it, so a fresh `cp .env.example .env` quickstart failed with `SettingsError`. Blank now means no overrides; anything else must be a JSON object, with an error that says so
- **`tests/test_pipeline_e2e.py` was broken** (#129) — it still passed `diagram_data=`, renamed to `diagrams` in 5a-1. (The file stays out of CI: it needs live keys and context-link.)
- **Project and user menus didn't respond to clicks** (#139) — the outside-click backdrop sat above the sidebar and header, so **New project** just closed the dropdown. The container owning an open menu now sits above the backdrop
- **MAESTRO categories were never saved** — threat generation always used the STRIDE-only schema, so a MAESTRO run's LLM had nowhere to put a MAESTRO category and persistence never passed the column anyway (the bench's `maestro_present` gate always failed). MAESTRO calls now use a schema with `maestro_category` required (and `stride_category` still required, so SARIF rule IDs and exports are unchanged); persistence writes it; rule-engine threats keep their seed's MAESTRO category; the Review card shows a MAESTRO chip next to the STRIDE one. The MAESTRO prompt now asks for the closest STRIDE category explicitly
- **CVSS missing on LLM threats in `cvss`/`both` runs** — `cvss` was optional in the response schema, and in the 10-11 e2e-web run Opus 5.5 left it out of all 10 threats despite the CVSS prompt block, so nothing was scored. cvss/both calls now use a schema where `cvss` is required, turning an omission into a validation error that providers retry rather than a silently unscored threat. No default vectors are back-filled for LLM threats: a default would be indistinguishable from an assessed vector in the UI, SARIF and the CVSS benchmarks
- **Bedrock structured output on Sonnet 5 / Haiku 5.5** — two failure shapes #130 didn't cover, found in the 10-11 benchmark run. Sonnet 5 sometimes JSON-encodes its *whole* response into one field (`gaps` = `'{"gaps": [...], "is_sufficient": false}'`); it's now unwrapped when the decoded object contains that field and every required property. Haiku 5.5 sometimes sends a malformed JSON string; a validation failure now retries with the instruction restated, naming the failed fields (names only), instead of only bumping the token budget — and it retries even when the budget is already at its cap. Still bounded by `_MAX_RETRIES`
- **`paranoid models …` never exited** — `list`, `show`, `export`, `review`, `delete` and `prune` printed their result and then hung, because the shared DB connection (aiosqlite runs each connection on a non-daemon thread) was never closed. CLI commands now go through `cli/async_runner.run_async()`, which closes it in the same event loop on every exit path; `paranoid run` uses it too, so an error or `--strict` exit after the DB opened no longer hangs either
- **Crash on Windows redirected output** — piping or redirecting CLI output on Windows (cp1252) made the `✓`/`→` success lines raise `UnicodeEncodeError` after the work was done, reported as "Unexpected error" with exit code 1. Unencodable characters are now written as `?`
- **Version drift** — `paranoid --version` said 1.3.0, `paranoid version` 1.0.0 (it looked up a distribution named `paranoid`, not `paranoid-cli`) and SARIF's `tool.driver.version` 1.1.0. All now read `backend.__version__`, pinned to `pyproject.toml` by `tests/test_version.py`
- **Two cloud seed patterns named revoked ATT&CK IDs** (BB-84) — `attack_cloud_patterns.json` named `T1562.007` and `T1562.008`, revoked when ATT&CK replaced the Impair Defenses family, so those two rule-engine threats got no seed technique chip and showed dead IDs in every export. They now name the current replacements, `T1686.001` (Disable or Modify System Firewall: Cloud Firewall) and `T1685.002` (Disable or Modify Tools: Disable or Modify Cloud Log), both already in the v19.2 catalog. Seed embeddings for the two patterns regenerate on next startup

### Added

#### GitHub Action: dependency, scoring and Bedrock inputs

- New inputs `manifest`, `lockfile`, `deps-source`, `scoring-method`, `fast-model` (`none` = every step on the main model) and `aws-region`; `provider: bedrock` is accepted without an `api-key` and uses the AWS credential chain (not yet verified in a real workflow)
- The action image now ships Semgrep (pinned, isolated venv, `SEMGREP_BINARY`, same as the main image) and the `[bedrock]` extra, so the dependency inputs and the Bedrock provider work out of the box
- `tests/test_action_entrypoint.py` runs `entrypoint.sh` with a stub `paranoid` to pin the input → flag mapping and the validation errors

#### Multi-User Collaboration (Phases 0–7)

Paranoid moves from single-user to multi-user, multi-project, RBAC-gated collaboration. SQLite remains the only datastore (WAL mode + a pre-warmed reader pool for concurrency).

**Auth foundation**
- Local accounts: argon2id password hashing (`argon2-cffi`, lazy-imported so the CLI import path stays free of it), 15-minute HS256 JWT access tokens, 7-day refresh tokens with rotation + reuse detection (a stolen refresh token works exactly once — reuse revokes the entire session family)
- Personal Access Tokens (`pat_<id>_<random>`, sha256-hashed, project-scoped) for HTTP API clients (`Authorization: Bearer pat_…`). Remote CLI authentication (`--token` / `PARANOID_TOKEN`) was planned but isn't implemented; the CLI works against its local database
- `PARANOID_REQUIRE_AUTH` (default `false`): anonymous requests get synthetic owner-on-everything access, preserving pre-v2 single-user behavior; `true` requires a valid JWT or PAT on every route except `/health` and `/api/auth/*`
- Login/refresh rate-limited (10 req/60s); Login/Register pages, Bearer-header `fetch()` wrapper with silent-refresh-and-retry on 401 (including SSE streams)

**Projects, members, RBAC**
- `projects` / `project_members` / `project_invitations` tables; owner/editor/viewer roles enforced via a `require_role()` FastAPI dependency that resolves any entity (model, threat, comment, code source) back to its owning project
- Atomic, idempotent v1→v2 migration: creates a sentinel "Default Project", backfills every existing `threat_models`/`code_sources` row's `project_id`, bumps `PRAGMA user_version`
- Frontend: project selector in the sidebar, `Members.svelte` (invite/role-change/remove), `AdminUsers.svelte` (instance-admin user management)

**Comments and assignments**
- Threaded (one-level) comments and threat-model assignees, both RBAC-gated (author-only edit, author-or-editor+ moderated delete); `Comments.svelte` + `Assignees.svelte` wired into `Results.svelte`

**Cross-model RAG scoping**
- `search_similar_threats()` / `upsert_threat_vector()` now scope by `project_id`, matching `tm.project_id = ?` OR the global `source = 'seed'` bucket — a project's approved threats inform its own future runs without leaking across projects
- Approved threats are now embedded on approve (and removed on unapprove) — previously `upsert_threat_vector` was only ever called from seed loading, so approved threats never entered the RAG index at all

**Activity log and notifications**
- Append-only `activity_log` (project-scoped) and per-user `notifications` table, both instrumented best-effort across model/threat/comment/project/member/invitation mutations (a logging or notification failure never turns a successful mutation into a 500)
- `GET/PATCH /api/notifications`, `POST /api/notifications/mark-all-read`, `GET /api/projects/{id}/activity`; topbar notification bell wired to real data

**Status workflow and project defaults**
- `ModelStatus` expanded (`in_review`, `approved`, `archived` added to `pending`/`in_progress`/`completed`/`failed`) with transition validation enforced on `PATCH /api/models/{id}` (422 on an invalid transition); `Results.svelte` gained status-workflow action buttons (send to review / approve / back to completed / archive)
- Project-level `default_provider`/`default_model`/`default_iterations`/`default_temperature` (stored since the projects table was added, never read until now) now actually resolve at model-creation and pipeline-run time, with explicit request value > project default > global setting precedence; new `ProjectSettings.svelte` screen for editing them
- `GET /api/models` and model creation are now actually project-scoped end-to-end (`?project_id=` filter, `NewModel.svelte`/`Home.svelte` send/read the active project) — previously every model from every project was visible to every user regardless of the sidebar's active project

**Project dashboard**
- `GET /api/projects/{id}/dashboard`: aggregate stat counts (models, open threats, pending review, members, last run), open-threat severity breakdown (critical/high/medium/low), and an "assigned to you" list of open threats in models assigned to the caller, ordered by DREAD score
- New `Dashboard.svelte` landing screen — stat grid, segmented severity bar, activity feed, and an "assigned to you" panel linking straight into Review; added as `/dashboard` with a new sidebar entry, alongside (not replacing) the existing Threat Models list

#### AWS Bedrock Provider

A fourth LLM provider alongside Anthropic, OpenAI, and Ollama, for teams standardizing on AWS credentials instead of a separate API key.

- `backend/providers/bedrock.py` implements the shared provider protocol over the Bedrock Converse API (`toolConfig`/`toolChoice` for structured output); `boto3` is imported lazily behind the `[bedrock]` optional extra so installing it stays opt-in
- Uses the standard AWS credential chain only (`AWS_REGION`/`AWS_PROFILE`, falling back to boto3's env/profile/instance-metadata resolution) — no Bedrock-specific API key
- Retries `converse()` without `temperature` on models that reject the parameter
- `ping_bedrock()` health check, called from `POST /api/config/test-provider` and the Settings page's provider dropdown; `DEFAULT_PROVIDER=bedrock` and `FAST_MODEL_BEDROCK` select it as the active or fast-routed provider

#### Dependency Capability Engine

Static-analysis visibility into what an npm dependency can actually *do* — network access, filesystem, process spawning, dynamic code, native addons, and 6 more (11 categories total) — diffed against its own declared GitHub source, folded into the same STRIDE/MAESTRO threat model as everything else. See [the README section](../README.md#dependency-capability-engine) for the full category list and what it does and doesn't catch.

- `backend/deps/`: `resolver.py` (npm registry + GitHub ref resolution, no GitHub token required), `fetcher.py` (safe tarball fetch/extract with per-key locks, integrity checked on compressed bytes, a size-bounded LRU cache under `DEPS_CACHE_DIR`), `scanner.py` (Semgrep-based evidence building across 11 capability categories), `delta.py` (semver-jump / publisher-change / supply-chain flags between two versions), `drift.py` (npm-tarball-vs-GitHub-source comparison; provenance narrows *where* a discrepancy is excused, it never excuses a whole category), `install_hooks.py` (lifecycle-script risk heuristics), `references.py` (reachability — promotes test/example files that shipped code actually loads)
- `paranoid deps scan <pkg>@<ver> --source npm|both`, `paranoid deps diff <pkg> <v1> <v2> --source both`, `paranoid deps scan-manifest package.json` — standalone CLI, independent of the pipeline
- Pipeline integration: a new `ANALYZE_DEPENDENCIES` step runs before `summarize` when a manifest (`--manifest`/`--lockfile` on the CLI, `dependency_manifest`/`dependency_lockfile` multipart fields on `POST /{id}/run`, or an auto-detected `package.json` from a linked code source) is present; findings become **deterministic** threat-template matches (never LLM-authored provenance — `source`/`dependency_ref` are hidden from every provider's structured-output schema and force-reset after every call) merged into the same threat list with package + file:line evidence
- Server-side analysis is capped and kill-switchable: ≤ 50 resolvable direct dependencies, a wall-clock budget (`DEPS_ANALYSIS_TIMEOUT_SECONDS`, partial results on timeout rather than discarding the whole sweep), a process-wide Semgrep concurrency cap (`DEPS_MAX_CONCURRENT_SCANS`), an LRU-evicted cache budget (`DEPS_CACHE_MAX_GB`), and `DEPS_ANALYSIS_ENABLED` to disable the feature without a redeploy
- Migration `0005_dependency_scans.py`: `dependency_scans` table (one row per analyzed package) plus `threats.dependency_ref`
- UI: an optional "Dependencies" wizard step (upload manifest/lockfile or reuse the linked code source's); a Results heatmap section (packages × categories, expandable evidence, drift buckets, skip reasons); a "Dependency" chip on `ThreatCard` with `pkg@ver · file:line`
- Exports: SARIF gets a logical `npm:pkg@ver` location plus a physical location on the consumer's own manifest (not the dependency's own `file:line`, which GitHub would resolve against the wrong repo — that survives in `properties.dependencyRef` for anyone reading the raw SARIF); Markdown/PDF get a dependency-findings section
- Semgrep is an external binary (`pip install semgrep`), not a Python dependency of Paranoid — see `SEMGREP_BINARY` in [Configuration](docs/configuration.md#dependency-capability-engine)

#### Model Routing (fast/main per pipeline step)

Cheaper, faster extraction steps without downgrading the steps that write the actual threat text.

- `PipelineConfig.step_models` routes each pipeline step to a `fast` or `main` model; `generate_threats` and `gap_analysis` can never be routed to `fast` (rejected at startup if attempted)
- Per-provider fast-model defaults: `FAST_MODEL` (Anthropic, default `claude-haiku-4-5-20251001`), `FAST_MODEL_OPENAI` (default `gpt-4.1-mini`), `FAST_MODEL_BEDROCK` and `FAST_MODEL_OLLAMA` (both empty/disabled by default); any can be set to `""` or to the main model's value to turn routing off for that provider
- `STEP_MODELS` env var (JSON map, e.g. `{"extract_flows":"main"}`) and the CLI's `--fast-model`/`--step-model` override it per run; the Settings page exposes the active provider's fast-model field
- A step routed to `fast` that fails with a non-transient error (anything other than a rate limit, timeout, connection error, or 5xx) disables fast routing for the rest of that run — flagged as `fast_routing_disabled: true` in the usage summary, with a CLI warning and a Results page Run Summary chip
- Per-step model + token usage (input/output/cache-read/cache-write) is now recorded end to end: the provider protocol reports last-call usage, `pipeline_runs` persists it as an audit log, and the Results page's Run Summary breaks it down by step

#### Mermaid Rendering (ELK layout)

- Added the ELK layout engine (`@mermaid-js/layout-elk`) alongside Mermaid's default Dagre layout — the biggest single readability win for architecture diagrams with more than a handful of nodes
- `base` theme built from the `c-*` design tokens (rounded nodes, soft shadows, dashed trust-boundary clusters, IBM Plex Sans labels) instead of Mermaid's default theme
- New shared `DiagramView.svelte` (pan/zoom, fit-to-view, SVG) used for input architecture diagrams on Results, for generated attack trees, and for every diagram added since (multiple diagrams, below)
- PDF export keeps a Mermaid description (and generated attack trees) as a code block rather than rendering server-side (Mermaid needs a browser; rendering would require a headless one in the export path) — input architecture diagrams themselves are never embedded in the PDF
- `securityLevel: 'strict'` (`diagram_theme.js`) plus `mermaid_sanitize.js`'s XSS hardening (see Security, above) apply to every diagram rendered through `DiagramView`, including this new layout path

#### ATT&CK / ATLAS Technique Enrichment

Every threat — LLM-generated, rule-engine, or dependency — is now tagged with the MITRE ATT&CK / ATLAS technique(s) it maps to, not just the rule-engine's own pattern library.

- `scripts/build_techniques.py` builds `seeds/techniques/attack_enterprise.json` (173 techniques) and `atlas.json` (170) from MITRE's live ATT&CK Enterprise STIX feed and the ATLAS YAML source, with an offline fallback if the fetch fails
- A deterministic `map_techniques` pipeline step assigns technique references three ways depending on the threat's origin: a fixed `rule_id → technique` table for dependency-engine threats, a parenthesized-ID regex against the seed pattern name for rule-engine threats, and embedding similarity (cosine + keyword overlap, narrowed by a STRIDE-category tactic prior) for everything else, including LLM-generated threats
- `Threat.attack_techniques` is schema-guarded the same way dependency provenance is — hidden from every provider's structured-output schema (`SkipJsonSchema`) and force-reset after every provider call, so an LLM can't forge its own technique attribution
- Migration `0009_threats_attack_techniques.py`; SARIF `properties.tags`; a Markdown/PDF "ATT&CK/ATLAS:" line; `ThreatCard` chips linking to attack.mitre.org / atlas.mitre.org, with embedding-sourced matches shown as "suggested" rather than confirmed
- Measured precision@3 on a 10-case golden set: 0.70 (7/10) after correcting a mislabeled case and crediting parent-technique matches (0.50 exact-only). The labels were reviewed by a human on 2026-10-15 and all kept; the three misses (matcher weaknesses, not label errors) are tracked in `tests/live/test_attack_mapping_golden.py`

#### CVSS v3.1 Scoring (alongside DREAD)

- `backend/scoring/cvss31.py`: a standalone CVSS v3.1 base-score calculator (no third-party scoring library)
- Migration `0010_threats_cvss.py`: `threats.cvss_vector`/`cvss_score`/`cvss_severity`/`scoring_method` columns; `scoring_method` records whether a threat was scored with DREAD, CVSS, or both
- Dependency-engine threats get a default CVSS vector per rule; LLM-generated threats can be scored via a CVSS-specific prompt block plus a dread-only response schema that saves ~430–670 prompt tokens per `generate_threats` call versus asking for both scoring systems in one schema
- Rule-engine threats get a default CVSS vector derived from the seed pattern's STRIDE category, `impact` and `likelihood` (`rule_pattern_cvss_vector()` in `backend/rules/cvss_defaults.py`), so a `cvss`/`both` run no longer leaves them unscored. Network-reachable, scope unchanged; editable per threat like any other vector
- `POST /api/cvss/score` scores an arbitrary vector server-side (used by the UI's manual CVSS editor); `scoring_method` is selectable per run from the CLI, API, and wizard
- SARIF `security-severity` is now keyed per `(STRIDE/MAESTRO category, CVSS band)` instead of per category alone, so a Tampering threat scored 9.8 no longer inherits the severity of an unrelated low-scored Tampering threat sharing the same rule; Markdown/PDF/SARIF all show CVSS alongside DREAD when present
- UI: a CVSS badge + inline editor on `ThreatCard`/Review, and a scoring-method selector in the wizard

#### Bedrock: per-model capabilities, refusals and effort (#128, #129)

- `LLMProvider.supports_images`: Anthropic and OpenAI `True`, Ollama `False`, Bedrock per model (Claude and the vision-capable Nova sizes by default), overridable with `BEDROCK_IMAGE_MODELS`. The runner checks it per call, including for fast-routed steps, so text-only models (GPT-OSS, Qwen, DeepSeek) get a `vision_unsupported` event and Mermaid-only prompts instead of a 400 that sent the whole run to the rule engine
- `ProviderRefusalError` for Bedrock's `content_filtered` / `guardrail_intervened` / `refusal` stop reasons, previously indistinguishable from a format failure; refusals are counted separately in the usage summary and SSE stream
- `ANTHROPIC_EFFORT` now reaches Claude on Bedrock (`additionalModelRequestFields`), dropped for the rest of a provider instance if a model rejects it. The effective effort is recorded in the run's usage summary

#### SARIF from saved-model exports (#131)

- `paranoid models export --source-file` and a `source_file` query parameter on the web export give every non-dependency SARIF result a physical location (default anchor `threat-model.md`). Without one, GitHub code scanning rejected the whole upload. Invalid values (absolute paths, URL schemes, `..`) are rejected, not silently replaced

#### Benchmarks (#125, #126)

- `tests/bench/`: an env-driven live E2E and benchmark harness for AWS Bedrock and direct OpenAI runs, with spend caps, per-run isolation, gates that fail silent rule-engine fallbacks, and Markdown reports. Not part of CI or the wheel
- [docs/benchmarks.md](docs/benchmarks.md): dated, sample-sized results: an 11-model comparison, routing, multi-diagram extraction, iterations, wall time, reliability and the dependency engine

#### Multi-Diagram Support (Week 5a-1)

A run now takes 1–5 architecture diagrams instead of one, each a named view (deployment, data flow, etc.) considered together by the pipeline.

- CLI: `--diagram`/`-d` is now repeatable (`-d arch.mmd -d flow.mmd -d deployment.png`); a single `-d` still behaves exactly as before
- API: `POST /{id}/run` gains `diagrams[]` (1–5 files) and `diagram_names` (optional JSON array of labels). The singular `diagram` field is kept for one release, merged in first; sending both is allowed up to the combined 5-file limit
- Re-running or re-extracting without a new upload now reuses the model's stored diagrams instead of silently dropping them — previously the pipeline saw nothing even though Results still showed a diagram
- A stored diagram that no longer fits today's limits (e.g. saved under 4b-1's looser per-image cap) is skipped with an SSE `stored_diagram_skipped` info event rather than failing the run; the rest of the set still goes through
- Images are validated with Pillow (format match, pixel-dimension/decompression-bomb guard, full decode) instead of a magic-byte check; diagram names are sanitized server-side everywhere they're set or read back
- Anthropic/OpenAI/Bedrock providers label each image (`Image i of n: {name}`) when more than one is sent; Anthropic now caps cache_control breakpoints at one per image set instead of one per image, avoiding a 400 once combined with the system block and shared context
- The Ollama provider still never sends images (a provider limit, not a per-model one) — image diagrams are now explicitly skipped with an SSE `vision_unsupported` info event instead of silently vanishing from the prompt
- The CLI persists loaded diagrams to the database for the first time — a CLI-run model now shows its diagrams on the Results page like a web-uploaded one does
- Backend-only in this release; see Week 5a-2 below for the multi-file wizard and Results UI

#### Multi-Diagram Support (Week 5a-2) — frontend

- Wizard's diagram step now accepts up to 5 files at once (`.png`/`.jpg`/`.jpeg`/`.mmd`/`.txt`), each with an editable name, a kind chip, and an individual remove button; a rejected file (too large, wrong type, over the count/total-size caps) never affects already-accepted files
- `POST /{id}/run` is now called with `diagrams[]` + `diagram_names` from the web UI instead of the deprecated singular `diagram` field (still supported server-side for other callers, e.g. the CLI)
- Results replaces the single-diagram `<select>` with a tab strip (`role="tablist"`, arrow-key navigation) for browsing multiple diagrams
- `GET /{id}/diagrams` no longer inlines png/jpeg image bytes (`has_content: false`); Results fetches a selected diagram's content lazily via the existing `GET /{id}/diagrams/{diagram_id}` route and caches it per tab, so opening a model with several large diagrams no longer loads all of their bytes up front. A failed fetch shows a "Couldn't load diagram · Retry" state instead of retrying forever or rendering a broken image
- `DiagramView`: the ELK/Mermaid dynamic import now runs inside its own try/catch with a visible Retry action on failure (previously an import error there was unrecoverable without reloading); added a Fit-to-view button; the scroll wheel now only zooms the diagram when Ctrl/Cmd is held, otherwise the page scrolls normally

---

### Refactored

#### Migration ledger — versioned schema changes via `backend/db/migrations/`
- **`backend/db/migrations/runner.py`** — new migration ledger runner: creates `schema_migrations` table (checksum + timestamp per entry), backfills legacy v2 databases without re-running migrations, applies pending migrations in `BEGIN IMMEDIATE` transactions (ledger entry written in the same transaction, so a half-applied migration can never appear as recorded); rollback on any failure
- **`backend/db/migrations/0001_initial.py`** — full schema snapshot covering all tables, indices, and idempotent `ADD COLUMN` patches for upgrade paths (columns added by earlier inline `ALTER TABLE` patches are applied via `try/except` on `duplicate column name`)
- **`backend/db/migrations/0002_projects.py`** — Default Project backfill (extracted from the old inline `_migrate_v1_to_v2` in `schema.py`): creates sentinel UUID `00000000-0000-0000-0000-000000000000`, backfills `project_id` on `threat_models`/`code_sources`, adds admin as owner
- **`backend/db/schema.py`** — `init_database_with_connection` now delegates entirely to `run_migrations(conn)`; the old `_migrate_v1_to_v2` function and all inline `CREATE TABLE` / `ALTER TABLE` / index creation calls are removed; `SCHEMA_VERSION` constant retained as a read-only fallback for one release
- **Adding a schema change going forward**: drop `backend/db/migrations/NNNN_description.py`, implement `async def up(conn: aiosqlite.Connection) -> None` — do not call `BEGIN`/`COMMIT` inside `up()`, do not add inline patches to `schema.py`

---

### Security

#### Mermaid diagram sanitizer XSS hardening
- `frontend/src/lib/mermaid_sanitize.js` now strips `javascript:`/`vbscript:`/`data:text/html` URI schemes, embedded `<script>` tags, and `on*` event handler attributes from Mermaid diagram source before rendering, on top of the existing `click`-directive stripping
- Numeric (`&#106;`) and hex (`&#x6A;`) HTML character references are decoded before scheme-matching, closing a bypass where an entity-encoded payload (e.g. `&#106;avascript:alert(1)`) would survive the original entity-decode step (which only handled `&nbsp;`/`&amp;`/`&lt;`/`&gt;`) and reach the DOM undetected
- 24 unit tests in `mermaid_sanitize.test.js` cover each vector plus regressions (legitimate labels containing "script", arrows, subgraphs)

#### Docker container hardening
- **`cap_drop: [ALL]`** added to `docker-compose.yml` — drops every Linux capability at the compose level; the app runs as non-root uid 1000 on port 8000 and requires no elevated capabilities at runtime (`CAP_DAC_READ_SEARCH` is not in Docker's default capset, so host-mounted directory reads are unaffected; `NET_BIND_SERVICE` is dropped — privileged ports < 1024 are now explicitly off-limits)
- **`security_opt: [no-new-privileges:true]`** added to `docker-compose.yml` — prevents privilege escalation via setuid/setgid binaries inside the container
- Removed redundant `healthcheck` block from `docker-compose.yml` — Dockerfile already defines an identical `HEALTHCHECK` directive and compose inherits it automatically; having both was silent noise
- **Dockerfile `HEALTHCHECK` converted to exec form** — `CMD ["curl", "-f", "..."]` replaces `CMD curl ... || exit 1`; exec form does not depend on `/bin/sh`, making it compatible with future distroless base-image hardening; `|| exit 1` was also redundant since `curl -f` already exits non-zero on HTTP error
- **CI docker job now smoke-tests the running container** — `load: true` added to the full-image build step so the image enters the local Docker daemon; a new "Smoke-test /health endpoint" step starts the container with `--cap-drop ALL --security-opt no-new-privileges:true` and polls `http://127.0.0.1:8000/health` for up to 60 s; a teardown step runs unconditionally on `if: always()`

---

## [1.5.0] - 2026-04-19

### Added

#### Docker UX — API Key Management via Settings UI
- **Encrypted key storage**: `PATCH /api/config` now accepts `anthropic_api_key` and `openai_api_key`; values are Fernet-encrypted (AES-128-CBC + HMAC-SHA256) and persisted in a new `config` table — survive restarts, never returned in `GET` responses
- **Env-lock behaviour**: keys present in environment variables at startup are read-only in the UI; `GET /api/config` exposes `*_api_key_set: bool` and `*_api_key_source: "env" | "db" | null`; PATCH to an env-sourced field returns 400
- **`GET /api/config` extended** with `first_run: bool`, `config_secret_required: bool`, `*_api_key_set`, `*_api_key_source` fields
- **Settings.svelte redesigned**: provider-specific API key inputs with masked display, lock icon for env-sourced fields, "Replace" action, auto-save + test-connection flow, first-run amber banner (`role="status"`, `aria-live="polite"`)

#### Docker UX — Provider Liveness Probe
- **`POST /api/config/test-provider`** — tests connectivity for `anthropic`, `openai`, or `ollama`; accepts optional `api_key` / `model` / `ollama_base_url` override; always returns 200 with `{ ok, latency_ms, provider, error?, message? }`; rate-limited at 10 req/min (in-process token bucket, no Redis)
- **Auto-test on key save**: Settings UI runs test-connection immediately after saving a key; shows green latency badge or red error inline
- **Body key takes precedence** over DB-stored key over env key — allows testing a new key before committing it

#### Docker UX — First-Run Detection and Redirect
- **`first_run` flag** in `GET /api/config` — `true` when the configured provider (non-Ollama) has no API key in env or DB; recomputed live on every call so saving a key via PATCH immediately flips it without restart
- **App.svelte bootstrap**: fetches `GET /api/config` on mount; if `first_run` and not already on `/settings`, redirects to `/settings` automatically
- **First-run banner** in Settings: non-dismissible amber panel with `aria-live="polite"` — disappears the moment a valid key is saved (next config fetch returns `first_run: false`)

#### Docker UX — Code Sources (Git Repo Indexing)
- **`code_sources` table** — new schema entity: `id`, `name`, `git_url`, `ref`, `pat_ciphertext` (Fernet-encrypted), `last_index_status` (`queued` | `cloning` | `indexing` | `ready` | `failed`), `last_index_error`, `resolved_sha`, `last_indexed_at`; `UNIQUE (git_url, ref)` prevents duplicate adds (SQLite treats NULL ≠ NULL so `ref` is stored as `""` for HEAD)
- **PAT encryption**: same Fernet / PBKDF2-HMAC-SHA256 key derivation used for API keys; `CONFIG_SECRET` env var → PBKDF2-stretched Fernet key; file fallback `data/.source_key` (0600); key-source switch detection raises 409 with actionable message
- **`backend/security/source_key.py`** — `get_fernet()`, `encrypt_str()`, `decrypt_str()`, `SourceKeyUnavailableError`, `PATDecryptionError`, `KeySourceChangedError`
- **Clone + index lifecycle** (`backend/sources/manager.py`) — background `asyncio.Task` per source: `queued → cloning → indexing → ready / failed`; per-source `asyncio.Lock` prevents concurrent clone/re-index; cancellable via `asyncio.Event` for DELETE-while-indexing
  - `git clone` with `--depth 1` (shallow) for branch/tag refs, full clone for hex SHA refs
  - Hardened clone flags: `-c protocol.file.allow=never -c core.symlinks=false`; `GIT_TERMINAL_PROMPT=0` env
  - PAT injected into HTTPS URL (`x-access-token:<pat>@`); scrubbed from stderr before persisting as `last_index_error`
  - Auth failure detection: exit 128 + `HTTP 40[13]` / `authentication failed` / `access denied` regex → human-readable "Token rejected" message
  - Allowlist: `github.com`, `gitlab.com`, `bitbucket.org` + `ADDITIONAL_GIT_HOSTS` comma-separated env var (exact hostname match, no wildcards)
  - Path-containment check: every file resolved via `Path.resolve()` verified inside the clone dir — primary symlink-escape defence
  - SSE fan-out: per-source ring buffer (last 20 events, 60 s TTL after completion) replayed on reconnect; max 8 simultaneous SSE subscribers per source
  - Heartbeat events every 10 s during indexing with `elapsed_s`, `files_scanned`, `bytes_scanned`
- **`GET/POST/DELETE /api/sources`**, **`GET /api/sources/{id}`**, **`POST /api/sources/{id}/reindex`**, **`GET /api/sources/{id}/events`** (SSE) — full CRUD + lifecycle endpoints
- **`CodeSources.svelte`** (`/sources`) — management page: add-source form (name, URL, ref, PAT masked input), live status badges with spinner, SSE progress messages, re-index button (optimistic `queued` status), delete with confirmation
- **Wizard step "Code Source"** in `NewModel.svelte` — lazy-loaded dropdown of `ready` sources, Refresh button, `None` option; `code_source_id` appended to `FormData` on run
- **Pipeline wiring**: `POST /api/models/{id}/run` accepts `code_source_id` form field; validates source exists and is `ready` before opening the SSE stream (422 otherwise); runs `MCPCodeExtractor` inside the SSE generator with started/completed/failed progress events; gracefully degrades on `MCPBinaryNotFoundError` or any extraction failure; passes `code_context` to `run_pipeline_for_model`

#### CSRF Protection
- **`backend/security/csrf.py`** — pure-ASGI middleware (no body buffering, SSE-safe); rejects mutating requests (`POST`/`PATCH`/`PUT`/`DELETE`) whose `Origin` or `Referer` header is present but does not match `ALLOWED_ORIGINS`; requests with no `Origin` (curl, CLI) pass through
- **`ALLOWED_ORIGINS` env var** — comma-separated concrete origins (no `*`); default `http://localhost:8000,http://127.0.0.1:8000`; explicitly rejects `*` with a clear startup error; empty string disables CSRF protection (documented escape hatch)
- **`docker-compose.yml`** port binding changed from `"8000:8000"` to `"127.0.0.1:8000:8000"` — loopback-only on the Docker host by default; users who want LAN exposure change to `"0.0.0.0:8000:8000"`

#### GitHub Action (`action/`)
- **`action/action.yml`** — Docker container action: inputs `description-file`, `provider`, `api-key`, `model`, `framework`, `iterations`, `sarif-output`, `strict`, `fail-on-findings`; output `sarif-file`; branding `shield / purple`
- **`action/Dockerfile`** — builds on `python:3.12-slim`; installs `paranoid-cli==${PARANOID_VERSION}` from PyPI (ARG, default `1.4.0`); pre-bakes the fastembed BAAI/bge-small-en-v1.5 model; copies `entrypoint.sh`
- **`action/entrypoint.sh`** — resolves relative paths via `$GITHUB_WORKSPACE`; validates inputs; wires `api-key` to `ANTHROPIC_API_KEY` / `OPENAI_API_KEY`; skips key validation for Ollama; runs `paranoid run --format sarif --quiet`; sets `GITHUB_OUTPUT`; emits `::notice::` with threat count; exits 1 on `fail-on-findings: true` when threats found
- **`.github/workflows/example-threat-model.yml`** — `workflow_dispatch` sample showing checkout → paranoid action → `upload-sarif`
- **CI: `action-version-sync`** — asserts `ARG PARANOID_VERSION` in `action/Dockerfile` matches `pyproject.toml` version on every PR
- **CI: `action-docker-build`** — builds `action/` Docker image on every PR to catch Dockerfile/entrypoint regressions

> **Release**: bump `pyproject.toml` and `action/Dockerfile ARG PARANOID_VERSION` together in one PR. `action-docker-build` installs from a local wheel (not PyPI), so the bump PR goes green before the tag is published.



#### Fast Provider Routing
- **`FAST_MODEL` setting** (default: `claude-haiku-4-5-20251001`) — cheap Haiku-class model used for extraction steps (assets, flows) and enrichment steps (attack trees, test cases); main threat generation keeps the primary model
- **`PipelineRunner`** accepts `fast_provider: LLMProvider | None`; falls back to main provider transparently
- **`build_fast_provider()`** in `backend/routes/_helpers.py` — constructs the fast provider when provider is Anthropic, `FAST_MODEL` is set, and differs from main model
- **`AsyncExitStack`** in `run_pipeline` and `extract_model_context` routes manages both provider HTTP contexts; identity check avoids double-entry when fast provider falls back to main
- CLI `paranoid run` builds and threads `fast_provider` through the same paths as the web route

#### CLI `--enrich` Flag
- **`paranoid run --enrich`** — after the main pipeline completes, generates an attack tree and test suite for every threat; results are included in markdown and PDF exports; skipped for `--format sarif`
- Enrichment keyed by loop index (synthetic `id`) since in-memory `Threat` objects have no `id` field; the same index is injected into `threats_dicts` at export time so exporter lookups resolve correctly
- Fixed silent `AttributeError` on `t.maestro_category` for STRIDE-only runs — replaced with `getattr(t, "maestro_category", None)`
- Exception warnings now include `type(e).__name__` so failures are visible in output

#### Export Enrichment (Markdown and PDF)
- **`export_markdown()`** and **`export_pdf()`** gain `attack_trees` and `test_suites` optional params
- Markdown: Mermaid source rendered in fenced `mermaid` block; Gherkin in fenced `gherkin` block
- PDF: both rendered as monospaced line-by-line paragraphs (PDF has no native Mermaid renderer)
- **Web export route** (`GET /api/export/{id}`) now fetches attack trees and test cases from the DB per threat for markdown and PDF formats; no-op when no enrichment has been generated

#### Runtime Config Editing (`PATCH /config`)
- **`PATCH /api/config`** — mutates `default_provider`, `model`, `fast_model`, `default_iterations`, `similarity_threshold`, `ollama_base_url` in-memory (resets on restart)
- **`CONFIG_SECRET` env var** — when set, PATCH requires a matching `X-Config-Secret` request header; requests without it receive 403; GET response exposes `config_secret_required: bool` without leaking the value
- **Settings.svelte** rewritten as an editable form: draft state, save/reset, disabled state during save; CONFIG_SECRET password field shown only when `config_secret_required` is true
- `api.js`: `updateConfig(body, secret)` forwards the secret as `X-Config-Secret` header when provided

#### Frontend
- **ThreatCard.svelte** — "Test cases →" link appears alongside "Attack tree →" for approved threats

#### Gap Analysis & Description Pre-flight
- **`backend/pipeline/pre_flight.py`** — `analyze_description_gaps()` runs before every pipeline execution to surface missing description context
  - Deterministic regex checks: authentication/auth mechanism, trust boundary definitions, data flows, external integrations
  - LLM pass identifies subtler gaps (e.g. missing encryption posture, storage details); falls back gracefully to deterministic-only on `ProviderError`
  - Returns `AnalyzeDescriptionResponse` with a list of `DescriptionGap` entries (`field`, `severity: warning|error`, `message`) and an `is_sufficient` bool
- **`POST /api/models/{id}/analyze`** — pre-flight endpoint; fast check before committing to a full pipeline run
- **`paranoid run --strict`** — exits with code 2 when any error-severity gap is found; gaps are printed to stderr so JSON/SARIF stdout stays clean; SARIF output gains a `description-completeness` rule (PNR001) with per-gap results
- **NewModel.svelte gap panel** — client-side reactive analysis (four regex checks, no API round-trip) shown once description ≥ 80 chars; green border when clear, yellow with icons when gaps exist

#### Review Context Page & Edit-then-Rerun
- **`ReviewContext.svelte`** (`/models/:id/context`) — new page for reviewing and editing extracted context before running threat generation
  - Full inline CRUD for assets (name, type, description), data flows (source → target, description, type), and trust boundaries
  - **"Re-extract from description"** button streams `POST /api/models/{id}/extract` SSE events into a live progress log; re-runs only the summarise + extract steps without generating threats
  - **"Go to Review"** link navigates to the threat review page when ready
- **`POST /api/models/{id}/extract`** — SSE endpoint that runs the pipeline with `stop_after="extraction"`; clears only non-user-edited rows (`preserve_user_edits=True`) so manual edits survive re-extraction
- **Results.svelte** — adds "Edit Context" button (→ `/models/:id/context`) and "Re-run" button that rebuilds `FormData` and starts a new full pipeline SSE stream; disabled while a run is in progress

#### DREAD Score Inline Editing
- **ThreatCard.svelte** — pencil icon opens five 1–10 number inputs (Damage, Reproducibility, Exploitability, Affected Users, Discoverability); save calls `PATCH /api/threats/{id}`, updates local state optimistically, and dispatches a `dread-updated` event
- **Review.svelte** — `on:dread-updated` handler syncs the `threats` store so filter counts stay accurate without a page reload

#### Database: `user_edited` Column
- **`backend/db/schema.py`** — `user_edited INTEGER DEFAULT 0` added to `assets`, `flows`, `trust_boundaries` tables; auto-migration via `ALTER TABLE` on startup for existing databases
- **`backend/db/crud.py`** — `clear_model_data(preserve_user_edits=False)`: when `True`, deletes only rows with `user_edited = 0`; pipeline re-runs that carry forward user edits call this with `preserve_user_edits=True`

#### Frontend Tests (Vitest)
- **`frontend/src/components/DreadBadge.test.js`** (7 tests) — renders score and labels, applies colour classes for low/medium/high/critical thresholds, handles null/undefined score
- **`frontend/src/lib/stores.test.js`** (9 tests) — `notify()` sets store and auto-clears after 4 s; initial values for all shared stores; store writes accepted
- **`frontend/src/setupTests.js`** — imports `@testing-library/jest-dom` matchers

#### CI: Frontend and Docker Jobs
- **`.github/workflows/ci.yml`** — new jobs alongside the existing Python lint/test/build jobs:
  - `frontend-test` (Node 20): `npm ci && npm test` — runs the Vitest suite
  - `frontend-build` (Node 20): `npm ci && npm run build` — verifies Vite production build; uploads `frontend/dist/` as a 1-day artifact
  - `docker` (needs `frontend-test` + `frontend-build`): builds `--target frontend-builder` (hard fail, also catches Dockerfile syntax errors); then builds the full multi-stage image
- Added `concurrency` group (`ci-${{ github.ref }}`, `cancel-in-progress: true`) to cancel superseded runs on rapid pushes
- `--ignore=tests/test_pipeline_e2e.py` with explanatory comment (requires live LLM provider + context-link binary, absent in CI runners)

#### Docker deployment
- **`Dockerfile`** — 3-stage multi-stage build:
  - `context-link-builder` (golang:1.22-bookworm, CGO) — clones and compiles the context-link MCP binary; `ARG CONTEXT_LINK_REF=main` pins the branch/tag
  - `frontend-builder` (node:20-alpine) — `npm ci && npm run build`
  - `final` (python:3.12-slim) — installs Python deps, copies source and built artefacts, pre-bakes the fastembed embedding model (`ARG EMBEDDING_MODEL`), runs as non-root uid 1000
  - `PYTHONUNBUFFERED`, `PYTHONDONTWRITEBYTECODE`, `FASTEMBED_CACHE_PATH`, `DB_PATH` set as ENV defaults
  - HEALTHCHECK `start_period` bumped to 60s to cover DB init + seed loading
- **`docker-compose.yml`** — single-service setup:
  - `./data:/app/data` volume for persistent SQLite
  - Complete env-var surface: adds `CORS_ORIGINS`, `SIMILARITY_THRESHOLD`, `CONTEXT_LINK_BINARY`, `FASTEMBED_CACHE_PATH`, `MAX/MIN_ITERATION_COUNT`
  - Port binding respects `PORT` env var (`${PORT:-8000}:8000`)
  - Commented-out bind-mount option for external context-link binary
- **`.dockerignore`** — excludes `.git`, `frontend/node_modules`, `frontend/dist`, `data/`, `tests/`, `examples/`, `scripts/`, `action/`, `bin/`, `.claude/`, Python bytecode

#### REST API
- **`backend/routes/`** — Full FastAPI REST API: `models.py` (14 routes: create, list, get, update, delete, run, list threats/assets/flows, stats), `threats.py` (7 routes: get, update, delete, generate attack trees/test cases), `export.py` (multi-format export endpoint), `config.py` (configuration endpoint)
- **SSE pipeline endpoint** — `POST /api/models/{id}/run` streams real-time pipeline progress as `text/event-stream`
- **Pydantic request/response models** in `backend/models/api.py` for all endpoints

#### Frontend
- **Svelte SPA** with svelte-spa-router and Tailwind CSS (`frontend/`)
  - Pages: `Home.svelte`, `NewModel.svelte`, `Results.svelte`, `Review.svelte`, `AttackTree.svelte`, `Library.svelte`, `TestCases.svelte`, `Settings.svelte`
  - Components: `Wizard.svelte`, `ThreatCard.svelte`, `DreadBadge.svelte`, `ExportMenu.svelte`, `ResourceList.svelte`, `PipelineProgress.svelte`, `McpConfig.svelte`
  - `frontend/src/lib/api.js` — fetch wrapper with SSE subscription helper
  - `frontend/src/lib/stores.js` — Svelte writable stores for shared state
  - Served as static files by FastAPI at `/app` when `frontend/dist/` is present

---

## [1.4.0] - 2026-04-12

### Added

#### Provider Offline Fallback
- Pipeline degrades gracefully to rule-engine-only mode when the LLM provider is unavailable (rate limit, auth error, timeout)
- `stopped_reason: "provider_offline"` reported in the COMPLETE SSE event; threats from any completed iterations are preserved
- **7 tests** in `tests/test_pipeline_runner.py` covering pre-loop failure, mid-iteration failure, gap-analysis failure, and provider-error-during-threats degradation

#### Seed Pattern Expansion
- **229 new seed patterns** across 8 attack categories (authentication, APIs, cloud infrastructure, data storage, ML/AI, microservices, cryptography, access control) — all 6 STRIDE categories covered for each
- **121 additional patterns**: 67 cloud-native misconfigurations (AWS S3, IAM, Lambda, GCP, Azure), 37 MITRE ATT&CK techniques mapped to STRIDE, 17 ATLAS AI/ML adversarial patterns (training-data poisoning, model inversion, prompt injection)

#### Markdown Export
- **`backend/export/markdown.py`** — `export_markdown()` produces human-readable `.md` reports suitable for PRs, Confluence, and Notion
  - Summary table (threat name, category, target, likelihood, DREAD score)
  - Per-category threat sections with full detail: DREAD breakdown `*(D:8 R:7 E:8 A:6 Di:7)*`, blockquote description, `[P]/[D]/[C]`-tagged mitigations
  - `include_header: bool = True` parameter — set to `False` to omit the H1 heading and metadata block when embedding into an existing document
  - Accepts `list[dict[str, Any]]` rather than `ThreatsList`: works with both DB row shape (flat `dread_score`, `dread_damage`, … fields) and `model_dump()` shape (nested `dread` dict). Score is computed as `sum(dread.values()) / 5.0` for the nested shape since `DreadScore.score` is a `@property` and is not serialized by `model_dump()`
- **`--format markdown`** added to `paranoid run` — exports `.md` alongside existing `simple`, `full`, `sarif` choices
  - Auto-suffix: `--output threats` → `threats.md` (mirrors existing `.sarif` auto-suffix behaviour)
  - Warning printed if no threats are available to export (consistent with SARIF behaviour)
- **9 unit tests** in `tests/test_export_markdown.py` covering flat DREAD, nested DREAD with computed score, MAESTRO threats without DREAD, empty list, `include_header=False`, source file rendering, category grouping order, and untagged mitigations

#### `paranoid models export`
- **`paranoid models export <MODEL_ID> --format <choice> [-o output]`** — re-export any saved model from SQLite in any supported format after the fact
  - Accepts full UUID or unique prefix (same resolution logic as `paranoid models show`)
  - Formats: `markdown`, `sarif`, `simple` (JSON), `full` (JSON)
  - Default output path: `{model_id[:8]}_{format}{ext}` in the current working directory when `--output` is omitted
  - Auto-suffix: output path with no extension gets the correct suffix added (`.md`, `.sarif`, `.json`)
  - **SARIF from DB**: STRIDE-only reconstruction via `Threat.model_construct(**row)` and `ThreatsList.model_construct(threats=built)` — skips Pydantic validation to avoid word-count failures on persisted descriptions; MAESTRO threats skipped with a per-threat warning; still writes a valid (empty) SARIF file when all threats are MAESTRO
  - **Simple JSON**: `{model_id, title, framework, created_at, threats[{name, category, target, impact, likelihood, dread_score, mitigation_count}]}`
  - **Full JSON**: raw `{model: {...}, threats: [...]}` dump from `crud.get_threat_model` + `crud.list_threats`
- **11 integration tests** in `tests/test_models_export.py` using `test_db` fixture: markdown from DB, MAESTRO markdown, SARIF with deserialized mitigations, MAESTRO-only SARIF (empty result + warning), empty mitigations without crash, simple/full JSON shape, default output path naming, auto-suffix

#### PDF Export
- **`backend/export/pdf.py`** — `export_pdf()` produces reportlab platypus PDF suitable for security review sign-off and stakeholder sharing
  - Summary table with `repeatRows=1` (header repeats on overflow pages), per-category threat sections, DREAD breakdowns, and `[P]/[D]/[C]`-tagged mitigations
  - Same dual-shape DREAD handling as `export_markdown()`: flat DB row shape (`dread_score` column) and nested `model_dump()` shape (`dread` dict)
  - No external binaries required — reportlab only
- **`--format pdf`** added to `paranoid run` — exports `.pdf` alongside existing choices
  - Auto-suffix: `--output report` → `report.pdf`
  - Warning printed if no threats available to export
- **`paranoid models export --format pdf`** — PDF added to post-run export format choices
- **10 tests** in `tests/test_export_pdf.py`: `%PDF` magic byte assertion, empty threat list, flat DREAD, nested DREAD, no DREAD, source_file param, multi-category grouping; plus integration tests for `_export_model_async` PDF path (writes file, auto-suffix, default path)

#### `paranoid models delete`
- **`paranoid models delete <MODEL_ID>`** — delete a saved threat model and all associated data (threats, assets, flows, trust boundaries, pipeline runs) via schema-level `ON DELETE CASCADE`
  - Accepts full UUID or unique prefix (same resolution as `models show`)
  - Shows model summary (title, ID, created date, threat count) before prompting
  - `--yes` / `-y` skips the confirmation prompt for scripting and CI
- **5 tests** in `tests/test_models_delete_prune.py`: removes model, cascades to threats, prefix resolution, not-found raises `CLIError`, ambiguous prefix raises `CLIError` (monkeypatched `find_threat_model_by_prefix`), user cancellation (monkeypatched `click.confirm`)

#### `paranoid models prune`
- **`paranoid models prune`** — bulk-delete saved threat models matching filter criteria
  - `--older-than DAYS` — delete models created more than N days ago (uses parameterized `datetime('now', ?)` SQLite call)
  - `--status [pending|completed|failed]` — delete only models with the given status
  - Filters are combinable; at least one is required (exits with `UsageError` code 2 otherwise)
  - Shows a preview list (ID prefix, date, status, title) before prompting
  - `--yes` / `-y` skips confirmation
- **`find_threat_models_for_prune`** and **`delete_threat_models_batch`** added to `backend/db/crud.py`; batch delete has an empty-list guard (returns 0 without generating invalid `IN ()` SQL)
- **9 tests** in `tests/test_models_delete_prune.py`: by status, by status (pending), by age (backdated `created_at` via raw SQL), combined age+status, no matches, batch delete, batch empty list, `find_threat_models_for_prune` filters

#### CRUD Gap Fills (`backend/db/crud.py`)
- **assets**: `get_asset`, `delete_asset`
- **flows**: `get_flow`, `update_flow`, `delete_flow`
- **trust_boundaries**: full CRUD — `create_trust_boundary`, `get_trust_boundary`, `list_trust_boundaries`, `delete_trust_boundary` (was schema-only)
- **threat_sources**: `get_threat_source`, `delete_threat_source`
- **attack_trees**: full CRUD — `create_attack_tree`, `get_attack_tree`, `list_attack_trees`, `delete_attack_tree` (was schema-only)
- **test_cases**: full CRUD — `create_test_case`, `get_test_case`, `list_test_cases`, `delete_test_case` (was schema-only)
- **24 tests** in `tests/test_db_crud_components.py` covering all new functions plus CASCADE verification (attack trees and test cases deleted when parent threat is deleted)

#### Test Coverage Additions
- **`tests/test_models_export.py`** (+1 test) — `test_export_model_async_sarif_skips_maestro_threats`: mixed STRIDE+MAESTRO model; verifies `stride_rows` filter passes only STRIDE threats to `model_construct`, MAESTRO threat is skipped, warning output includes skip count

### Performance

#### Anthropic Prompt Caching
- `build_shared_context()` assembles a stable XML prefix (diagram, description, assumptions, assets, data flows, code summary) once after `extract_flows` — sent as a `cache_control: ephemeral` block in every downstream LLM call
- Cache hit rate ~90% on cached tokens for iterations 2–N of a multi-iteration run; ~20% overall token spend reduction for 3-iteration runs, scaling to ~30% at 10+ iterations
- Non-Anthropic providers (OpenAI, Ollama) receive the shared context as a plain string — no provider-API changes required

#### Prompt Diet (~440 tokens removed per call)
- Removed 26-line QC checklist (~350 tokens) from the flow extraction prompt
- Removed STRIDE category definitions (~90 tokens per call) from the gap analysis prompt
- `stride_threats_prompt()` unified to a single function (`improve: bool`): short DREAD rubric (6 lines) on the initial pass, full rubric (25 lines) on improvement passes

#### Structural Optimisations
- **Deterministic code summary**: `_deterministic_code_summary()` replaces `asyncio.gather(summarize(), summarize_code())` — saves one LLM API call per code-context run; `summarize_code()` retained as an opt-in upgrade path in `backend/pipeline/nodes/summary.py`
- **Drop iteration images**: vision image intentionally omitted from `generate_threats()` and `gap_analysis()` iteration calls — nodes rely on assets/flows extracted during the initial vision passes, eliminating repeated image encoding overhead
- **STRIDE coverage gate**: `_is_stride_coverage_balanced()` short-circuits gap analysis when all 6 STRIDE categories reach ≥ 2 threats — skips a 1 536-token LLM round-trip and terminates the iteration loop early with `stopped_reason: "gap_satisfied"`

### Fixed
- **sqlite-vec Windows loading**: replaced bare `load_extension("vec0")` with `sqlite_vec.loadable_path()` — resolves the full absolute path to `vec0.dll`, fixing "The specified module could not be found" errors on Windows where `site-packages/sqlite_vec/` is not on the DLL search path

---

## [1.3.0] - 2026-04-02

### Added

#### Deterministic Rule Engine
- **`backend/rules/engine.py`** — keyword-based pattern matcher that runs on every pipeline execution alongside the LLM
  - `extract_keywords()` — regex-based extraction across 8 tech categories (auth, DB, cloud, ML/AI, app arch, crypto, protocols, RBAC)
  - `match_patterns()` — scores all loaded seed patterns by keyword overlap; returns top-N as `ThreatsList`
  - `_pattern_to_threat()` — converts seed pattern dicts to `Threat` objects; maps all 13 MAESTRO categories to their nearest STRIDE equivalent via `_MAESTRO_TO_STRIDE`
  - `run_rule_engine()` — standalone entry point; no LLM, no DB required
  - `fetch_rag_context()` — async; queries `search_similar_threats()` to retrieve up to 5 prior approved/seed threats as LLM context strings; degrades gracefully on DB error
  - `merge_rule_and_llm_threats()` — deduplicates rule-engine output against LLM output via cosine similarity (default threshold 0.85); appends only unique rule threats
- **`backend/pipeline/runner.py`** — rule engine wired in after all LLM iterations:
  - RAG context fetched before each iteration's `generate_threats` call (when `config.enable_rag` is true)
  - `RULE_ENGINE` added to `PipelineStep` enum
  - Merged threat count reported in pipeline completion event
- **27 tests** in `tests/test_rules.py` covering keyword extraction, pattern matching, MAESTRO→STRIDE mapping, `run_rule_engine` standalone, merge deduplication, and `fetch_rag_context` graceful failure

#### SQLite Persistence Layer
- **`backend/db/persist.py`** — `persist_pipeline_result()` non-fatal entry point; saves all pipeline artifacts in dependency order: threat model → assets → data flows → trust boundaries → threat sources → threats; sets status to `completed` on success; returns `None` (not raises) on any DB error
- **`backend/db/crud.py`** additions:
  - `create_threat_source(model_id, category, description, example)` — persists threat actors from `FlowsList.threat_sources`
  - `list_threat_sources(model_id)` — lists all threat sources for a model
  - `create_threat()` extended with 5 individual DREAD sub-score parameters: `dread_damage`, `dread_reproducibility`, `dread_exploitability`, `dread_affected_users`, `dread_discoverability` (all `float | None`)
  - `find_threat_model_by_prefix(prefix)` — resolves a short ID prefix (`WHERE id LIKE 'prefix%'`); raises `ValueError` if the prefix matches multiple models
- **`cli/commands/run.py`** — `persist_pipeline_result()` called after every run:
  - `JSONWriter` now always created (was previously gated on `--output`); file export remains opt-in
  - Persist guard: `if json_writer.assets or json_writer.flows or json_writer.threats` — partial runs (e.g. pipeline failed after `extract_assets`) are saved with whatever data is available
  - Database ID printed at end of run in normal (non-quiet) mode
- **`backend/db/vectors.py`** — fixed rowid JOIN bug in `search_similar_threats` and `upsert_threat_vector`:
  - Added `vector_rowid INTEGER` column to `threat_metadata`; stored at insert time as `hash(metadata_id) % 2^63`
  - `search_similar_threats` JOIN changed from broken subquery to `JOIN threat_metadata tm ON tv.rowid = tm.vector_rowid`
  - UPDATE path now uses stored `vector_rowid`; logs a warning for pre-migration rows with NULL `vector_rowid`
- **`backend/db/schema.py`** — `ALTER TABLE threat_metadata ADD COLUMN vector_rowid INTEGER` migration added to `init_database_with_connection()`
- **11 tests** in `tests/test_db_persist.py` covering all write paths, DREAD round-trip, `None` inputs (partial run), and DB-failure → `None` (not raise)

#### New CLI Commands: `paranoid models`
- **`paranoid models list`** — tabular list of saved threat models (short ID, title, framework, threat count, status, date)
  - `--limit N` — cap results (default: 20, max: 200)
  - `--json` — machine-readable output
- **`paranoid models show <id>`** — detailed view of a saved model with full threat list
  - Accepts full UUID or any unique prefix (e.g. `a1b2c3d4`); raises a clear error if prefix is ambiguous
  - `--no-mitigations` — suppress mitigation list
  - `--json` — model metadata + threats array as JSON

#### New `paranoid run` flags
- `--provider [anthropic|openai|ollama]` — override configured provider for a single run without editing config or `.env`
- `--model NAME` — override configured model name for a single run
- Both flags show `(overridden)` in the configuration summary printed at startup; API key re-validated after provider override

### Fixed
- **Always-persist**: runs without `--output` now correctly save to SQLite; previously `JSONWriter` was never created when no output file was requested, silently skipping all DB writes

### Changed
- `paranoid models` registered as a top-level command group in `cli/main.py`

---

## [1.2.1] - 2026-03-31

### Added

#### Testing and Build Automation
- **`scripts/build_test.py`** — Comprehensive 8-step pre-release validation system
  - Version consistency check across pyproject.toml
  - Full test suite execution (171+ tests)
  - Code quality validation (ruff check + format)
  - PyPI package build verification (wheel + source distribution)
  - Binary build via PyInstaller (single-file executable)
  - Binary smoke tests (--help, --version)
  - Dependencies verification
  - Install test in fresh virtualenv
- **`scripts/run_tests.py`** — Fast test runner for development workflow
  - `--fast` mode: Skip slow tests (~20-30s)
  - `--lint` mode: Only linting (~5s)
  - `--tests` mode: Only tests, skip lint (~1min)
  - Full validation by default (~1-2min)
- **Git hooks** — Automated quality gates
  - `pre-commit`: Runs fast tests before every commit
  - `pre-push`: Runs full test suite before push
  - Cross-platform installers: `install-hooks.sh` (Unix) and `install-hooks.bat` (Windows)
- **GitHub Actions workflows**
  - `test.yml`: Matrix testing across 3 OS × 2 Python versions (3.12, 3.13)
  - `pr-validation.yml`: PR validation with version check, linting, tests, and summary
- **Build wrappers** — One-command build validation
  - `build-test.sh` (Unix) and `build-test.bat` (Windows)
  - Auto-installs build dependencies if missing
- **Documentation**
  - `TESTING.md`: Complete testing guide with workflows and troubleshooting
  - `.github/TESTING_CHEATSHEET.md`: Quick reference for all testing commands

### Changed
- **Ruff configuration** — Expanded ignore rules from 3 to 28+ for practical release
  - Reduced linting errors from 895 to 39 non-blocking warnings
  - Added incremental type annotation adoption path (ANN*)
  - Practical complexity thresholds (PLR*)
  - False positive suppressions (S104, S608 for Docker/SQL)
  - Legacy code patterns (B904, EM101/102 for exception chaining)
- **Package configuration** — Added seeds* to distribution
  - `pyproject.toml`: Include seeds* in packages
  - `MANIFEST.in`: Recursive include for seeds/*.json
  - `package-data`: Added *.json pattern
- **Binary build** — Updated paranoid.spec
  - Added PIL and fastembed support
  - Included seeds directory as data
  - Removed PIL from excludes list

### Fixed
- **Windows Unicode encoding** — Replaced box-drawing characters (╔═╗) with ASCII (===) in build_test.py and run_tests.py to prevent UnicodeEncodeError with cp1252 codec
- **Binary path detection** — Fixed PyInstaller single-file executable path resolution in build_test.py
- **PR validation workflow** — Fixed dependency installation (removed non-existent 'build' extra)
- **Test workflow** — Removed no-op codecov upload step

---

## [1.2.0] - 2026-03-30

### Added

#### Code-as-Input (`--code`)
- **`--code PATH`** CLI flag — extracts semantically relevant code from a local repository and threads it through all pipeline nodes
- **`MCPCodeExtractor`** async context manager (`backend/mcp/client.py`) — manages context-link subprocess lifecycle over MCP stdio transport
- **Three-tier extraction funnel**: semantic symbol search → code body extraction → file skeletons, capped at 50KB (~12.5K tokens)
- **`_deterministic_code_summary()` extractor** — default code-summary path; extracts ~2KB `CodeSummary` (tech stack, entry points, auth patterns, data stores, external dependencies, security observations) from file extensions, import scanning, and keyword matching without an LLM call; replaces the previous `asyncio.gather(summarize(), summarize_code())` concurrent pattern to save one API call per run
- **`summarize_code()` pipeline node** — LLM-backed code summarization retained as an opt-in upgrade path in `backend/pipeline/nodes/summary.py`; not called by the runner by default
- **`CodeSummary` Pydantic model** (`backend/models/extended.py`) — structured condensed code representation threaded through `extract_assets`, `extract_flows`, `generate_threats`, `gap_analysis`
- **`CONTEXT_LINK_BINARY` env var** — override binary path; auto-detection order: env var → `./bin/context-link` → `shutil.which("context-link")`
- **MCP error hierarchy** (`backend/mcp/errors.py`): `MCPError` → `MCPBinaryNotFoundError`, `MCPConnectionError`, `MCPToolError`, `MCPTimeoutError`
- **Graceful degradation**: binary not found, subprocess crash, tool call error, and index timeout all produce a warning and allow the pipeline to continue with text-only input
- **Prompt updates**: STRIDE and MAESTRO prompts updated to reference `<code_summary>` in all 5 prompt functions with security-specific guidance per prompt type

#### Image-as-Input (`--diagram`)
- **`--diagram PATH`** CLI flag — loads a PNG, JPG, or Mermaid `.mmd` file and threads it through all pipeline nodes
- **Vision API support**: PNG/JPG encoded as base64 and passed as native vision content blocks (Anthropic `image` content block; OpenAI `image_url` data URI)
- **Mermaid support**: `.mmd` files loaded as UTF-8 text and injected as `<architecture_diagram>` XML tag — works with all providers including Ollama
- **`DiagramData` and `ImageContent` Pydantic models** (`backend/models/extended.py`) — carry diagram content through the pipeline
- **`DiagramFormat` enum** (`backend/models/enums.py`) — `png`, `jpeg`, `mermaid`; prevents format string typos
- **`backend/image/` package**: `encoder.py` (PNG/JPG base64 loading), `mermaid.py` (text loading), `validation.py` (size/format validation)
- **`cli/input/diagram_loader.py`** — async diagram loading entry point used by CLI
- **File size limits**: 5MB for PNG/JPG, 100KB for Mermaid (validated at CLI load time with descriptive error messages)
- **`_replace_architecture_diagram_instruction()` helper** — replaces the `<architecture_diagram>` input enumeration line in STRIDE/MAESTRO prompts with a format-specific directive when a diagram is provided, preventing conflicting instructions
- **`DiagramData` threads through 5 pipeline nodes**: `summarize`, `extract_assets`, `extract_flows`, `generate_threats`, `gap_analysis`
- **Provider support matrix**: Anthropic (all models, full vision); OpenAI `gpt-4o`/`gpt-4o-mini` (full vision); OpenAI other models (Mermaid only, logs warning for PNG/JPG); Ollama (Mermaid only, logs warning for PNG/JPG)
- **Backward compatible**: existing `architecture_diagram: str` parameter kept alongside new `diagram_data: Optional[DiagramData]`; deprecated, removal planned for v2.0

#### New `paranoid run` flags
- `--code PATH` — path to repository for MCP code extraction
- `--diagram PATH` — path to PNG, JPG, or `.mmd` architecture diagram

---

## [1.1.0] - 2026-03-29

### Added

#### Threat Deduplication
- **Embedding-based deduplication** across STRIDE + MAESTRO frameworks using cosine similarity (0.85 threshold) via existing fastembed infrastructure
- **Cross-iteration dedup** prevents duplicate threats from accumulating across iteration 2+
- **Text fallback** using difflib when embeddings fail

#### Seed Pattern Expansion
- **STRIDE patterns**: 18 → 53 (9 per category) — added XSS, CSRF, SSRF, IDOR, file upload, request smuggling, prototype pollution, ReDoS, XXE, WebSocket flooding, kernel exploits, IAM misconfig, race conditions, dependency confusion, and more
- **MAESTRO patterns**: 20 → 46 — filled gaps in Data Security, LLM Security (indirect prompt injection, jailbreaking, context window manipulation, agentic tool abuse), Pipeline Security, Fairness, Monitoring, Privacy, and Distributed ML
- **Total curated patterns**: 48 → 109
- **Partial load detection** with automatic cleanup and reload on count mismatch

#### Test Infrastructure
- **MockProvider** — in-process `LLMProvider` implementation with canned Pydantic responses for all pipeline steps, enabling full pipeline testing without API tokens
- **Test fixtures package** (`tests/fixtures/`) with 9 factory functions returning realistic threat model data
- **48 new tests** covering pipeline nodes (24), pipeline runner (7), SARIF export (6), and seed loader (11)
- **Total test count**: 65 → 113, all passing without network access

### Fixed

- **SARIF export `dread.score` bug** — `_severity_to_level` and `_generate_results` referenced nonexistent `dread.total` instead of the `DreadScore.score` property (average 0-10)
- **Threat counting bug** — runner now tracks cumulative threats across iterations instead of reporting only the last iteration's count
- **Iteration off-by-one** — explicit counter tracking avoids miscounts on early exit (gap satisfied/timeout)
- **SSE serialization** — `TypeError` when event data contained nested Pydantic models; extracted shared `backend/serialization.py` utility with full recursive conversion
- **Output file default** — `--output` no longer writes a default file when the flag is omitted; output is opt-in only
- **Config environment mutation** — rewrote `_load_merged_settings` to use pydantic-settings constructor overrides instead of mutating `os.environ`, fixing thread-safety and permanent env pollution
- **Silent parser failures** — replaced four bare `except Exception: return None` blocks in input parser with specific `ValidationError`/`AttributeError`/`TypeError`/`KeyError` handlers with logged warnings
- **Broad CLI exception catching** — replaced catch-all `except Exception` in `_run_pipeline_async` with specific handlers for `ProviderAuthError`, `ProviderRateLimitError`, and `ProviderTimeoutError` with actionable messages
- **Model string duplication** — extracted `DEFAULT_ANTHROPIC_MODEL`, `DEFAULT_OPENAI_MODEL`, `DEFAULT_OLLAMA_MODEL` constants to `cli/context.py` as single source of truth

### Changed

- **Providers now support async context managers** — `__aenter__`/`__aexit__` added to `LLMProvider` Protocol; fixes `httpx.AsyncClient` resource leak in OllamaProvider
- **`run_sync_in_executor`** — replaced deprecated `asyncio.get_event_loop()` with `get_running_loop()`, `lambda` with `functools.partial`
- **Documentation consolidated** — merged QUICKSTART.md, TESTING.md, and DISTRIBUTION.md into README.md; deleted stale STATUS.md; trimmed RELEASE.md

---

## [1.0.1] - 2026-03-24

### Fixed

- **Package metadata** - Updated author from "Astitva / StateCheck Security" to just "Astitva"
- **Documentation URLs** - Fixed remaining placeholder URLs to use actual GitHub username `theAstiv`

### Note

This is a metadata-only release. The functionality is identical to v1.0.0.

---

## [1.0.0] - 2026-03-24

### Added

#### Core Pipeline
- **STRIDE threat modeling framework** with 6 threat categories (Spoofing, Tampering, Repudiation, Information Disclosure, Denial of Service, Elevation of Privilege)
- **MAESTRO threat modeling framework** for AI/ML systems with 9 security dimensions
- **Iterative refinement pipeline** with configurable 1-15 iteration passes
- **Gap analysis** to identify missing threat categories and drive iteration stopping
- **Dual framework mode** to run STRIDE + MAESTRO in parallel on the same system
- **DREAD risk scoring** for all threats (Damage, Reproducibility, Exploitability, Affected Users, Discoverability, 0-50 scale)
- **Structured input templates** with XML-tagged component descriptions and assumption enforcement
- **Multi-provider LLM support** (Anthropic, OpenAI, Ollama) with protocol-based abstraction
- **Event-driven pipeline** with real-time SSE event streaming
- **SARIF 2.1.0 export** for GitHub Security tab integration, PR annotations, and severity mapping from DREAD scores
- **Attack tree generation** with Mermaid diagram output
- **Test case generation** from threats with Gherkin/BDD format

#### CLI Commands
- `paranoid run INPUT_FILE` - Execute threat modeling on system descriptions
  - Auto-detects framework from XML tags (STRIDE vs MAESTRO)
  - Supports plain text `.md`/`.txt` files and structured templates
  - Real-time console output with progress indicators
  - JSON export with simple (lightweight) and full (complete) formats
  - SARIF export for GitHub Security integration
  - `--output, -o PATH` - Specify output file
  - `--format [simple|full|sarif]` - Choose output format
  - `--maestro` - Force dual framework execution
  - `--iterations, -n INT` - Override iteration count (1-15)
  - `--framework [STRIDE|MAESTRO]` - Override framework auto-detection
  - `--quiet, -q` - Suppress real-time output (CI/CD friendly)
  - `--verbose, -v` - Show detailed event data with complete Pydantic models

- `paranoid config` - Configuration management
  - `paranoid config init` - Interactive setup wizard for first-time configuration
  - `paranoid config show` - Display current configuration
  - Config file at `~/.paranoid/config.json` with secure permissions (0o600)

- `paranoid version` - Show version, Python version, dependencies, and configuration

#### Persistence & Vector Search
- **SQLite database** with schema for threat models, threats, assets, flows, pipeline runs
- **sqlite-vec integration** for vector similarity search over threat patterns
- **fastembed** for local embedding generation (ONNX, BAAI/bge-small-en-v1.5)
- **Seed data loader** for curated STRIDE, MAESTRO, and OWASP LLM Top 10 patterns

#### JSON Export Formats
- **Simple format** (default, ~2-3 KB) - Lightweight threat summaries for CI/CD dashboards
- **Full format** (~45 KB) - Complete Pydantic models with DREAD scores and event audit trail

#### Structured Input Templates
- **STRIDE template** for traditional systems with 6 assumption sections
- **MAESTRO template** for AI/ML systems with 9 assumption sections

#### Configuration System
- Environment variable support (`.env` file)
- User configuration file (`~/.paranoid/config.json`)
- Config precedence: CLI flags > Environment variables > Config file > Defaults
- Interactive wizard for first-time setup

#### LLM Providers
- **Anthropic** - Claude models via tool_use API (recommended: `claude-sonnet-4-20250514`)
- **OpenAI** - GPT models via response_format API
- **Ollama** - Local/air-gapped deployment with Llama 3, Mistral, etc.

### Fixed
- Pydantic model serialization in verbose mode (AssetsList not JSON serializable)
- Config loading precedence (environment variables properly override config file)
- Framework auto-detection from structured input templates
- JSON export format differentiation (simple vs full)

### Known Limitations
- No frontend UI (CLI-only for v1.0)
- No deterministic rule engine (seed patterns loaded but not yet used for fallback)
- No MCP integration (deferred to v2.0)
- Single-user mode (no multi-user collaboration)

---

## [Planned]

### v2.0+
- OIDC/SSO federation

---

[Unreleased]: https://github.com/theAstiv/paranoid/compare/v1.7.0...HEAD
[1.7.0]: https://github.com/theAstiv/paranoid/compare/v1.7.0-rc1...v1.7.0
[1.7.0-rc1]: https://github.com/theAstiv/paranoid/compare/v1.6.3...v1.7.0-rc1
[1.6.3]: https://github.com/theAstiv/paranoid/compare/v1.6.2...v1.6.3
[1.6.2]: https://github.com/theAstiv/paranoid/compare/v1.6.1...v1.6.2
[1.6.1]: https://github.com/theAstiv/paranoid/compare/v1.6.1-rc1...v1.6.1
[1.6.1-rc1]: https://github.com/theAstiv/paranoid/compare/v1.6.0...v1.6.1-rc1
[1.6.0]: https://github.com/theAstiv/paranoid/compare/v1.5.0...v1.6.0
[1.5.0]: https://github.com/theAstiv/paranoid/compare/v1.4.0...v1.5.0
[1.4.0]: https://github.com/theAstiv/paranoid/compare/v1.3.0...v1.4.0
[1.3.0]: https://github.com/theAstiv/paranoid/compare/v1.2.1...v1.3.0
[1.2.1]: https://github.com/theAstiv/paranoid/compare/v1.2.0...v1.2.1
[1.2.0]: https://github.com/theAstiv/paranoid/compare/v1.1.0...v1.2.0
[1.1.0]: https://github.com/theAstiv/paranoid/compare/v1.0.1...v1.1.0
[1.0.1]: https://github.com/theAstiv/paranoid/compare/v1.0.0...v1.0.1
[1.0.0]: https://github.com/theAstiv/paranoid/releases/tag/v1.0.0
