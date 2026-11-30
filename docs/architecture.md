# Architecture

## Overview

Paranoid is a single Docker container combining a FastAPI backend, a Svelte SPA frontend, and a Go binary (context-link) for code indexing.

```mermaid
graph TD
    subgraph Container
        FE["Svelte SPA\n(served as static files)"]
        API["FastAPI\n/api/*"]
        Pipeline["Pipeline\n8 async steps"]
        Rules["Rule Engine\n362 patterns"]
        DB[("SQLite\n+ sqlite-vec")]
        CL["context-link\n(Go binary, extract → JSON)"]
    end

    Browser --> FE
    FE --> API
    CLI["paranoid CLI"] --> API
    API --> Pipeline
    API --> DB
    Pipeline --> Rules
    Pipeline --> DB
    Pipeline --> CL
    Pipeline --> LLM["LLM Provider\nAnthropic / OpenAI / Ollama / Bedrock"]
```

## Stack

| Layer | Technology |
|-------|-----------|
| Backend | Python 3.12, FastAPI, aiosqlite |
| Frontend | Svelte 5 (legacy mode), Tailwind CSS, svelte-spa-router |
| Database | SQLite + sqlite-vec (vector search) |
| Embeddings | fastembed (ONNX, local — no external API) |
| LLM providers | Anthropic, OpenAI, Ollama, AWS Bedrock (protocol-based) |
| Code indexing | context-link Go binary (1.5.0+; one `extract` subprocess per run, JSON on stdout) |
| Deployment | Docker Compose (3-stage build: Go + Node + Python) |

## Pipeline steps

The pipeline is a sequence of plain `async def` functions — no LangChain, no LangGraph.

```
Input (description + 0-5 diagrams + optional code + optional dependency manifest)
  │
  ├─ analyze_dependencies → CapabilityProfile per package (deterministic, skippable)
  ├─ summarize             → SystemSummary (~200 chars)
  ├─ extract_assets        → AssetsList (components, data stores, users)
  ├─ extract_flows         → FlowsList + TrustBoundaries
  │
  └─ for iteration in 1..N:
       ├─ generate_threats  → ThreatsList (STRIDE or MAESTRO; always the main model)
       └─ gap_analysis      → GapSummary (feeds next iteration; always the main model)
            coverage guard: a stop is overridden once per run (never on the last iteration)
            while a STRIDE category, or an applicable MAESTRO category, has no LLM threats;
            the extra pass is told which category is empty (backend/pipeline/coverage_guard.py)
  │
  ├─ Rule Engine (always runs in parallel with LLM)
  ├─ Dependency threat templates (deterministic, merged in)
  ├─ Merge + dedup (cosine similarity ≥ 0.85)
  ├─ map_techniques → ATT&CK/ATLAS technique refs per threat (deterministic/embedding, never LLM-authored)
  ├─ CVSS/DREAD scoring per threat
  └─ [optional] enrich → AttackTrees + GherkinTestCases
```

Each step runs on either the "fast" or "main" model per `PipelineConfig.step_models`. Defaults: `summarize`/`summarize_code` → main, `extract_assets`/`extract_flows`/enrichment (attack trees, test cases) → fast, `generate_threats`/`gap_analysis` → always main (routing either to fast is rejected at startup). OpenAI overrides `extract_flows` back to main by default (dense MAESTRO flow extraction is suspected to come out thinner on `gpt-4.1-mini`). See [Configuration](configuration.md#provider) for the routing env vars and CLI/Settings overrides.

**SSE events** are emitted per step by `runner.py`. The frontend subscribes via `EventSource`.

## Rule engine

Runs on every pipeline execution alongside the LLM. Results are merged and deduplicated by embedding cosine similarity (threshold: 0.85).

- **362 patterns** across 16 seed files: STRIDE, MAESTRO, OWASP LLM Top 10, MITRE ATT&CK, ATLAS, CAPEC, cloud misconfigurations (AWS/Azure/GCP), auth providers, infrastructure, message brokers, ORM patterns
- **Keyword + pattern matching** for initial filtering
- **Vector similarity search** via sqlite-vec for fuzzy matching
- **Never calls an external API** — local only

## LLM provider protocol

All four providers implement a single method:

```python
async def generate_structured(
    prompt: str,
    response_model: type[BaseModel],
    max_tokens: int = 4096,
) -> BaseModel: ...
```

| Provider | Structured output mechanism | When the response doesn't match the schema |
|----------|-----------------------------|---------------------------------------------|
| Anthropic | JSON schema in a cached system block; the JSON text reply is parsed. Prompt caching on the system block, shared context and images | Shape recovery, then a retry with the failing field paths restated (`backend/providers/_recovery.py`) |
| OpenAI | Structured Outputs (`client.chat.completions.parse`): decoding is constrained to the schema | n/a |
| Ollama | `format="json"`: the reply is valid JSON, but not constrained to the schema | One repair pass |
| Bedrock | Converse API tool use (`toolConfig`), via `boto3` (standard AWS credential chain). Forced `toolChoice` first; models that reject or ignore it switch to `auto` plus an instruction for the rest of the provider instance | Shape recovery, then a retry with the failing field paths restated (`backend/providers/_recovery.py`) |

"Shape recovery" undoes the malformed-but-recoverable shapes seen in benchmark runs: lists sent as JSON strings, the whole response encoded into one field or nested under an extra key. It only reshapes a value when the result has every required field, and it never accepts a value outside the schema (see [Benchmarks §6.2](benchmarks.md#62-structured-output-reliability-across-sessions)).

All providers auto-bump `max_tokens` on truncation (up to 2× per step, max 2 retries).

## Run lifecycle

A pipeline run or context extraction is a background task whose state is in the database (`live_runs`, `live_run_events`; `backend/pipeline/live_runs.py`, `backend/db/crud_live_runs.py`):

1. **Claim.** `start_run` inserts a `running` row. A partial unique index on `(subject_type, subject_id) WHERE status = 'running'` lets only one succeed, so a second start is a 409 with no read-then-write race.
2. **Events.** Every SSE chunk is stored with a sequence number. Followers (the POST response, `GET /models/{id}/run/events?after=<seq>`) read from the DB, so one can attach at any time and resume from the last id.
3. **Heartbeat.** The owning process updates `heartbeat_at` every 15 s.
4. **End.** The row becomes `completed`, `failed` or `interrupted`. Only the latest finished run per model is kept, for 7 days; deleting a model removes its runs and events (a trigger, migration 0020), and `DELETE /models/{id}` returns 409 while a run is in progress.
5. **Crash.** Liveness is the heartbeat, never the owner: a `running` row whose heartbeat is older than 45 s is marked `interrupted`, with a final "the server stopped" event, and its `in_progress` model `failed`. That happens at startup, every 30 s, and when a new run is claimed for the same model, so a quick Re-run after a crash isn't refused. A run of another live server on the same database keeps its heartbeat and is left alone, and a server never interrupts a run it is still driving itself. After a crash the reason can take up to about 75 s to appear. A write that fails is retried; a run that dies still leaves its model `failed`. `GET /models/{id}` returns `last_run_failure`, the reason, for a failed model.

The asyncio task itself, and cancel at shutdown, stay in the process that started the run.

While a run row is `running`, the threat and context mutation routes refuse with 409 (`require_no_active_run` in `backend/auth/dependencies.py`). The Review, Review Context and Results pages poll `GET /models/{id}/active-run` every 5 s while visible (`frontend/src/lib/run_watch.js`): on a run they pause edits, follow its events and reload at the end.

**Code-source indexing** uses the same store (subject `code_source`, kind `index`; `backend/sources/manager.py`). The clone + index steps hand their events to the live run through a queue, `GET /sources/{id}/events?after=<seq>` follows the stored run (with a 30 s ping, since a long clone is silent), and a second re-index is refused by the claim. A swept index fails its source; at startup, sources left `queued`/`cloning`/`indexing` with no running row are failed too. Deleting a source deletes its runs (migration 0021). Cancel and the per-source lock stay in-process: cancelling kills the local git or context-link subprocess, at shutdown as on `DELETE /sources/{id}`.

## Model versions

The live tables (`threats`, `assets`, `flows`, `trust_boundaries`) are always the current version of a model, so comments, assignees, vectors and exports only ever see one. Each completed run also writes a `threat_model_versions` row (`backend/db/versions.py`) whose `snapshot` JSON freezes the threats with their status, the context, the gap and code summaries, usage, assumptions, the run's configuration and the input diagrams' hashes. It is written in the same `writer()` transaction as the run's threats, under a SAVEPOINT: threats that fail to commit leave no version, and a snapshot that fails leaves the threats. A completed extraction writes an `extract` version; the CLI writes `v1` of the model it saves; migration 0022 gave every finished model a `v1` of kind `imported`. The oldest versions beyond `MODEL_VERSION_RETENTION` are pruned on insert.

Versions are read-only: they can be listed, read and diffed (`GET /models/{id}/versions`, `/versions/{n}`, `/diff?base_version=`; `paranoid models versions`, `models diff`). The threat diff (`backend/db/crud_diff.py`, `compare_threat_lists`) is the one the model-vs-model diff uses; the context diff (`backend/db/context_diff.py`) matches rows by their `generated_key` first, so a renamed asset shows as renamed.
**Code context** (`backend/code/context_link.py`) is one subprocess per run: `context-link extract --project-root <repo> --db-path <db> --profile threat-model --budget-bytes 50000 --query=<description>`. It indexes incrementally (index runs on one DB are serialised across processes by `<db>.lock`; a second one waits), then prints one JSON document, `schema_version` 2: HTTP routes (`entry_points`), the best files packed into the budget with each symbol's line range and direct callees, and index health. Paranoid maps it onto `CodeContext` (`files[].symbols`, `routes`) and refuses any other `schema_version`. With routes present, `summarize_code` fills `CodeSummary.entry_points` from them (`METHOD path → handler (file:line)`, first 25) instead of the LLM's list. The DB is always explicit: a code source's lives in the system temp dir (`paths.index_db_for`), and `run --code`'s in `<data>/code_index/<hash of the path>.db`, never in the repo. The subprocess gets the minimal environment and runs from the DB's directory, so a repo's own `.context-link.yaml` is never read. A missing binary, a failed or timed-out run (300 s) or unreadable output means the pipeline runs without code context.

## Database schema

Key tables (all have `id TEXT PRIMARY KEY`, `created_at`, `updated_at`):

| Table | Description |
|-------|-------------|
| `threat_models` | Pipeline runs, framework, provider, status, iteration count, and the hash of the inputs the context was extracted from (`context_input_hash`, for the stale-context warning) |
| `threats` | Individual threats with DREAD scores, category, status |
| `assets` | Extracted components and data stores |
| `data_flows` | Extracted data flows |
| `trust_boundaries` | Extracted trust boundary definitions |
| `pipeline_runs` | Audit log per step (model used, token usage, duration, input hash, and the step's full cache key; the key a Re-run compares is the copy saved in the version's snapshot) |
| `model_diagrams` | 0–5 architecture diagrams per model (image or Mermaid source), ordered by `position` |
| `dependency_scans` | One row per analyzed package: capability categories, evidence, drift/delta results |
| `threat_model_versions` | One read-only JSON snapshot per completed run, extraction or CLI run (see Model versions) |
| `users` | Account credentials, roles |
| `projects` | Project metadata and per-project defaults |
| `project_members` | User ↔ project role join table |
| `comments` | Threaded comments on models, threats, and entities |
| `notifications` | Per-user notification queue |
| `sources` | Code source registrations (git URL, status, encrypted PAT) |
| `schema_migrations` | Migration ledger: which migrations have run (the only schema version) |

Schema changes: drop a file in `backend/db/migrations/NNNN_description.py` and implement `async def up(conn)`. The runner applies migrations at startup in filename order.

## Repository structure

```
backend/
  models/       state.py, extended.py, enums.py, api.py
  providers/    base.py (Protocol), anthropic.py, openai.py, ollama.py, bedrock.py
  pipeline/     nodes/ (summary, extraction, threats, enrichment, attack_mapping, helpers), runner.py, prompts/, confidence.py
  rules/        engine.py + 16 seed files in seeds/
  deps/         resolver.py, fetcher.py, scanner.py, delta.py, drift.py,
                install_hooks.py, references.py, analyze.py, threats.py
  scoring/      cvss31.py (CVSS v3.1 base-score calculator)
  auth/         passwords.py (argon2), tokens.py (JWT/PAT), dependencies.py
  db/           schema.py (init entry point), crud.py, crud_auth.py, crud_projects.py,
                crud_comments.py, crud_activity.py, crud_staleness.py,
                vectors.py, migrations/
  code/         context_link.py (one context-link `extract` call → CodeContext)
  image/        encoder.py, mermaid.py, validation.py
  export/       pdf.py, sarif.py, markdown.py, _common.py
  routes/       models.py, threats.py, export.py, auth.py, sources.py,
                config.py, projects.py, comments.py, notifications.py,
                analyze.py, dashboard.py, diff.py, scoring.py
  security/     rate_limit.py
  sources/      manager.py, paths.py
frontend/src/
  routes/       Home, Dashboard, NewModel, Results, Review, AttackTree,
                Login, Register, Members, ProjectSettings, AdminUsers
  components/   Wizard, ThreatCard, DreadBadge, ModelCard, ProjectSelector,
                Comments, Assignees, EntityComments
  lib/          api.js, stores.js, utils.js
seeds/          362 patterns across 16 JSON files
cli/            Click CLI; input/diagram_loader.py
action/         GitHub Action definition + entrypoint
bin/            context-link binary (downloaded at Docker build time)
```

## Key design decisions

For the rationale behind major technical choices, see [.claude/rules/tech-decision-rationale.md](../.claude/rules/tech-decision-rationale.md). Highlights:

- **SQLite over Postgres** — zero infrastructure; threat models are small (20–100 threats)
- **Plain async functions over LangChain** — debuggable, minimal dependencies (18 runtime, no framework)
- **Deterministic rule engine always runs** — catches known patterns even when LLM is unavailable
- **Iterative pipeline (1–15 passes)** — gap analysis feeds subsequent iterations for deeper coverage
- **Svelte + Tailwind over React** — compiled to vanilla JS, no runtime, smaller bundle
