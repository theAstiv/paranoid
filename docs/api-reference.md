# REST API Reference

The Paranoid API is a FastAPI app served at `/api`. Interactive OpenAPI docs are available at `http://localhost:8000/docs` when the server is running.

## Authentication

All routes accept a bearer token in the `Authorization` header:

```
Authorization: Bearer <jwt-or-pat>
```

When `PARANOID_REQUIRE_AUTH=false` (default), all routes are accessible without authentication — the caller is treated as the instance admin.

---

## Models

### `GET /api/models`

List threat models. Returns most recent first.

**Query params:** `limit` (int, 1–500, default 50), `framework`, `status`, `project_id` (UUID)

**Response:** `[ThreatModel]`

### `POST /api/models`

Create a new threat model record (without running the pipeline). Returns `403` when `project_id` names an archived project.

**Body:**

```json
{
  "title": "My system",
  "description": "...",
  "framework": "STRIDE",
  "provider": "anthropic",
  "model": "claude-sonnet-5-5",
  "iteration_count": 3,
  "project_id": "uuid",
  "scoring_method": "dread"
}
```

`provider` is `anthropic`, `openai`, `ollama`, or `bedrock`. `scoring_method` is `dread` (default), `cvss`, or `both`.

### `GET /api/models/{id}`

Get a threat model with its threats, assets, flows, and trust boundaries. `usage` is the last run's token report (`RunUsage`) plus every attack-tree and test-case Generate call made on the model: a run replaces the previous run's steps but keeps the Generate steps, and recomputes `by_model`, `total_tokens` and the fast-model share over both. `refusal_count` includes the Generate refusals, which are also in `generate_refusal_count`. `active_run` is `{kind, started_at}` while a run (`kind: "run"`) or extraction (`"extract"`) is in progress, else `null`; `last_run_failure` says why a failed model's last run failed. `context_stale` is `true` when the description, stored assumptions, diagrams or code have changed since the context was extracted (see [stale context](#post-apimodelsidrun)); Results' Re-run asks "Re-extract?" first then.

### `GET /api/models/{id}/active-run`

`{"active_run": {kind, started_at} | null}`: the same field as above without the threat list. The web pages poll it every 5 s while visible, to notice a run started elsewhere. Viewer.

**Edits during a run.** While a model has a run or extraction in progress, every route that changes its threats or context returns `409` with the reason: `PATCH`/`DELETE /api/threats/{id}`, `POST /api/threats/bulk-status`, attack-tree and test-case generation, and `POST`/`PATCH`/`DELETE` on its assets, flows and trust boundaries. The run replaces those rows, so an edit made meanwhile would be lost or hit a row about to go. It is a check before the write, not a lock: a run started in the same instant can still race it.

### `PATCH /api/models/{id}`

Update model metadata (title, status, assignees).

**Body:** `UpdateModelRequest` — any subset of title, status, assignee_ids

### `DELETE /api/models/{id}`

Delete a threat model and all its data. Owner or admin only.

### `POST /api/models/{id}/run`

Run (or re-run) the pipeline. Returns an SSE stream of `PipelineEvent` objects.

When the model already has assets and the request uploads no diagrams and names no code source, the run reuses the stored assets, flows and trust boundaries instead of extracting them again (the `extract_assets` / `extract_flows` events carry `"seeded": true`), and only the previous threats are replaced. Without a `dependency_manifest`, it reuses the model's stored dependency scans and says so in an `analyze_dependencies` `info` event. Otherwise it extracts again, keeping context rows the user added or edited. When the asset extraction returns no components (only external entities, or nothing), the run (and `/extract`) retries it once, announced by an `extract_assets` `info` event with `data: {"warning": "no_component_assets", "retry": true}`; if the retry finds none either, or fails, the first result is kept and a second event says so (`"retry": false`).

**Body (multipart/form-data):**

`provider`/`model`/`iteration_count`/`framework`/`scoring_method` are set once at `POST /api/models` creation time (below) and reused from the stored record on every run — they aren't passed to `/run` itself. Fast/main model routing is a CLI flag (`--fast-model`/`--step-model`) or a Settings-page field, not a per-API-call override — see [Configuration](configuration.md#provider).

| Field | Type | Description |
|-------|------|-------------|
| `assumptions` | string | JSON array of assumption strings |
| `has_ai_components` | bool | Runs MAESTRO alongside STRIDE for this run |
| `diagram` | file | **Deprecated** — single architecture diagram (PNG, JPG, or .mmd). Kept for one release; merged first (position 0) if `diagrams` is also sent |
| `diagrams` | file[] | 1–5 architecture diagrams (PNG, JPG, or .mmd/.txt). Replaces the model's entire stored diagram set. Omitted (with no `diagram` either) to reuse whatever is already stored |
| `diagram_names` | string | JSON array of strings, same length as `diagrams`, labeling each file. An empty string falls back to that file's own name |
| `dependency_manifest` | file | `package.json` (≤ 1 MB) for the dependency capability engine. Omitted to reuse a linked code source's manifest when `use_code_source_manifest` is set |
| `dependency_lockfile` | file | `package-lock.json` (≤ 20 MB), optional, requires `dependency_manifest` |
| `deps_source_mode` | string | `npm` (fast, default) or `both` (adds GitHub-source drift comparison) |
| `use_code_source_manifest` | bool | Auto-detect and use the linked code source's root `package.json`/lockfile instead of an upload |
| `code_source_id` | string | UUID of a ready code source |
| `discard_model_on_reject` | bool | The web wizard's first run of a model it just created. If the route rejects this request with a `4xx` from its own validation (a bad diagram, manifest or assumptions), it also deletes the model, provided the model never held data (still `pending`, no threats, assets or run records). Rejections raised before the route runs (rate limit, auth, multipart size limits) don't discard it |

**SSE event format:**

```
data: {"step": "summarize", "status": "started", "message": "Generating summary..."}
data: {"step": "generate_threats", "iteration": 1, "status": "completed", "threats_count": 12}
data: {"step": "complete", "status": "completed", "total_threats": 23}
```

**Carried review decisions.** A re-run keeps the review of threats it generates again. Before the old threats are cleared, their final statuses, edits and comment threads are saved into the version they came from, in the same transaction as the clear. When the run completes, each new threat is matched to that version's threats: same STRIDE and MAESTRO category, embedding similarity ≥ 0.92. The LLM rewords a threat on every run, so a threat it rewrites heavily can come back `pending`. A matched threat takes its predecessor's status (approved, rejected or mitigated; a DREAD-only change still matches). Its comments and `threat` notifications move to the new threat id, and approved and mitigated threats are re-embedded for RAG. Unmatched new threats are `pending`. Comment rows on threats the run dropped are deleted; their threads stay readable in the old version's `snapshot.comments`. The decisions are read from the version, not from memory, so a run that fails after clearing the threats loses nothing: the next successful run carries them from the same version. The `complete` event's `data` then has `carried_review`:

| Field | Description |
|-------|-------------|
| `from_version` | The version the decisions came from: the latest `run` or `imported` version (an `extract` version holds no threats) |
| `decisions` | Threats that got a non-`pending` status from it |
| `matched` | All matched threats, including `pending` ones whose comments moved |

The event's `message` ends with "· carried N review decisions from vM" when `decisions` > 0. `carried_review` is absent on a model's first run, which has no version to carry from. The run's version keeps the same object in `snapshot.carried_review`, and `GET /api/models/{id}/versions` lists it per version, so Results' "What changed" card says "Carried N review decisions from vM" after the event is gone.

**Reused summaries.** Every LLM step records a cache key in `pipeline_runs.cache_key`: a hash of its inputs, the version of its prompt modules (a digest of their source), the provider, model and effort it ran on, the temperature and the diagrams. A run of a model that has versions passes the latest version's summary and code summary in, with the keys they were made under (saved in the version's `snapshot.summary` and `snapshot.cache_keys`). When `summarize` or `summarize_code` would run under the same key, the output is reused instead of calling the LLM, and the step's event has `status: "reused"` and `data.from_version`:

```
data: {"step": "summarize", "status": "reused", "message": "Summary reused from v3: ...", "data": {"from_version": 3, "summary": "..."}}
```

A changed description, assumptions, code context, diagram, provider, model, effort, temperature or prompt module recomputes the step. A run whose provider went offline saves no summary to reuse. The threat loop is never reused.

**Stale context.** The model records what its context was extracted from: the description, the assumptions, the stored diagrams and the code source with the commit it was indexed at. A run that reuses the stored context checks those inputs first. If they changed (an edited description, other assumptions, a saved context-diagram edit, the code source re-indexed at a new commit or deleted), the stream carries `{"step": "extract_assets", "status": "warning", "data": {"warning": "stale_context"}}` before the pipeline starts; the run still uses the stored context. `POST /extract` regenerates the context and clears the warning. Models extracted before 1.7 have no record and never warn.

### `GET /api/models/{id}/context`

Get extracted context (assets, flows, trust boundaries) for editing before or after a run.

### `POST /api/models/{id}/extract`

Re-run only the extraction steps (summarize, extract_assets, extract_flows) without regenerating threats. Reuses the model's stored diagrams and assumptions (it read no assumptions before 1.7), and never reuses an earlier summary. It doesn't run dependency analysis and keeps the stored dependency scans for the next run. Context rows the user added or edited are kept; the rest, and all threats, are replaced only once the new extraction has produced its flows. Comments on the replaced assets and flows are deleted with them. Threat comments are kept for the next run, which moves them to the matching new threats (see *Carried review decisions* above). Returns an SSE stream, same as `/run`, and like `/run` it is a background task the stream only follows: closing the stream doesn't stop it, and `GET /api/models/{id}/run/events` follows it from its start. `409` if the model already has a run or an extraction in progress. Rate-limited to 20 requests per minute per client IP (shared with `/analyze` below and the attack-tree / test-case generators); over the limit returns `429` with `Retry-After`.

### `POST /api/models/{id}/analyze`

Run the pre-flight gap analysis against this model's own stored description — deterministic checks plus one LLM pass, returning gaps and `is_sufficient` (and `contradictions` the LLM found within the description, usually empty). Needs viewer on the model's project when auth is on. For analyzing a draft description that isn't saved as a model yet, use `POST /api/analyze` instead. Rate-limited like `/extract` above.

### `GET /api/models/{id}/stats`

Pipeline execution statistics (per-step duration, token usage) for a model.

### `GET /api/models/{id}/dependencies`

List persisted dependency capability scans for a model (package names, versions, capability categories, evidence, drift/delta results), most recent first. Viewer-gated — exposes more detail than a threat's own text.

### `GET /api/models/{id}/diagrams`

List persisted architecture diagrams for a model, ordered by position. Image bytes are omitted (`has_content: false`); Mermaid source is returned inline. Fetch an image's bytes via the route below.

### `GET /api/models/{id}/diagrams/{diagram_id}`

Get one diagram's full content, including image bytes for PNG/JPG diagrams.

### `GET /api/models/{id}/context-diagram`

The Mermaid `flowchart LR` generated from the model's current assets, flows and trust boundaries (the same generator the exports use), plus the saved edit if there is one. Viewer.

```json
{"source": "flowchart LR\n...", "route_count": 40, "routes_shown": 15,
 "edited": {"id": "...", "name": "generated", "kind": "mermaid", "content": "...", "size_bytes": 812, "position": 1, "updated_at": "..."}}
```

`source` is `""` when the model has no context. When the last run had a code source, its HTTP routes (stored with the code summary) are drawn as a **Code entry points** subgraph: the first 15 in path/method order, then a "+N more routes" node. An **External callers** node reaches the subgraph across a dotted boundary link, and a "handled by" link joins it to the internal component that the context's boundaries (or flows) most often join to an external entity, when there is one. `edited` is `null` until a diagram is saved below.

### `PUT /api/models/{id}/diagrams/generated`

Save an edited context diagram. Body: `{"content": "<Mermaid source>"}`. It is stored as the model's input diagram named `generated` (kind `mermaid`), replacing an earlier save, and the next Re-extract (or a Re-run that uploads no diagrams) reads it like an uploaded diagram. It is checked like an uploaded `.mmd`: at most 100 KB, UTF-8, and a first line naming a Mermaid diagram type; and against the stored set's limits, 5 diagrams and 200 KB of Mermaid in total. A failed check is `422` and writes nothing. `409` while the model has a run or extraction in progress. A Re-run that uploads new diagrams replaces the whole set, this one included. Editor. Returns the stored row.

### `GET /api/models/{id}/versions`

The model's saved versions, newest first, without their snapshots: `number`, `kind` (`run`, `extract` or `imported`), `run_id`, `threat_count`, `created_by`, `created_at`, and `carried_review` (the decisions that version's run carried from an earlier one, as in the `complete` event; `null` for extracts, imports, first runs and versions saved before v1.7.0). Every completed run, completed extraction and CLI run saves one; models finished before versions existed got a `v1` of kind `imported` at upgrade. A failed run saves none. Only the newest `MODEL_VERSION_RETENTION` (default 20) are kept; numbers are never reused. Viewer.

### `GET /api/models/{id}/versions/{number}`

One version's metadata plus `snapshot`: its threats (with the status they had when the next run or extraction replaced them, or when the version was saved if it is still current), `comments` (the threads on those threats, with `username` and `display_name`), assets, flows, trust boundaries, gap summaries, code summary, usage, assumptions, `run_config` (provider, model, framework, iterations, temperature, scoring method, AI flag) and the input diagrams' ids and hashes. Read-only: approving, comments and assignees apply to the current version only. `404` if the model has no such version. Viewer.

### `GET /api/models/{head_id}/diff`

Compare threats by embedding similarity, either between two models or between two versions of one model. Pass exactly one of `base_id` and `base_version` (`400` otherwise).

**Query params:**
- `base_id` — another model (completed) to compare `head_id`'s current threats against. Returns `base_model_id`, `head_model_id`, `summary` and `threats`.
- `base_version` — a version of `head_id` to compare from.
- `head_version` — with `base_version`: the version to compare to, a number or `current` (default; the live model, `409` while a run is in progress). The response has `model_id`, `base_version`, `head_version`, `summary`, `threats`, and `context`: for `assets`, `flows` and `trust_boundaries`, the rows `added` and `removed`, the pairs `renamed` and `changed`, and an `unchanged` count. Rows are matched by the key the pipeline generated them with, so a renamed asset is a rename, not a removal and an addition.
- `threshold` — cosine similarity needed to pair two threats (0–1, default 0.75).

---

## Threats

### `GET /api/threats`

List threats, optionally filtered.

**Query params:** `model_id`, `status`, `category`, `limit`, `offset`

### `GET /api/threats/{id}`

Get a single threat with full DREAD scores, mitigations, and enrichment. Also includes `attack_techniques` (ATT&CK/ATLAS technique refs — deterministic or embedding-matched, never LLM-authored) and, when `scoring_method` included CVSS, `cvss_vector`/`cvss_score`/`cvss_severity`.

### `PATCH /api/threats/{id}`

Update a threat (status, DREAD scores, notes).

**Body:** `UpdateThreatRequest` — status, dread scores, notes, assignee_ids

### `POST /api/threats/{id}/approve`

Approve a threat (moves to `approved` status).

### `POST /api/threats/{id}/reject`

Reject a threat (moves to `rejected` status).

### `POST /api/threats/bulk`

Bulk status update for multiple threats.

**Body:**

```json
{
  "threat_ids": ["uuid1", "uuid2"],
  "status": "approved"
}
```

---

## Export

### `GET /api/export/{model_id}`

Export a saved model.

**Query params:**
- `format` — `markdown` (default), `pdf`, `sarif`, `json`
- `status_filter` — `pending` | `approved` | `rejected` | `mitigated` (optional)
- `source_file` — SARIF only; repo-relative path GitHub code scanning should anchor non-dependency results to (point this at your description file in the repo). Defaults to `threat-model.md` when not given

**Response:** File download with appropriate `Content-Type`.

**Diagrams.** Markdown and PDF have a *Diagrams* section: each uploaded diagram (Mermaid as a fenced block in Markdown and as source text in the PDF; PNG/JPEG as an embedded image, a `data:` URI in Markdown), then a context diagram generated from the assets, flows and trust boundaries. In the generated diagram, a trust boundary is a dotted, amber link between its two ends, since a boundary here is a pair of components rather than a group of them. With stored code routes it also has the entry-point subgraph described under `GET /api/models/{id}/context-diagram`. When an edited context diagram has been saved, Markdown and PDF show it once, as *Context diagram (edited)*, in place of the generated one and not again among the uploaded diagrams. JSON carries `diagrams` (the stored rows as they are, images as base64, the edit included as the row named `generated`), `context_diagram` (the generated Mermaid source, or `null` with no context) and `context_diagram_edited` (the saved edit's source, or `null`).

---

## Scoring

### `POST /api/cvss/score`

Stateless CVSS v3.1 scoring — parses a vector string and returns its computed base score + severity. Used by the UI's live score recomputation as a reviewer edits the 8 metric dropdowns; no DB access.

**Body:** `{"vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}`

**Response:** `{"score": 9.8, "severity": "critical"}`

---

## Configuration

### `GET /api/config`

Get current runtime configuration (provider, model, iterations, etc.). Requires a login when `PARANOID_REQUIRE_AUTH=true` (`401` otherwise); never returns key values.

### `PATCH /api/config`

Update runtime configuration. If `CONFIG_SECRET` is set, requires `X-Config-Secret` header. With `PARANOID_REQUIRE_AUTH=true` it also requires an unscoped instance admin (401 without a login, 403 otherwise).

**Body:**

```json
{
  "default_provider": "openai",
  "model": "gpt-4o",
  "default_iterations": 5
}
```

`anthropic_api_key` / `openai_api_key`: a string saves the key (encrypted) in the database, `null` deletes it. A key the environment sets, either as a process environment variable or in the `.env` file the server read, is read-only: changing or clearing it answers `400` and the database copy is never used. `GET` reports such a key's `*_api_key_source` as `env`, and a saved one as `db`.

Rejected with `422`, with nothing applied: a blank `model`; an `ollama_base_url` that changes the current value and isn't an `http://`/`https://` URL with a host (re-sending the current value is always accepted); an `aws_region` that isn't a region name like `us-east-1` (blank is allowed and leaves the region to boto3).

### `POST /api/config/test-provider`

Liveness probe for a provider (`anthropic`, `openai`, `ollama`, `bedrock`). Requires a login when `PARANOID_REQUIRE_AUTH=true`. Probing an `ollama_base_url` other than the configured `OLLAMA_BASE_URL` makes the server fetch that address, and an `aws_profile` or `aws_region` other than the configured one makes it load credentials the operator didn't choose. Either needs the `X-Config-Secret` header when `CONFIG_SECRET` is set and, with auth on, an unscoped instance admin; otherwise 403. Sending the configured values, or leaving them out, works for any logged-in user.

---

## Auth

### `POST /api/auth/register`

Create a new user account. With `PARANOID_REGISTRATION=admin_only` (and auth on) only an unscoped instance admin may call it; anyone else gets `403`. Rate-limited to 5 registrations per minute per client IP (a separate bucket from login); over the limit returns `429` with `Retry-After`.

### `GET /api/auth/options`

Unauthenticated. `{"require_auth": true, "registration": "open"}`; `registration` is `open` or `admin_only`. `POST /api/projects` is also admin-only under `admin_only`.

**Body:** `{"username": "alice", "email": "alice@example.com", "password": "..."}`

### `POST /api/auth/login`

Authenticate and receive JWT + refresh token.

**Body:** `{"username": "alice", "password": "..."}`

**Response:** `{"access_token": "...", "refresh_token": "...", "token_type": "bearer"}`

### `POST /api/auth/refresh`

Rotate the refresh token. Detects reuse.

### `POST /api/auth/logout`

Revoke the current refresh session.

### `GET /api/auth/me`

Current user profile.

### `PATCH /api/auth/me`

Update display name or password.

### `POST /api/auth/tokens`

Create a PAT. Returns the raw token once.

**Body:** `{"name": "ci", "expires_in_days": 365, "project_id": null}` — `project_id` is optional; when set, the token is limited to that project (403 if the caller isn't a member, 404 if it doesn't exist). Project-scoped tokens get 403 on all three token routes.

### `GET /api/auth/tokens`

List PATs (metadata only — no raw tokens).

### `DELETE /api/auth/tokens/{token_id}`

Revoke a PAT.

---

## Projects

### `GET /api/projects`

List projects the current user is a member of.

### `POST /api/projects`

Create a project.

**Body:** `{"name": "My Project", "description": "..."}`

### `GET /api/projects/{id}`

Get project with member list.

### `PATCH /api/projects/{id}`

Update project settings (name, description, default provider/model/iterations/temperature, staleness threshold). Only the fields sent change. `null` for a `default_*` field clears the override so the project inherits the instance default; `name` and `staleness_threshold_days` can't be cleared. `default_provider` must be `anthropic`, `openai`, `ollama` or `bedrock`, and `default_temperature` is 0–1.

A new model with no explicit model uses the project's default model only when it belongs to the provider being used (the project's provider, or the instance's if the project sets none); otherwise the instance default model for the instance provider, or the provider's built-in default (`gpt-4.1` for OpenAI, `llama3.1:8b` for Ollama). Bedrock has no built-in default.

### `DELETE /api/projects/{id}`

Archive a project (nothing is deleted). Owner or admin only. An archived project is read-only for everyone, admins and auth-off mode included: every non-GET route on its models, threats, assets, flows, boundaries, comments, assignees, sources and runs, `PATCH /api/projects/{id}` and new invitations return `403` ("This project is archived."). Members can still be managed. It drops out of members' `GET /api/projects` unless they pass `?include_archived=true`; admins always see it.

### `POST /api/projects/{id}/unarchive`

Restore an archived project. Owner or admin only. Returns the project.

### `GET /api/projects/{id}/members`

List project members with roles.

### `POST /api/projects/{id}/members`

Invite a user to the project.

**Body:** `{"user_id": "uuid", "role": "editor"}`

### `PATCH /api/projects/{id}/members/{user_id}`

Change a member's role.

### `DELETE /api/projects/{id}/members/{user_id}`

Remove a member from the project.

---

## Comments

### `GET /api/comments`

List comments. Filter by `model_id`, `threat_id`, or `entity_id`.

### `POST /api/comments`

Add a comment to a model, threat, or entity.

**Body:**

```json
{
  "model_id": "uuid",
  "threat_id": "uuid",
  "body": "Have we considered the API gateway bypass?"
}
```

### `PATCH /api/comments/{id}`

Edit a comment (author only).

### `DELETE /api/comments/{id}`

Delete a comment (author or owner).

---

## Sources (Code Sources)

A source belongs to one project, and creating one in an archived project returns `403` (with or without auth). With `PARANOID_REQUIRE_AUTH=true`, reading a source needs viewer on its project, creating or re-indexing one needs editor, and deleting or moving it needs owner. A project-scoped token only reaches its own project's sources. A model can only use a source from its own project (`POST /api/models/{id}/run` returns `403` otherwise). `(git_url, ref)` is unique across the whole instance, so adding a repository another project already added returns `409`.

### `GET /api/sources`

List the code sources in your projects (instance admins see all). Optional `?project_id=` limits the list to one project; a project you are not a member of returns `403`.

### `POST /api/sources`

Add and clone a git repository.

**Body:**

```json
{
  "name": "My Repo",
  "git_url": "https://github.com/org/repo.git",
  "ref": "main",
  "pat": "ghp_xxx",
  "project_id": "…"
}
```

`project_id` is optional and defaults to the Default Project. The URL must not contain a username or password (`422`); put the token in `pat`, which is encrypted at rest.

`ref` is optional (omit it for the default branch) and may be a branch, a tag or a commit SHA. It must be a valid git ref name (`git check-ref-format` rules) and must not start with `-`; anything else returns `422`.

**Response:** `202 Accepted` — clone runs as a background task; track progress via SSE.

### `GET /api/sources/{id}`

One source (viewer on its project).

### `PATCH /api/sources/{id}`

Move a source to another project: `{"project_id": "…"}`. Needs owner on the source's current project and editor on the target (`404` for an unknown project). Sources that predate projects all sit in the Default Project, so use this to put them next to their models.

### `GET /api/sources/{id}/events`

SSE stream of clone and index progress events (viewer on the source's project; refused before the stream opens).

### `POST /api/sources/{id}/reindex`

Re-clone and re-index a source.

### `DELETE /api/sources/{id}`

Delete a source and its clone directory.

---

## Notifications

### `GET /api/notifications`

List notifications for the current user.

### `POST /api/notifications/{id}/read`

Mark a notification as read.

### `POST /api/notifications/read-all`

Mark all notifications as read.

---

## Dashboard

### `GET /api/dashboard`

Aggregate statistics: total models, open threats by severity, recent activity, and "assigned to you" items.

---

## Analysis

### `POST /api/analyze`

Run the pre-flight gap analysis on a description without starting the full pipeline. Needs a login when `PARANOID_REQUIRE_AUTH=true`.

**Body:** `AnalyzeBundleRequest`

```json
{
  "description": "...",
  "assumptions": ["TLS terminates at the load balancer", "..."],
  "framework": "STRIDE",
  "has_ai_components": false,
  "mermaid_diagrams": ["flowchart LR\n  web[Web App] --> api[API]"]
}
```

Only `description` is required (1–50,000 characters). `assumptions` defaults to `[]` (at most 200 entries), `framework` to `STRIDE` (`STRIDE`, `MAESTRO` or `HYBRID`), `has_ai_components` to `false`, `mermaid_diagrams` to `[]` (at most 5 sources, 100 KB each and 200 KB in all; used only for the contradiction check).

The LLM pass runs on the default provider's fast model when one is configured, and gets 30 s: a call still running then is cancelled and that part of the response holds the deterministic results only.

**Response:** `AnalyzeBundleResponse`, one result for each part, plus the contradictions:

```json
{
  "description": {
    "gaps": [{"field": "trust_boundaries", "severity": "warning", "message": "..."}],
    "is_sufficient": true,
    "contradictions": []
  },
  "assumptions": {
    "gaps": [{"field": "out_of_scope", "severity": "info", "message": "..."}],
    "is_sufficient": true
  },
  "contradictions": [
    {
      "kind": "hash_algorithm",
      "severity": "warning",
      "left": {"source": "description", "excerpt": "…passwords are hashed with bcrypt…"},
      "right": {"source": "assumptions", "excerpt": "Legacy accounts keep MD5 hashes."},
      "message": "..."
    }
  ],
  "llm_skipped": null
}
```

Description gaps have severity `warning` or `error`; assumption gaps can also be `info`. `is_sufficient` is `true` when that part has no `error` gap.

`contradictions` are claims in two inputs (`description`, `assumptions`, `diagram`) that can't both be true. Deterministic kinds: `hash_algorithm`, `transport_encryption`, `authentication`, `exposure` (one side in each of two inputs; a single input saying both isn't reported), `data_store` (named in one input, not another) and `diagram_node` (a Mermaid node label the description doesn't mention, at most 5). An empty `excerpt` means that side is the absence. The LLM may add more, `other` included; its quotes must be found in the inputs it names, and it never repeats a kind already found for the same pair of inputs. `description.contradictions` is always empty here (the merged list is the top-level one). `llm_skipped` is `"timeout"` when the 30 s budget ran out.
