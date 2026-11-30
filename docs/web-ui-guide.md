# Web UI Guide

The Paranoid web UI is available at `http://localhost:8000/app` when running via Docker or `uvicorn`. It provides a full browser-based interface for creating and reviewing threat models, managing projects, and collaborating with your team.

## Layout

The UI has two persistent chrome elements:

- **Sidebar** (264px): project selector, navigation links, user menu
- **Topbar** (54px): current page title, notifications bell, user avatar

Login (`#/login`) and Register (`#/register`) render without chrome.

---

## Dashboard (`#/`)

The home dashboard shows:

- **Stat cards**: total models, open threats (by severity), completed reviews
- **Open threat severity breakdown**: stacked bar across all active models
- **Assigned to you**: threats and models currently assigned to your account
- **Activity feed**: recent actions across the selected project

---

## Home — Model List (`#/home`)

Lists all threat models in the current project, most recent first.

Each **model card** shows: title, framework badge (STRIDE/MAESTRO), total threats, severity bar (critical/high/medium/low), status dot, and assignee avatars.

**Actions on the card:**
- Click to open Results
- **Compare** button — diff this model against another (see Model Diff)

**Status workflow:** `pending → in_progress → completed → in_review → approved → archived`. (A model's `archived` status is separate from archiving a *project*: an archived project, set under Project Settings → Archive, is read-only until an owner restores it there, and shows an `archived` chip in the project switcher.)

---

## New Model Wizard (`#/models/new`)

A step-by-step wizard for creating a threat model.

**Steps:**

1. **Title & Framework** — name your model; STRIDE, MAESTRO, or auto-detect
2. **Description** — paste or type your system description (or use a structured template), up to 50,000 characters
3. **Diagram** — upload up to 5 architecture diagrams at once (PNG/JPG or `.mmd`/`.txt` Mermaid), each with an editable name and a kind chip; a rejected file never drops ones already accepted (optional)
4. **Code Source** — select a linked Git repository from the Sources page (optional)
5. **Dependencies** — optionally upload `package.json` (+ lockfile) for dependency capability analysis
6. **Assumptions** — list known assumptions about the system
7. **Iterations** — set the iteration count (1–15) for this run, and the **severity scoring**: DREAD only (default), CVSS only, or both. The LLM only proposes CVSS base metrics; scores are computed server-side
8. **AI Components** — flag whether the system has AI/ML components (runs MAESTRO alongside STRIDE)
9. **Review & Run** — confirm everything and start the pipeline; progress shown via live SSE events

**Drafts and navigation.** Each step is in the URL (`#/models/new?step=3`), so the browser's Back and Forward move between steps. What you type and choose is kept for the tab (in `sessionStorage`) and restored after a refresh, or when you leave the wizard and come back; a note says so, with **Discard draft** to start over. Files can't be kept: after a reload the Diagram, Dependencies and Review steps name the ones you had attached, to attach again. Closing or reloading the tab with unsaved input asks first. The draft is forgotten once the run starts, and kept if the server refuses it. **Create & Run** is a separate button from **Next**, and focus moves to the step heading on every step change, so pressing Enter through the steps never starts a run by itself.

### Pre-flight gap check

The wizard checks your input for gaps before you spend a run on it. Nothing here stops a run unless you turn on strict mode.

- **Description step, 80+ characters**: an instant in-browser keyword check for missing authentication, trust boundaries, data flows and external systems ("Description looks complete" when none are missing).
- **200+ characters**: the wizard sends the description, the assumptions and the text of any Mermaid diagrams to `POST /api/analyze/` 600 ms after you stop typing. The server runs the same deterministic checks, then asks the default provider (its fast model, when one is configured) for a deeper pass; if the provider fails, returns malformed output or takes more than 30 s, you get the deterministic gaps only, with a note when it was the time limit. Results appear as **Description coverage (AI)** on the Description step (collapsed) and **Assumptions coverage (AI)** on the Assumptions step, and update as you edit either.
- **Consistency** on the Assumptions step lists contradictions between your inputs, quoting both sides: bcrypt in one place and MD5 in another, TLS vs an `http://` URL, "no authentication" vs JWT, internet-facing vs internal-only, a data store named in one input but not another, or a diagram node the description never mentions. The AI pass can add others it finds.
- **Review & Run** repeats the panels under **Pre-flight analysis** when they found anything. **Block run on error-severity gaps** (off by default) disables the Run button while any error-severity gap or contradiction remains.

---

## Results (`#/models/:id`)

Shows the full threat model context and threat list after a run completes.

**Sections:**

- **Summary**: title, framework, provider/model used, run date, iteration count, duration
- **Run Summary**: per-step model (fast vs. main) and token usage, with a warning chip if fast routing fell back to the main model mid-run
- **Diagrams**: a single diagram renders directly; two or more show a tab strip (`role="tablist"`, arrow-key navigation). Each image loads lazily on first selection and is cached per tab. Every diagram viewport can be used from the keyboard: Tab to it (a ring shows and a hint appears), then the arrow keys pan (Shift for larger steps), `+` / `=` and `-` zoom, and `0` resets; the mouse still drags to pan and zooms with Ctrl or Cmd plus scroll
- **Dependencies**: a heatmap of packages × capability categories (network, filesystem, process, dynamic code, native addons, …), with expandable evidence and drift/skip reasons, shown when a run included a manifest (Re-run and Re-extract keep it)
- **Context** (assets, flows, trust boundaries): click any item to expand; add, edit or delete items (Re-run uses them as they are, Re-extract keeps them; see [Re-run vs. Re-extract](#re-run-vs-re-extract)); **Re-extract** button re-runs only the extraction steps (reuses the model's stored diagrams)
- **Review Context → Diagram tab**: the context drawn as a Mermaid flowchart (assets as boxes, external entities as rounded nodes, data flows as arrows, trust boundaries as dotted amber links). When the last run had a code source, its HTTP routes appear as a **Code entry points** group (the first 15, then "+N more routes"), reached from an **External callers** node across a dotted boundary and linked to the component that handles outside traffic. Editors and owners get **Edit**: a Mermaid source box with a live preview (cleaned by the same sanitizer as every diagram), **Save**, **Cancel**, and **Start from the generated diagram** once an edit exists. A saved diagram is marked *edited* and **will be used on the next Re-extract**, like an uploaded diagram (it counts toward the 5-diagram / 200 KB limits, and a Re-run that uploads new diagrams replaces it). It is one-way: saving it doesn't change the asset, flow or boundary rows. Exports then show it once, as the context diagram, instead of the generated one. Viewers see the diagram without Edit, and editing is paused while a run is in progress
- **Threats**: filterable table by category, severity, and status; each threat can show ATT&CK/ATLAS technique chips and a CVSS badge alongside its DREAD score
- **Compare**: opens the Model Diff view
- **Version picker** (beside the status chip): **Current**, or one of the model's saved versions, `v4 · run · 2h ago`. Each completed run, context extraction and CLI run saves one (kinds `run`, `extract`, `imported`; `MODEL_VERSION_RETENTION` keeps the last 20 by default)
- **What changed in v4 since v3**: once a model has two versions, a card compares the latest with the one before: threats added (`+`), removed (`−`) and changed (`~`), and the assets, flows and trust boundaries added, removed, renamed or changed. Each count opens the diff filtered to it

### Viewing an earlier version

Picking a version in the picker opens it read-only (`#/models/<id>?version=3`, so a reload or a shared link shows the same version). The page shows that version's threats with the status they had when it was saved, its assets, flows, trust boundaries, gap notes, code analysis and token usage. A banner says which version you're viewing, with **Back to current**, **Compare with current** and **Download JSON** (the snapshot as a file).

An earlier version can't be reviewed or edited: Re-run, rename, Edit Context, Review Threats, the status buttons, assignees and comments apply to the current version only, so they're hidden there for every role. Diagrams, dependencies and MAESTRO coverage aren't part of a snapshot and aren't shown.

### Re-run vs. Re-extract

- **Re-run** generates the threats again from the model's **current context**: the assets, flows and trust boundaries as they are now, your edits included; it doesn't extract them again. It also reuses the last run's dependency analysis, since the manifest itself isn't stored. Only the previous threats are replaced. (A model with no context yet, e.g. one whose first run failed early, is extracted as usual.) When nothing the summary depends on has changed (description, assumptions, diagrams, code, provider, model, temperature, prompts), the system summary and code analysis are reused from the latest version instead of being generated again; the progress log marks them **↺ reused from vN**.
- **"Re-extract the context first?"** If the description, assumptions, diagrams (including a saved context-diagram edit) or the code source's commit changed since the context was extracted, Re-run asks first: **Edit Context → Re-extract** opens the context page, **Re-run anyway** runs on the stored context, and the run's log repeats the warning.
- **Re-extract** regenerates the context: it runs only the extraction steps, then keeps the assets, flows and trust boundaries you added or edited and replaces the rest of the context and **all threats**. The new extraction doesn't add a second copy of a row you kept: an asset you renamed stays once under your name, and new flows to it use that name. Threats are not regenerated, so the model has none until you Re-run. If the provider is unavailable or the extraction fails before it finishes, nothing is deleted. The dependency analysis is kept.

So to change the context the threats are based on, edit it (or Re-extract it), then Re-run. The CLI equivalent is `--seeded-assets` / `--seeded-flows` (JSON `AssetsList` / `FlowsList`, see the [CLI Reference](cli-reference.md)).

Each Re-run and Re-extract saves a new version, so the previous one stays viewable from the version picker. To compare before and after, use the **What changed** card or **Compare** → **An earlier version of this model**.

---

## Review (`#/models/:id/review`)

The human-in-the-loop approval interface.

**Per-threat card:**
- DREAD micro-chart (5 bars, colour-coded: critical/high/medium/low)
- DREAD score badge (e.g. `7.5 HIGH`) and, when scored, a CVSS v3.1 badge with inline vector editing
- ATT&CK/ATLAS technique chips (embedding-sourced matches shown as "suggested"), linking out to attack.mitre.org / atlas.mitre.org
- Category chip (Spoofing, Tampering, etc.), a violet MAESTRO chip (e.g. "LLM Security") on threats from a MAESTRO run, and, for dependency-engine threats, a "Dependency" chip with `pkg@ver · file:line`
- Target and likelihood
- Full description and mitigations
- **Approve** / **Reject** buttons
- Inline DREAD/CVSS score editing (no page reload)
- Assignee picker
- Comment thread (threaded, inline)

**Bulk actions:**
- Select multiple threats → approve or reject all selected
- Filter bar: category, status, severity

---

## Attack Tree (`#/models/:id/attack-tree`)

Visual attack tree generated by `--enrich` (requires Anthropic provider). Each node in the tree is a step in the attack path. Hover to see DREAD scores and Gherkin test cases.

---

## Model Diff (`#/models/:head_id/diff`)

Compares threats using embedding similarity, in one of two modes:

- **An earlier version of this model** (the default when the model has saved versions): pick **From** and **To**, either a version or **Current** (the live model, with your edits and review decisions; refused while a run is in progress). Below the threat diff, a **Context changes** panel lists the assets, data flows and trust boundaries added, removed, renamed or changed. Links: `?base_version=3&head_version=4` (or `head_version=current`), plus `&filter=added|removed|changed|unchanged` to open with a filter
- **Another model**: pick a completed model to compare against (`?base_id=<id>` preselects one). The list holds the 50 most recent models

Each threat is:

- **Added**: in head but not base (above threshold)
- **Removed**: in base but not head
- **Changed** / **Unchanged**: matched; unchanged needs cosine similarity ≥ 0.97 and no significant score or text change

Triggered via the **Compare** button on the Results page or model card, or the **What changed** card's links.

---

## Sources (`#/sources`)

Manage Git repositories for code-grounded threat modeling.

**Add a source:**
1. Click **Add source**
2. Enter Git URL, optional name, optional branch/tag/SHA, optional PAT for private repos
3. Click **Add & clone** — live progress shown: `queued → cloning → indexing → ready`

Once `ready`, a source can be selected in the New Model Wizard.

Sources belong to the active project: the page lists the current project's sources, and switching project reloads it. A model can only use a source from its own project. Put access tokens in the PAT field, not in the Git URL (URLs containing a username or password are rejected). The token is sent to the repository's host as an HTTP header and isn't written into the clone; this needs git 2.31 or later on the server (the Docker image has it).

**PAT storage**: encrypted at rest (Fernet, key derived from `CONFIG_SECRET`). The raw token is never shown after creation.

---

## Settings (`#/settings`)

Runtime configuration editor. Changes take effect immediately without restarting.

**Available settings:**
- Provider (Anthropic / OpenAI / Ollama / Bedrock)
- Model name
- Default iterations
- Fast model for the selected provider (each provider has its own fast-model field; empty disables routing for that provider)
- API keys (write-only; existing value shown as `***`)

If `CONFIG_SECRET` is set, the Settings page requires entering it before saving.

---

## Project Settings (`#/projects/:id/settings`)

Owner-only project configuration:

- Project name and description
- Per-project default provider, model, iterations, and temperature
- Danger zone: delete project

---

## Members (`#/projects/:id/members`)

Owner-only member management:

- View all members with their roles
- Invite a user by username or email (assigns a role: Viewer / Editor / Owner)
- Change an existing member's role
- Remove a member

---

## Admin — User Management (`#/admin/users`)

Instance admin only (`is_admin=true`):

- List all registered users
- Promote or demote admin status
- Deactivate accounts

---

## RBAC visibility summary

| UI element | Viewer | Editor | Owner | Admin |
|------------|--------|--------|-------|-------|
| View models and threats | ✓ | ✓ | ✓ | ✓ |
| Run pipeline | — | ✓ | ✓ | ✓ |
| Approve / reject threats | — | ✓ | ✓ | ✓ |
| Edit DREAD scores | — | ✓ | ✓ | ✓ |
| Add comments | — | ✓ | ✓ | ✓ |
| Invite members | — | — | ✓ | ✓ |
| Project settings | — | — | ✓ | ✓ |
| Delete project | — | — | ✓ | ✓ |
| Admin user list | — | — | — | ✓ |
