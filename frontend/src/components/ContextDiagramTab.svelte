<script>
  import { onDestroy } from 'svelte'
  import { getContextDiagram, saveGeneratedDiagram } from '../lib/api.js'
  import { notify } from '../lib/stores.js'
  import DiagramView from './DiagramView.svelte'

  /** @type {string} */
  export let modelId
  /** @type {boolean} the role may edit (viewers see no Edit or Save) */
  export let canEdit = true
  /** @type {boolean} a run or extraction is in progress: the server refuses a save */
  export let locked = false
  /** @type {number} bumped by the page after a Re-extract, to fetch the new diagram */
  export let refreshKey = 0
  /** @type {(err: Error & { status?: number }) => void} called when a save fails */
  export let onSaveError = () => {}

  // Long enough not to re-render Mermaid on every keystroke.
  const PREVIEW_DELAY_MS = 400

  let loading = true
  let loadError = null
  /** @type {{ source: string, route_count: number, routes_shown: number, edited: { content: string, updated_at: string } | null } | null} */
  let diagram = null
  let editing = false
  let draft = ''
  let preview = ''
  let previewTimer = null
  let saving = false

  $: load(modelId, refreshKey)
  $: shown = diagram?.edited?.content ?? diagram?.source ?? ''
  $: if (locked && editing) editing = false
  $: schedulePreview(draft)

  onDestroy(() => clearTimeout(previewTimer))

  async function load(id) {
    loading = true
    loadError = null
    try {
      diagram = await getContextDiagram(id)
    } catch (e) {
      loadError = e.message
    } finally {
      loading = false
    }
  }

  function schedulePreview(text) {
    if (!editing) return
    clearTimeout(previewTimer)
    previewTimer = setTimeout(() => { preview = text }, PREVIEW_DELAY_MS)
  }

  function startEdit() {
    draft = shown
    preview = shown
    editing = true
  }

  function cancelEdit() {
    clearTimeout(previewTimer)
    editing = false
    draft = ''
    preview = ''
  }

  function useGenerated() {
    draft = diagram?.source ?? ''
  }

  async function save() {
    if (!draft.trim() || saving) return
    saving = true
    try {
      const saved = await saveGeneratedDiagram(modelId, draft)
      diagram = { ...diagram, edited: saved }
      cancelEdit()
      notify('success', 'Diagram saved. It will be used on the next Re-extract.')
    } catch (e) {
      notify('error', `Save failed: ${e.message}`)
      onSaveError(e)
    } finally {
      saving = false
    }
  }
</script>

<section class="space-y-3" aria-label="Context diagram">
  {#if loading}
    <div class="flex justify-center py-12">
      <div class="w-5 h-5 border-2 border-c-accent border-t-transparent rounded-full animate-spin-slow"></div>
    </div>
  {:else if loadError}
    <p class="text-sm text-c-critical">Failed to load the diagram: {loadError}</p>
  {:else}
    <div class="flex items-start justify-between gap-3">
      <div class="space-y-1 min-w-0">
        <div class="flex items-center gap-2">
          <h2 class="text-sm font-semibold text-c-text2">Context diagram</h2>
          {#if diagram?.edited}
            <span class="font-mono text-[11px] px-1.5 py-0.5 rounded-chip border chip-amber">edited</span>
          {:else if diagram?.source}
            <span class="font-mono text-[11px] px-1.5 py-0.5 rounded-chip border chip-gray">generated</span>
          {/if}
        </div>
        {#if diagram?.edited}
          <p class="text-xs text-c-muted">The edited diagram will be used on the next Re-extract, like an uploaded diagram.</p>
        {:else if diagram?.source}
          <p class="text-xs text-c-muted">
            Drawn from the assets, flows and trust boundaries. Dotted links are trust boundaries.
            An edited diagram will be used on the next Re-extract.
          </p>
        {/if}
        {#if diagram?.route_count > diagram?.routes_shown}
          <p class="font-mono text-[11px] text-c-faint">
            {diagram.routes_shown} of {diagram.route_count} code routes shown
          </p>
        {/if}
      </div>
      {#if canEdit && !locked && !editing && shown}
        <button type="button" on:click={startEdit} class="btn-ghost text-xs px-3 py-1.5 flex items-center gap-1.5 flex-shrink-0">
          <svg class="w-3.5 h-3.5" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
            <path d="M12 20h9"/><path d="M16.5 3.5a2.1 2.1 0 013 3L7 19l-4 1 1-4z"/>
          </svg>
          Edit
        </button>
      {/if}
    </div>

    {#if editing}
      <div class="grid gap-3 lg:grid-cols-2">
        <div class="space-y-2">
          <label for="context-diagram-source" class="text-xs text-c-muted">Mermaid source</label>
          <textarea id="context-diagram-source" bind:value={draft} spellcheck="false" rows="22"
            class="w-full bg-c-input border border-c-border-strong rounded-panel px-3 py-2 font-mono text-xs text-c-text2 focus:outline-hidden focus:border-c-accent"></textarea>
          <div class="flex flex-wrap gap-2">
            <button type="button" on:click={save} disabled={saving || !draft.trim()}
              class="btn-primary text-xs px-3 py-1.5 disabled:opacity-50">{saving ? 'Saving…' : 'Save'}</button>
            <button type="button" on:click={cancelEdit} class="btn-ghost text-xs px-3 py-1.5">Cancel</button>
            {#if diagram?.edited && diagram?.source}
              <button type="button" on:click={useGenerated} class="btn-ghost text-xs px-3 py-1.5">Start from the generated diagram</button>
            {/if}
          </div>
        </div>
        <div class="space-y-2">
          <p class="text-xs text-c-muted">Preview</p>
          <DiagramView kind="mermaid" content={preview} name="context-diagram-preview" />
        </div>
      </div>
    {:else if shown}
      <DiagramView kind="mermaid" content={shown} name="context-diagram" />
    {:else}
      <div class="card p-6 text-center">
        <p class="text-sm text-c-muted">No context to draw yet. Re-extract from the description to build one.</p>
      </div>
    {/if}
  {/if}
</section>
