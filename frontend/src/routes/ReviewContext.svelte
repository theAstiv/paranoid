<script>
  import { onDestroy, onMount } from 'svelte'
  import { link } from 'svelte-spa-router'
  import {
    getModelAssets, getModelFlows, getModelTrustBoundaries, getModel,
    createAsset, updateAsset, deleteAsset,
    createFlow, updateFlow, deleteFlow,
    createTrustBoundary, updateTrustBoundary, deleteTrustBoundary,
    subscribeToExtract, followRun,
  } from '../lib/api.js'
  import { notify, currentProject, currentUser } from '../lib/stores.js'
  import { canEditProject } from '../lib/utils.js'
  import { watchActiveRun } from '../lib/run_watch.js'
  import ActiveRunBanner from '../components/ActiveRunBanner.svelte'
  import ContextDiagramTab from '../components/ContextDiagramTab.svelte'

  /** @type {{ id: string }} */
  export let params = {}

  let model = null
  let assets = []
  let flows = []
  let boundaries = []
  let loading = true
  let extracting = false
  let extractLog = []
  let abortExtract = null

  // A run or extraction started elsewhere (BB-129), followed to its end.
  /** @type {{ kind: 'run' | 'extract', started_at: string } | null} */
  let activeRun = null
  let stopFollowing = null
  let watcher = null

  // The server refuses context edits during any run, this page's own extraction too.
  $: locked = extracting || !!activeRun
  $: extractInFlight = extracting || activeRun?.kind === 'extract'
  // Viewers get no diagram Edit/Save (the PUT needs editor).
  $: canEditDiagram = canEditProject($currentProject, $currentUser, model?.project_id)

  /** @type {'context' | 'diagram'} */
  let tab = 'context'
  // Bumped after every reload, so the Diagram tab draws the new context.
  let contextVersion = 0
  const TABS = [
    { id: 'context', label: 'Context' },
    { id: 'diagram', label: 'Diagram' },
  ]
  let tabRefs = []

  function onTabKeydown(event, index) {
    let next = null
    if (event.key === 'ArrowRight') next = (index + 1) % TABS.length
    else if (event.key === 'ArrowLeft') next = (index - 1 + TABS.length) % TABS.length
    else if (event.key === 'Home') next = 0
    else if (event.key === 'End') next = TABS.length - 1
    if (next !== null) {
      event.preventDefault()
      tab = TABS[next].id
      tabRefs[next]?.focus()
    }
  }

  onDestroy(() => {
    abortExtract?.()
    stopFollowing?.()
    watcher?.stop()
  })

  onMount(async () => {
    try {
      const [m, a, f, b] = await Promise.all([
        getModel(params.id),
        getModelAssets(params.id),
        getModelFlows(params.id),
        getModelTrustBoundaries(params.id),
      ])
      model = m; assets = a; flows = f; boundaries = b
    } catch (e) {
      notify('error', `Failed to load context: ${e.message}`)
    } finally {
      loading = false
    }
    watcher = watchActiveRun(params.id, followActiveRun, { skip: () => extracting || activeRun !== null })
  })

  async function reload() {
    const [a, f, b] = await Promise.all([
      getModelAssets(params.id),
      getModelFlows(params.id),
      getModelTrustBoundaries(params.id),
    ])
    assets = a; flows = f; boundaries = b
    contextVersion += 1
  }

  /** Follow a run started elsewhere instead of offering Re-extract; reload when it ends. */
  function followActiveRun(run) {
    activeRun = run
    cancelEdits()
    if (run.kind === 'extract') extractLog = []
    stopFollowing = followRun(
      params.id,
      evt => { if (run.kind === 'extract') extractLog = [...extractLog, evt] },
      () => {},
      async () => {
        stopFollowing = null
        activeRun = null
        try { await reload() } catch (e) { notify('error', `Failed to reload context: ${e.message}`) }
      },
    )
  }

  function cancelEdits() {
    editingAsset = null; editingFlow = null; editingBoundary = null
    addingAsset = false; addingFlow = false; addingBoundary = false
  }

  /** A 409 means a run started since the last check: show the banner now. */
  function fail(what, e) {
    notify('error', `${what}: ${e.message}`)
    if (e.status === 409) watcher?.check()
  }

  function runExtract() {
    extracting = true
    extractLog = []
    // subscribeSSE calls onDone after onError too, so success is tracked here.
    let failed = false
    abortExtract = subscribeToExtract(
      params.id,
      evt => {
        extractLog = [...extractLog, evt]
        if (evt.step === 'complete' && evt.status === 'failed') {
          failed = true
          notify('error', `Extraction failed: ${evt.message}`)
        }
      },
      err => {
        failed = true
        extracting = false
        // 409: a run or another extraction of this model is still going.
        notify('error', err.status === 409 ? `Extraction not started: ${err.message}` : `Extraction failed: ${err.message}`)
      },
      async () => {
        extracting = false
        abortExtract = null
        await reload()
        if (!failed) notify('success', 'Context extracted successfully')
      },
    )
  }

  let editingAsset = null
  let assetDraft = {}

  function startEditAsset(a) { editingAsset = a.id; assetDraft = { name: a.name, description: a.description, type: a.type } }
  async function saveAsset(a) {
    try {
      await updateAsset(params.id, a.id, assetDraft)
      assets = assets.map(x => x.id === a.id ? { ...x, ...assetDraft } : x)
      editingAsset = null
    } catch (e) { fail('Save failed', e) }
  }
  async function removeAsset(id) {
    try { await deleteAsset(params.id, id); assets = assets.filter(a => a.id !== id) }
    catch (e) { fail('Delete failed', e) }
  }

  let addingAsset = false
  let newAsset = { name: '', description: '', type: 'Asset' }
  async function submitNewAsset() {
    if (!newAsset.name.trim()) return
    try {
      const created = await createAsset(params.id, newAsset)
      assets = [...assets, created]
      addingAsset = false
      newAsset = { name: '', description: '', type: 'Asset' }
    } catch (e) { fail('Create failed', e) }
  }

  let editingFlow = null
  let flowDraft = {}
  function startEditFlow(f) { editingFlow = f.id; flowDraft = { source_entity: f.source_entity, target_entity: f.target_entity, flow_description: f.flow_description, flow_type: f.flow_type } }
  async function saveFlow(f) {
    try {
      await updateFlow(params.id, f.id, flowDraft)
      flows = flows.map(x => x.id === f.id ? { ...x, ...flowDraft } : x)
      editingFlow = null
    } catch (e) { fail('Save failed', e) }
  }
  async function removeFlow(id) {
    try { await deleteFlow(params.id, id); flows = flows.filter(f => f.id !== id) }
    catch (e) { fail('Delete failed', e) }
  }

  let addingFlow = false
  let newFlow = { source_entity: '', target_entity: '', flow_description: '', flow_type: 'data' }
  async function submitNewFlow() {
    if (!newFlow.source_entity.trim() || !newFlow.target_entity.trim()) return
    try {
      const created = await createFlow(params.id, newFlow)
      flows = [...flows, created]
      addingFlow = false
      newFlow = { source_entity: '', target_entity: '', flow_description: '', flow_type: 'data' }
    } catch (e) { fail('Create failed', e) }
  }

  let editingBoundary = null
  let boundaryDraft = {}
  function startEditBoundary(b) { editingBoundary = b.id; boundaryDraft = { source_entity: b.source_entity, target_entity: b.target_entity, purpose: b.purpose } }
  async function saveBoundary(b) {
    try {
      await updateTrustBoundary(params.id, b.id, boundaryDraft)
      boundaries = boundaries.map(x => x.id === b.id ? { ...x, ...boundaryDraft } : x)
      editingBoundary = null
    } catch (e) { fail('Save failed', e) }
  }
  async function removeBoundary(id) {
    try { await deleteTrustBoundary(params.id, id); boundaries = boundaries.filter(b => b.id !== id) }
    catch (e) { fail('Delete failed', e) }
  }

  let addingBoundary = false
  let newBoundary = { source_entity: '', target_entity: '', purpose: '' }
  async function submitNewBoundary() {
    if (!newBoundary.source_entity.trim() || !newBoundary.target_entity.trim()) return
    try {
      const created = await createTrustBoundary(params.id, newBoundary)
      boundaries = [...boundaries, created]
      addingBoundary = false
      newBoundary = { source_entity: '', target_entity: '', purpose: '' }
    } catch (e) { fail('Create failed', e) }
  }

  const INPUT_CLASS = 'flex-1 bg-c-input border border-c-border-strong rounded px-2 py-1.5 text-xs text-c-text2 focus:outline-hidden focus:border-c-accent'
  const INPUT_FULL = 'w-full bg-c-input border border-c-border-strong rounded px-2 py-1.5 text-xs text-c-text2 focus:outline-hidden focus:border-c-accent'
  const SELECT_CLASS = 'bg-c-input border border-c-border-strong rounded px-2 py-1.5 text-xs text-c-text2 focus:outline-hidden focus:border-c-accent'
</script>

{#if loading}
  <div class="flex justify-center py-20">
    <div class="w-6 h-6 border-2 border-c-accent border-t-transparent rounded-full animate-spin-slow"></div>
  </div>
{:else}
<div class="max-w-[1120px] mx-auto space-y-8">
  <!-- Header -->
  <div class="flex items-center justify-between">
    <div>
      <div class="flex items-center gap-1.5 text-sm text-c-muted mb-1">
        <a href={`/models/${params.id}`} use:link class="hover:text-c-text2 transition-colors">Results</a>
        <span class="text-c-faint">/</span>
        <span class="text-c-text2">Review Context</span>
      </div>
      <h1 class="text-xl font-semibold text-c-text">{model?.title ?? 'Review Context'}</h1>
      <p class="text-sm text-c-muted mt-0.5">Review and edit extracted assets, flows, and trust boundaries.</p>
    </div>
    <div class="flex gap-2">
      <button type="button" on:click={runExtract} disabled={locked}
        class="flex items-center gap-2 btn-primary text-sm px-4 py-2 disabled:opacity-50">
        {#if extractInFlight}
          <div class="w-3.5 h-3.5 border-2 border-[#04141A] border-t-transparent rounded-full animate-spin-slow"></div>
          Extracting…
        {:else}
          <svg class="w-3.5 h-3.5" viewBox="0 0 20 20" fill="currentColor">
            <path fill-rule="evenodd" d="M4 2a1 1 0 011 1v2.101a7.002 7.002 0 0111.601 2.566 1 1 0 11-1.885.666A5.002 5.002 0 005.999 7H9a1 1 0 010 2H4a1 1 0 01-1-1V3a1 1 0 011-1zm.008 9.057a1 1 0 011.276.61A5.002 5.002 0 0014.001 13H11a1 1 0 110-2h5a1 1 0 011 1v5a1 1 0 11-2 0v-2.101a7.002 7.002 0 01-11.601-2.566 1 1 0 01.61-1.276z" clip-rule="evenodd"/>
          </svg>
          Re-extract from description
        {/if}
      </button>
      <a href={`/models/${params.id}/review`} use:link class="btn-ghost text-sm px-4 py-2">
        Go to Review →
      </a>
    </div>
  </div>

  {#if activeRun}
    <ActiveRunBanner kind={activeRun.kind} />
  {/if}

  <!-- Extract log -->
  {#if extractLog.length > 0}
    <div class="bg-c-well border border-c-border rounded-panel p-3 font-mono text-xs text-c-muted space-y-0.5 max-h-32 overflow-y-auto">
      {#each extractLog as evt}
        <div>[{evt.step}] {evt.message ?? ''}</div>
      {/each}
    </div>
  {/if}

  <div role="tablist" aria-label="Review Context views" class="flex items-center gap-1 border-b border-c-border">
    {#each TABS as t, i (t.id)}
      <button type="button" role="tab"
        bind:this={tabRefs[i]}
        id="context-tab-{t.id}"
        aria-selected={tab === t.id}
        aria-controls="context-panel-{t.id}"
        tabindex={tab === t.id ? 0 : -1}
        on:click={() => (tab = t.id)}
        on:keydown={(e) => onTabKeydown(e, i)}
        class="px-3 py-2 -mb-px text-sm border-b-2 transition-colors
          {tab === t.id ? 'border-c-accent text-c-text' : 'border-transparent text-c-muted hover:text-c-text2'}">
        {t.label}
      </button>
    {/each}
  </div>

  {#if tab === 'diagram'}
  <div role="tabpanel" id="context-panel-diagram" aria-labelledby="context-tab-diagram">
    <ContextDiagramTab
      modelId={params.id}
      canEdit={canEditDiagram}
      {locked}
      refreshKey={contextVersion}
      onSaveError={(e) => { if (e.status === 409) watcher?.check() }}
    />
  </div>
  {:else}
  <div role="tabpanel" id="context-panel-context" aria-labelledby="context-tab-context" class="space-y-8">
  <!-- Assets -->
  <section class="space-y-3">
    <div class="flex items-center justify-between">
      <h2 class="text-sm font-semibold text-c-text2">
        Assets & Entities
        <span class="font-mono text-c-faint font-normal ml-1">({assets.length})</span>
      </h2>
      {#if !locked}
        <button type="button" on:click={() => { addingAsset = true }}
          aria-label="Add asset"
          class="text-xs text-c-accent hover:underline">+ Add asset</button>
      {/if}
    </div>

    {#each assets as a (a.id)}
      <div class="card p-3">
        {#if editingAsset === a.id}
          <div class="space-y-2">
            <div class="flex gap-2">
              <input type="text" bind:value={assetDraft.name} placeholder="Name" aria-label="Asset name" class="{INPUT_CLASS}" />
              <select bind:value={assetDraft.type} aria-label="Asset type" class="{SELECT_CLASS}">
                <option>Asset</option><option>Entity</option>
              </select>
            </div>
            <input type="text" bind:value={assetDraft.description} placeholder="Description" aria-label="Asset description" class="{INPUT_FULL}" />
            <div class="flex gap-2">
              <button type="button" on:click={() => saveAsset(a)} class="btn-primary text-xs px-3 py-1">Save</button>
              <button type="button" on:click={() => editingAsset = null} class="btn-ghost text-xs px-3 py-1">Cancel</button>
            </div>
          </div>
        {:else}
          <div class="flex items-center justify-between gap-3">
            <div class="min-w-0">
              <span class="font-mono text-[11px] px-1.5 py-0.5 rounded-chip border chip-accent mr-2">{a.type}</span>
              <span class="text-sm font-medium text-c-text2">{a.name}</span>
              {#if a.description}
                <p class="text-xs text-c-faint mt-0.5 truncate">{a.description}</p>
              {/if}
            </div>
            {#if !locked}
            <div class="flex gap-1 flex-shrink-0">
              <button type="button" on:click={() => startEditAsset(a)} aria-label="Edit asset {a.name}" class="p-1 text-c-faint hover:text-c-accent rounded transition-colors">
                <svg class="w-3.5 h-3.5" viewBox="0 0 20 20" fill="currentColor"><path d="M13.586 3.586a2 2 0 112.828 2.828l-.793.793-2.828-2.828.793-.793zM11.379 5.793L3 14.172V17h2.828l8.38-8.379-2.83-2.828z"/></svg>
              </button>
              <button type="button" on:click={() => removeAsset(a.id)} aria-label="Delete asset {a.name}" class="p-1 text-c-faint hover:text-c-critical rounded transition-colors">
                <svg class="w-3.5 h-3.5" viewBox="0 0 20 20" fill="currentColor"><path fill-rule="evenodd" d="M9 2a1 1 0 00-.894.553L7.382 4H4a1 1 0 000 2v10a2 2 0 002 2h8a2 2 0 002-2V6a1 1 0 100-2h-3.382l-.724-1.447A1 1 0 0011 2H9zM7 8a1 1 0 012 0v6a1 1 0 11-2 0V8zm5-1a1 1 0 00-1 1v6a1 1 0 102 0V8a1 1 0 00-1-1z" clip-rule="evenodd"/></svg>
              </button>
            </div>
            {/if}
          </div>
        {/if}
      </div>
    {/each}

    {#if addingAsset}
      <div class="bg-c-well border border-dashed border-c-border rounded-panel p-3 space-y-2">
        <div class="flex gap-2">
          <input type="text" bind:value={newAsset.name} placeholder="Name *" aria-label="New asset name" class="{INPUT_CLASS}" />
          <select bind:value={newAsset.type} aria-label="New asset type" class="{SELECT_CLASS}">
            <option>Asset</option><option>Entity</option>
          </select>
        </div>
        <input type="text" bind:value={newAsset.description} placeholder="Description" aria-label="New asset description" class="{INPUT_FULL}" />
        <div class="flex gap-2">
          <button type="button" on:click={submitNewAsset} class="btn-primary text-xs px-3 py-1">Add</button>
          <button type="button" on:click={() => { addingAsset = false; newAsset = { name: '', description: '', type: 'Asset' } }}
            class="btn-ghost text-xs px-3 py-1">Cancel</button>
        </div>
      </div>
    {/if}
  </section>

  <!-- Data Flows -->
  <section class="space-y-3">
    <div class="flex items-center justify-between">
      <h2 class="text-sm font-semibold text-c-text2">
        Data Flows
        <span class="font-mono text-c-faint font-normal ml-1">({flows.length})</span>
      </h2>
      {#if !locked}
        <button type="button" on:click={() => { addingFlow = true }}
          aria-label="Add flow"
          class="text-xs text-c-accent hover:underline">+ Add flow</button>
      {/if}
    </div>

    {#each flows as f (f.id)}
      <div class="card p-3">
        {#if editingFlow === f.id}
          <div class="space-y-2">
            <div class="flex items-center gap-2">
              <input type="text" bind:value={flowDraft.source_entity} placeholder="Source" aria-label="Flow source" class="{INPUT_CLASS}" />
              <span class="text-c-faint">→</span>
              <input type="text" bind:value={flowDraft.target_entity} placeholder="Target" aria-label="Flow target" class="{INPUT_CLASS}" />
            </div>
            <input type="text" bind:value={flowDraft.flow_description} placeholder="Description" aria-label="Flow description" class="{INPUT_FULL}" />
            <div class="flex gap-2">
              <button type="button" on:click={() => saveFlow(f)} class="btn-primary text-xs px-3 py-1">Save</button>
              <button type="button" on:click={() => editingFlow = null} class="btn-ghost text-xs px-3 py-1">Cancel</button>
            </div>
          </div>
        {:else}
          <div class="flex items-center justify-between gap-3">
            <div class="min-w-0">
              <div class="text-sm font-medium">
                <span class="text-c-text2">{f.source_entity}</span>
                <span class="text-c-faint mx-1.5">→</span>
                <span class="text-c-text2">{f.target_entity}</span>
              </div>
              {#if f.flow_description}
                <p class="text-xs text-c-faint mt-0.5 truncate">{f.flow_description}</p>
              {/if}
            </div>
            {#if !locked}
            <div class="flex gap-1 flex-shrink-0">
              <button type="button" on:click={() => startEditFlow(f)} aria-label="Edit flow from {f.source_entity} to {f.target_entity}" class="p-1 text-c-faint hover:text-c-accent rounded transition-colors">
                <svg class="w-3.5 h-3.5" viewBox="0 0 20 20" fill="currentColor"><path d="M13.586 3.586a2 2 0 112.828 2.828l-.793.793-2.828-2.828.793-.793zM11.379 5.793L3 14.172V17h2.828l8.38-8.379-2.83-2.828z"/></svg>
              </button>
              <button type="button" on:click={() => removeFlow(f.id)} aria-label="Delete flow from {f.source_entity} to {f.target_entity}" class="p-1 text-c-faint hover:text-c-critical rounded transition-colors">
                <svg class="w-3.5 h-3.5" viewBox="0 0 20 20" fill="currentColor"><path fill-rule="evenodd" d="M9 2a1 1 0 00-.894.553L7.382 4H4a1 1 0 000 2v10a2 2 0 002 2h8a2 2 0 002-2V6a1 1 0 100-2h-3.382l-.724-1.447A1 1 0 0011 2H9zM7 8a1 1 0 012 0v6a1 1 0 11-2 0V8zm5-1a1 1 0 00-1 1v6a1 1 0 102 0V8a1 1 0 00-1-1z" clip-rule="evenodd"/></svg>
              </button>
            </div>
            {/if}
          </div>
        {/if}
      </div>
    {/each}

    {#if addingFlow}
      <div class="bg-c-well border border-dashed border-c-border rounded-panel p-3 space-y-2">
        <div class="flex items-center gap-2">
          <input type="text" bind:value={newFlow.source_entity} placeholder="Source *" aria-label="New flow source" class="{INPUT_CLASS}" />
          <span class="text-c-faint">→</span>
          <input type="text" bind:value={newFlow.target_entity} placeholder="Target *" aria-label="New flow target" class="{INPUT_CLASS}" />
        </div>
        <input type="text" bind:value={newFlow.flow_description} placeholder="Description" aria-label="New flow description" class="{INPUT_FULL}" />
        <div class="flex gap-2">
          <button type="button" on:click={submitNewFlow} class="btn-primary text-xs px-3 py-1">Add</button>
          <button type="button" on:click={() => { addingFlow = false; newFlow = { source_entity: '', target_entity: '', flow_description: '', flow_type: 'data' } }}
            class="btn-ghost text-xs px-3 py-1">Cancel</button>
        </div>
      </div>
    {/if}
  </section>

  <!-- Trust Boundaries -->
  <section class="space-y-3">
    <div class="flex items-center justify-between">
      <h2 class="text-sm font-semibold text-c-text2">
        Trust Boundaries
        <span class="font-mono text-c-faint font-normal ml-1">({boundaries.length})</span>
      </h2>
      {#if !locked}
        <button type="button" on:click={() => { addingBoundary = true }}
          aria-label="Add boundary"
          class="text-xs text-c-accent hover:underline">+ Add boundary</button>
      {/if}
    </div>

    {#each boundaries as b (b.id)}
      <div class="card p-3">
        {#if editingBoundary === b.id}
          <div class="space-y-2">
            <div class="flex items-center gap-2">
              <input type="text" bind:value={boundaryDraft.source_entity} placeholder="Source" aria-label="Boundary source" class="{INPUT_CLASS}" />
              <span class="text-c-faint">↔</span>
              <input type="text" bind:value={boundaryDraft.target_entity} placeholder="Target" aria-label="Boundary target" class="{INPUT_CLASS}" />
            </div>
            <input type="text" bind:value={boundaryDraft.purpose} placeholder="Purpose" aria-label="Boundary purpose" class="{INPUT_FULL}" />
            <div class="flex gap-2">
              <button type="button" on:click={() => saveBoundary(b)} class="btn-primary text-xs px-3 py-1">Save</button>
              <button type="button" on:click={() => editingBoundary = null} class="btn-ghost text-xs px-3 py-1">Cancel</button>
            </div>
          </div>
        {:else}
          <div class="flex items-center justify-between gap-3">
            <div class="min-w-0">
              <div class="text-sm font-medium">
                <span class="text-c-text2">{b.source_entity}</span>
                <span class="text-c-faint mx-1.5">↔</span>
                <span class="text-c-text2">{b.target_entity}</span>
              </div>
              {#if b.purpose}
                <p class="text-xs text-c-faint mt-0.5 truncate">{b.purpose}</p>
              {/if}
            </div>
            {#if !locked}
            <div class="flex gap-1 flex-shrink-0">
              <button type="button" on:click={() => startEditBoundary(b)} aria-label="Edit trust boundary between {b.source_entity} and {b.target_entity}" class="p-1 text-c-faint hover:text-c-accent rounded transition-colors">
                <svg class="w-3.5 h-3.5" viewBox="0 0 20 20" fill="currentColor"><path d="M13.586 3.586a2 2 0 112.828 2.828l-.793.793-2.828-2.828.793-.793zM11.379 5.793L3 14.172V17h2.828l8.38-8.379-2.83-2.828z"/></svg>
              </button>
              <button type="button" on:click={() => removeBoundary(b.id)} aria-label="Delete trust boundary between {b.source_entity} and {b.target_entity}" class="p-1 text-c-faint hover:text-c-critical rounded transition-colors">
                <svg class="w-3.5 h-3.5" viewBox="0 0 20 20" fill="currentColor"><path fill-rule="evenodd" d="M9 2a1 1 0 00-.894.553L7.382 4H4a1 1 0 000 2v10a2 2 0 002 2h8a2 2 0 002-2V6a1 1 0 100-2h-3.382l-.724-1.447A1 1 0 0011 2H9zM7 8a1 1 0 012 0v6a1 1 0 11-2 0V8zm5-1a1 1 0 00-1 1v6a1 1 0 102 0V8a1 1 0 00-1-1z" clip-rule="evenodd"/></svg>
              </button>
            </div>
            {/if}
          </div>
        {/if}
      </div>
    {/each}

    {#if addingBoundary}
      <div class="bg-c-well border border-dashed border-c-border rounded-panel p-3 space-y-2">
        <div class="flex items-center gap-2">
          <input type="text" bind:value={newBoundary.source_entity} placeholder="Source *" aria-label="New boundary source" class="{INPUT_CLASS}" />
          <span class="text-c-faint">↔</span>
          <input type="text" bind:value={newBoundary.target_entity} placeholder="Target *" aria-label="New boundary target" class="{INPUT_CLASS}" />
        </div>
        <input type="text" bind:value={newBoundary.purpose} placeholder="Purpose" aria-label="New boundary purpose" class="{INPUT_FULL}" />
        <div class="flex gap-2">
          <button type="button" on:click={submitNewBoundary} class="btn-primary text-xs px-3 py-1">Add</button>
          <button type="button" on:click={() => { addingBoundary = false; newBoundary = { source_entity: '', target_entity: '', purpose: '' } }}
            class="btn-ghost text-xs px-3 py-1">Cancel</button>
        </div>
      </div>
    {/if}
  </section>
  </div>
  {/if}
</div>
{/if}
