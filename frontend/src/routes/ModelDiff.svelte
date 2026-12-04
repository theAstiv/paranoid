<script>
  import { onMount } from 'svelte'
  import { link, querystring } from 'svelte-spa-router'
  import { getModel, listModels, compareModels, listModelVersions, compareVersions } from '../lib/api.js'
  import { notify } from '../lib/stores.js'
  import CheckMark from '../components/CheckMark.svelte'
  import { versionLabel, parseVersionNumber } from '../lib/versions.js'

  /** @type {{ id: string }} */
  export let params = {}

  // Two modes: an earlier version of this model (Phase 2 A5, the common case)
  // or another model (the original cross-model diff). Results' delta card
  // links here with ?base_version=N&head_version=M|current[&filter=added].
  let mode = 'version' // 'version' | 'model'
  let head = null
  let allModels = []
  let modelsLoaded = false
  let modelsLoading = false
  let baseId = ''
  let versions = [] // newest first
  let baseVersion = '' // a version number, as a string for the <select>
  let headVersion = 'current'
  let diffResult = null
  let diffMode = null // the mode diffResult was computed in
  let loading = true
  let diffLoading = false
  let filter = 'all'

  const FILTERS = [
    { key: 'all',       label: 'All' },
    { key: 'added',     label: 'Added' },
    { key: 'removed',   label: 'Removed' },
    { key: 'changed',   label: 'Changed' },
    { key: 'unchanged', label: 'Unchanged' },
  ]

  $: filtered = !diffResult ? [] : (
    filter === 'all'
      ? diffResult.threats
      : diffResult.threats.filter(e => e.status === filter)
  )

  // Only completed models carry a full threat set — filter to avoid confusing
  // partial diffs against in-progress or failed runs.
  // TODO: paginate when listModels supports cursor-based pagination (limit=50 silently
  // truncates). Comparing with this model's own earlier versions needs no list.
  $: availableBases = allModels.filter(m => m.id !== params.id && m.status === 'completed')
  // A function too, so onMount's auto-run doesn't read a value the reactive
  // statement hasn't updated yet.
  const compareReady = (m, base, headV, id) => (m === 'version' ? base !== '' && base !== headV : !!id)
  $: canCompare = compareReady(mode, baseVersion, headVersion, baseId)

  onMount(async () => {
    const query = new URLSearchParams($querystring)
    const wantedBase = parseVersionNumber(query.get('base_version'))
    const wantedHead = query.get('head_version')
    const wantedFilter = query.get('filter')
    if (FILTERS.some(f => f.key === wantedFilter)) filter = wantedFilter
    baseId = query.get('base_id') ?? ''

    try {
      [head, versions] = await Promise.all([
        getModel(params.id),
        listModelVersions(params.id).catch(() => []),
      ])
    } catch (err) {
      notify('error', `Failed to load model: ${err.message}`)
      loading = false
      return
    }

    if (wantedBase !== null) {
      baseVersion = String(wantedBase)
      headVersion = wantedHead === 'current' || wantedHead == null
        ? 'current'
        : String(parseVersionNumber(wantedHead) ?? 'current')
    } else if (versions.length > 1) {
      // The latest run against the one before it.
      baseVersion = String(versions[1].number)
      headVersion = String(versions[0].number)
    } else if (versions.length === 1) {
      baseVersion = String(versions[0].number)
    }
    mode = baseId || (versions.length === 0 && wantedBase === null) ? 'model' : 'version'
    if (mode === 'model') await loadModels()
    loading = false
    if (wantedBase !== null || baseId) runDiff()
  })

  async function loadModels() {
    if (modelsLoaded || modelsLoading) return
    modelsLoading = true
    try {
      allModels = await listModels({ limit: 50 })
      modelsLoaded = true
    } catch (err) {
      notify('error', `Failed to load models: ${err.message}`)
    } finally {
      modelsLoading = false
    }
  }

  function setMode(next) {
    if (next === mode) return
    mode = next
    diffResult = null
    diffMode = null
    if (next === 'model') loadModels()
  }

  async function runDiff() {
    if (!compareReady(mode, baseVersion, headVersion, baseId)) return
    const runMode = mode
    diffLoading = true
    diffResult = null
    try {
      diffResult = runMode === 'version'
        ? await compareVersions(
            params.id,
            Number(baseVersion),
            headVersion === 'current' ? 'current' : Number(headVersion),
          )
        : await compareModels(params.id, baseId)
      diffMode = runMode
    } catch (err) {
      notify('error', `Diff failed: ${err.message}`)
    } finally {
      diffLoading = false
    }
  }

  const CONTEXT_SECTIONS = [
    { key: 'assets', label: 'Assets' },
    { key: 'flows', label: 'Data flows' },
    { key: 'trust_boundaries', label: 'Trust boundaries' },
  ]

  function rowLabel(kind, row) {
    if (!row) return '—'
    if (kind === 'assets') return row.name ?? '—'
    return `${row.source_entity ?? '?'} → ${row.target_entity ?? '?'}`
  }

  /** One context kind's changes as display rows: { symbol, tone, text }. */
  function contextRows(kind, section) {
    if (!section) return []
    return [
      ...(section.added ?? []).map(r => ({ symbol: '+', tone: 'text-c-green', text: rowLabel(kind, r) })),
      ...(section.removed ?? []).map(r => ({ symbol: '−', tone: 'text-c-critical', text: rowLabel(kind, r) })),
      ...(section.renamed ?? []).map(p => ({
        symbol: '→', tone: 'text-c-blue', text: `${rowLabel(kind, p.base)} renamed to ${rowLabel(kind, p.head)}`,
      })),
      ...(section.changed ?? []).map(p => ({ symbol: '~', tone: 'text-c-high', text: `${rowLabel(kind, p.head)} changed` })),
    ]
  }

  function versionName(value) {
    if (value === 'current') return 'current'
    return `v${value}`
  }

  function threatOf(entry) {
    return entry.head ?? entry.base
  }

  function dreadScore(t) {
    if (!t) return null
    if (t.dread_score != null) return Number(t.dread_score).toFixed(1)
    return null
  }

  function severityClass(score) {
    if (score == null) return 'text-c-muted'
    const n = Number(score)
    if (n >= 8) return 'text-c-critical'
    if (n >= 6) return 'text-c-high'
    if (n >= 4) return 'text-c-medium'
    return 'text-c-low'
  }

  const STATUS_CONFIG = {
    added:     { chip: 'chip-green',  symbol: '+', label: 'Added' },
    removed:   { chip: 'chip-red',    symbol: '−', label: 'Removed' },
    changed:   { chip: 'chip-amber',  symbol: '~', label: 'Changed' },
    unchanged: { chip: 'chip-gray',   symbol: '=', label: 'Unchanged' },
  }
</script>

<div class="max-w-[1120px] mx-auto space-y-5">
  <!-- Breadcrumb -->
  <div class="flex items-center gap-2 text-sm text-c-muted">
    <a href={`#/models/${params.id}`} use:link class="hover:text-c-text transition-colors">
      {head?.title ?? params.id}
    </a>
    <span class="text-c-faint">›</span>
    <span class="text-c-text2">Compare</span>
  </div>

  <!-- Header -->
  <div class="bg-c-panel border border-c-border rounded-panel p-5">
    <h1 class="text-lg font-semibold text-c-text mb-1">Compare</h1>
    <p class="text-sm text-c-muted mb-4">
      {#if mode === 'version'}
        Compare two versions of this model: the threats added, removed or changed, and the context changes.
      {:else}
        Compare this model's threats against another model's to see what was added, removed, or changed.
      {/if}
    </p>

    <!-- Mode switch -->
    <div class="inline-flex rounded-panel border border-c-border bg-c-input p-0.5 mb-4" role="group" aria-label="Compare with">
      <button type="button" aria-pressed={mode === 'version'} on:click={() => setMode('version')}
        disabled={loading || versions.length === 0}
        title={versions.length === 0 && !loading ? 'This model has no saved versions yet' : undefined}
        class="inline-flex items-center gap-1 px-3 py-1 rounded text-xs font-medium transition-colors disabled:opacity-40 disabled:cursor-not-allowed
          {mode === 'version' ? 'bg-c-accent/15 text-c-accent' : 'text-c-muted hover:text-c-text'}">
        {#if mode === 'version'}<CheckMark />{/if}
        An earlier version of this model
      </button>
      <button type="button" aria-pressed={mode === 'model'} on:click={() => setMode('model')}
        disabled={loading}
        class="inline-flex items-center gap-1 px-3 py-1 rounded text-xs font-medium transition-colors
          {mode === 'model' ? 'bg-c-accent/15 text-c-accent' : 'text-c-muted hover:text-c-text'}">
        {#if mode === 'model'}<CheckMark />{/if}
        Another model
      </button>
    </div>

    <div class="flex items-end gap-3 flex-wrap">
      {#if loading}
        <div class="flex-1 min-w-[220px] h-9 bg-c-input border border-c-border rounded-panel animate-pulse"></div>
      {:else if mode === 'version'}
        <!-- Version pickers -->
        <div class="flex-1 min-w-[200px]">
          <label class="block text-xs text-c-muted mb-1" for="base-version-select">From</label>
          <select
            id="base-version-select"
            bind:value={baseVersion}
            class="w-full h-9 bg-c-input border border-c-border rounded-panel px-3 text-sm font-mono text-c-text focus:outline-hidden focus:border-c-accent"
          >
            {#each versions as v (v.number)}
              <option value={String(v.number)}>{versionLabel(v)}</option>
            {/each}
          </select>
        </div>
        <div class="flex-1 min-w-[200px]">
          <label class="block text-xs text-c-muted mb-1" for="head-version-select">To</label>
          <select
            id="head-version-select"
            bind:value={headVersion}
            class="w-full h-9 bg-c-input border border-c-border rounded-panel px-3 text-sm font-mono text-c-text focus:outline-hidden focus:border-c-accent"
          >
            <option value="current">Current (with edits and review)</option>
            {#each versions as v (v.number)}
              <option value={String(v.number)}>{versionLabel(v)}</option>
            {/each}
          </select>
        </div>
      {:else}
        <!-- Base model picker -->
        <div class="flex-1 min-w-[220px]">
          <label class="block text-xs text-c-muted mb-1" for="base-select">Compare against</label>
          {#if modelsLoading}
            <div class="h-9 bg-c-input border border-c-border rounded-panel animate-pulse"></div>
          {:else}
            <select
              id="base-select"
              bind:value={baseId}
              class="w-full h-9 bg-c-input border border-c-border rounded-panel px-3 text-sm text-c-text focus:outline-hidden focus:border-c-accent"
            >
              <option value="">— select a base model —</option>
              {#each availableBases as m}
                <option value={m.id}>{m.title} ({m.framework}, {m.status})</option>
              {/each}
            </select>
          {/if}
        </div>
      {/if}
      <button
        class="btn-primary h-9 px-5 text-sm"
        disabled={loading || !canCompare || diffLoading}
        on:click={runDiff}
      >
        {#if diffLoading}
          <span class="flex items-center gap-2">
            <span class="w-3.5 h-3.5 border-2 border-current border-t-transparent rounded-full animate-spin-slow"></span>
            Comparing…
          </span>
        {:else}
          Compare
        {/if}
      </button>
    </div>
    {#if !loading && mode === 'version' && baseVersion !== '' && baseVersion === headVersion}
      <p class="text-xs text-c-faint mt-2">Pick two different versions.</p>
    {/if}
  </div>

  <!-- Diff results -->
  {#if diffResult}
    {@const s = diffResult.summary}

    <!-- Summary stats -->
    <div class="grid grid-cols-2 sm:grid-cols-4 gap-3">
      <div class="bg-c-panel border border-c-border rounded-panel p-4 text-center">
        <div class="text-2xl font-semibold font-mono text-c-green">{s.added}</div>
        <div class="text-xs text-c-muted mt-1">Added</div>
      </div>
      <div class="bg-c-panel border border-c-border rounded-panel p-4 text-center">
        <div class="text-2xl font-semibold font-mono text-c-critical">{s.removed}</div>
        <div class="text-xs text-c-muted mt-1">Removed</div>
      </div>
      <div class="bg-c-panel border border-c-border rounded-panel p-4 text-center">
        <div class="text-2xl font-semibold font-mono text-c-high">{s.changed}</div>
        <div class="text-xs text-c-muted mt-1">Changed</div>
      </div>
      <div class="bg-c-panel border border-c-border rounded-panel p-4 text-center">
        <div class="text-2xl font-semibold font-mono text-c-muted">{s.unchanged}</div>
        <div class="text-xs text-c-muted mt-1">Unchanged</div>
      </div>
    </div>

    <!-- Version mode: context changes -->
    {#if diffMode === 'version' && diffResult.context}
      {@const sections = CONTEXT_SECTIONS.map(c => ({ ...c, rows: contextRows(c.key, diffResult.context[c.key]) }))}
      <div class="bg-c-panel border border-c-border rounded-panel p-4" data-testid="context-diff">
        <h2 class="text-xs font-semibold text-c-muted uppercase tracking-wide mb-3">
          Context changes <span class="normal-case font-mono text-c-faint">{versionName(diffResult.base_version)} → {versionName(diffResult.head_version)}</span>
        </h2>
        {#if sections.every(s => s.rows.length === 0)}
          <p class="text-xs text-c-faint">Assets, data flows and trust boundaries are unchanged.</p>
        {:else}
          <div class="grid sm:grid-cols-3 gap-4">
            {#each sections as section (section.key)}
              <div>
                <h3 class="text-[11px] font-semibold text-c-faint uppercase tracking-wide mb-1.5">{section.label}</h3>
                {#if section.rows.length === 0}
                  <p class="text-xs text-c-faint">Unchanged</p>
                {:else}
                  <ul class="space-y-1">
                    {#each section.rows as row}
                      <li class="flex items-start gap-1.5 text-xs">
                        <span class="font-mono font-semibold w-3 flex-shrink-0 {row.tone}">{row.symbol}</span>
                        <span class="text-c-text2 break-words min-w-0">{row.text}</span>
                      </li>
                    {/each}
                  </ul>
                {/if}
              </div>
            {/each}
          </div>
        {/if}
      </div>
    {/if}

    <!-- Filter tabs -->
    <div class="flex gap-1.5 flex-wrap" role="group" aria-label="Filter by change">
      {#each FILTERS as f}
        {@const count = f.key === 'all' ? diffResult.threats.length : s[f.key] ?? 0}
        <button
          type="button"
          aria-pressed={filter === f.key}
          class="inline-flex items-center gap-1 px-3 py-1.5 rounded-pill text-xs font-medium transition-colors
            {filter === f.key
              ? 'bg-c-accent text-c-bg'
              : 'bg-c-panel border border-c-border text-c-muted hover:text-c-text'}"
          on:click={() => filter = f.key}
        >
          {#if filter === f.key}<CheckMark />{/if}
          {f.label}
          <span class="ml-1 font-mono opacity-70">{count}</span>
        </button>
      {/each}
    </div>

    <!-- Threat list -->
    {#if filtered.length === 0}
      <div class="text-center py-12 text-c-muted text-sm">
        No threats match this filter.
      </div>
    {:else}
      <div class="space-y-2">
        {#each filtered as entry}
          {@const t = threatOf(entry)}
          {@const cfg = STATUS_CONFIG[entry.status]}
          {@const score = dreadScore(entry.status === 'removed' ? entry.base : entry.head)}

          <div class="bg-c-panel border border-c-border rounded-panel p-4 flex gap-3">
            <!-- Status symbol -->
            <div class="flex-none w-6 h-6 mt-0.5 flex items-center justify-center rounded font-mono text-sm font-semibold
              {entry.status === 'added'     ? 'bg-c-green/10 text-c-green' :
               entry.status === 'removed'   ? 'bg-c-critical/10 text-c-critical' :
               entry.status === 'changed'   ? 'bg-c-high/10 text-c-high' :
                                              'bg-c-well text-c-faint'}">
              {cfg.symbol}
            </div>

            <div class="flex-1 min-w-0">
              <div class="flex items-start justify-between gap-3 flex-wrap">
                <div class="min-w-0">
                  <span class="font-medium text-c-text text-sm">{t?.name ?? '—'}</span>
                  <span class="ml-2 text-xs text-c-muted">→ {t?.target ?? ''}</span>
                </div>
                <div class="flex items-center gap-2 flex-none">
                  {#if t?.stride_category}
                    <span class="chip-gray text-xs px-2 py-0.5 rounded-chip">{t.stride_category}</span>
                  {/if}
                  {#if score != null}
                    <span class="font-mono text-xs {severityClass(score)}">DREAD {score}</span>
                  {/if}
                  <span class="{cfg.chip} text-xs px-2 py-0.5 rounded-chip">{cfg.label}</span>
                </div>
              </div>

              <!-- Description -->
              <p class="text-xs text-c-text2 mt-2 leading-relaxed line-clamp-2">
                {t?.description ?? ''}
              </p>

              <!-- Changed: show DREAD delta and base description -->
              {#if entry.status === 'changed' && entry.dread_delta != null && Math.abs(entry.dread_delta) >= 0.1}
                <div class="mt-2 flex items-center gap-2 text-xs">
                  <span class="text-c-muted">DREAD:</span>
                  <span class="font-mono {entry.dread_delta > 0 ? 'text-c-critical' : 'text-c-green'}">
                    {entry.dread_delta > 0 ? '+' : ''}{entry.dread_delta.toFixed(1)}
                  </span>
                  {#if entry.base?.description && entry.head?.description && entry.base.description !== entry.head.description}
                    <span class="text-c-faint">· description changed</span>
                  {/if}
                </div>
              {/if}

              <!-- Changed: base description (collapsed) -->
              {#if entry.status === 'changed' && entry.base}
                <details class="mt-2">
                  <summary class="text-xs text-c-muted cursor-pointer hover:text-c-text2 select-none">
                    Prior description
                  </summary>
                  <p class="text-xs text-c-muted mt-1 pl-3 border-l border-c-border leading-relaxed">
                    {entry.base.description}
                  </p>
                </details>
              {/if}
            </div>
          </div>
        {/each}
      </div>
    {/if}
  {/if}
</div>
