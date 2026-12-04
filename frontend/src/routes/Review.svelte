<svelte:options runes={true} />

<script>
  import { tick, untrack } from 'svelte'
  import { SvelteSet } from 'svelte/reactivity'
  import { getModel, getModelThreats, updateThreat, bulkUpdateThreatStatus, getCommentCounts, followRun } from '../lib/api.js'
  import { threats, currentModel, currentProject, currentUser, notify } from '../lib/stores.js'
  import { canEditProject, dreadBand, plural } from '../lib/utils.js'
  import { watchActiveRun } from '../lib/run_watch.js'
  import ThreatCard from '../components/ThreatCard.svelte'
  import ExportMenu from '../components/ExportMenu.svelte'
  import ActiveRunBanner from '../components/ActiveRunBanner.svelte'
  import CheckMark from '../components/CheckMark.svelte'
  import LiveRegion from '../components/LiveRegion.svelte'
  import { ANNOUNCE_DELAY_MS, resultCountAnnouncement } from '../lib/announce.js'

  /** @type {{ params?: { id: string } }} */
  let { params = {} } = $props()

  let loading = $state(true)
  let filter = $state('all')
  let sortBy = $state('default')
  let sourceFilter = $state('all')
  let selectedCategories = $state([])
  let dreadMin = $state(0)
  let dreadMax = $state(10)
  let cvssMin = $state(0)
  let cvssMax = $state(10)
  let confMin = $state(0)
  let confMax = $state(100)
  let showFilters = $state(false)

  /** @type {SvelteSet<string>} mutations are reactive — no wholesale reassignment */
  const selectedIds = new SvelteSet()
  let bulkBusy = $state(false)
  let commentCounts = $state({})

  // Every ThreatStatus has a tab, so the four counts add up to "all" (BB-130).
  const STATUS_FILTERS = ['all', 'pending', 'approved', 'rejected', 'mitigated']

  const STRIDE_CATEGORIES = [
    'Spoofing', 'Tampering', 'Repudiation',
    'Information Disclosure', 'Denial of Service', 'Elevation of Privilege'
  ]

  const SEVERITY_RANK = { critical: 4, high: 3, medium: 2, low: 1 }

  /** Same bands as the DREAD badges (BB-128: this used `> 6` for high). */
  function dreadSeverityOf(t) {
    const score = dreadScoreOf(t)
    return score == null ? null : dreadBand(score)
  }

  function cvssSeverityOf(t) {
    const score = cvssScoreOf(t)
    if (score == null) return null
    if (score >= 9.0) return 'critical'
    if (score >= 7.0) return 'high'
    if (score >= 4.0) return 'medium'
    if (score > 0) return 'low'
    return null
  }

  function likelihoodSeverityOf(t) {
    const l = String(t.likelihood ?? '').toLowerCase()
    if (l === 'critical') return 'critical'
    if (l === 'high') return 'high'
    if (l === 'medium' || l === 'med') return 'medium'
    if (l === 'low') return 'low'
    return 'unknown'
  }

  /** The band bulk actions and the severity chip key off. Reads the score(s)
   * that actually match the model's scoring_method — using DREAD alone on
   * a cvss-only model would silently skip a CVSS-only threat from "Approve
   * Critical+High" since it has no dread_score. On "both", takes the
   * higher-ranked of the two bands. */
  function severityOf(t) {
    if (scoringMethod === 'cvss') return cvssSeverityOf(t) ?? likelihoodSeverityOf(t)
    if (scoringMethod === 'both') {
      const bands = [dreadSeverityOf(t), cvssSeverityOf(t)].filter(Boolean)
      if (bands.length === 0) return likelihoodSeverityOf(t)
      return bands.reduce((best, b) => (SEVERITY_RANK[b] > SEVERITY_RANK[best] ? b : best))
    }
    return dreadSeverityOf(t) ?? likelihoodSeverityOf(t)
  }

  function dreadScoreOf(t) {
    if (t.dread_score != null) return Number(t.dread_score)
    if (t.dread?.damage != null) {
      const d = t.dread
      const vals = [d.damage, d.reproducibility, d.exploitability, d.affected_users, d.discoverability].filter(v => v != null)
      if (!vals.length) return null
      return vals.reduce((a, b) => a + b, 0) / vals.length
    }
    if (t.dread_damage != null) {
      const vals = [t.dread_damage, t.dread_reproducibility, t.dread_exploitability, t.dread_affected_users, t.dread_discoverability].filter(v => v != null)
      if (!vals.length) return null
      return vals.reduce((a, b) => a + b, 0) / vals.length
    }
    return null
  }

  /** A threat with no DREAD score is never hidden by the range filter. */
  function dreadInRange(t) {
    const s = dreadScoreOf(t)
    return s == null || (s >= dreadMin && s <= dreadMax)
  }

  function cvssScoreOf(t) {
    return t.cvss_score != null ? Number(t.cvss_score) : null
  }

  /** A threat with no CVSS score is never hidden by the range filter. */
  function cvssInRange(t) {
    const s = cvssScoreOf(t)
    return s == null || (s >= cvssMin && s <= cvssMax)
  }

  /** A threat with no confidence value is never hidden by the range filter. */
  function confInRange(t) {
    if (t.confidence == null) return true
    const pct = Math.round(t.confidence * 100)
    return pct >= confMin && pct <= confMax
  }

  const filtered = $derived.by(() => {
    const matched = $threats.filter(t =>
      (filter === 'all' || t.status === filter) &&
      (selectedCategories.length === 0 || selectedCategories.includes(t.stride_category)) &&
      (sourceFilter === 'all' || t.source === sourceFilter) &&
      dreadInRange(t) &&
      cvssInRange(t) &&
      confInRange(t)
    )
    return sortThreats(matched, sortBy)
  })

  function sortThreats(list, by) {
    if (by === 'default') return list
    const copy = [...list]
    if (by === 'dread') {
      copy.sort((a, b) => (dreadScoreOf(b) ?? -1) - (dreadScoreOf(a) ?? -1))
    } else if (by === 'cvss') {
      copy.sort((a, b) => (cvssScoreOf(b) ?? -1) - (cvssScoreOf(a) ?? -1))
    } else if (by === 'confidence') {
      copy.sort((a, b) => (b.confidence ?? -1) - (a.confidence ?? -1))
    } else if (by === 'category') {
      copy.sort((a, b) => (a.stride_category ?? '').localeCompare(b.stride_category ?? ''))
    }
    return copy
  }

  const pendingThreats = $derived($threats.filter(t => t.status === 'pending'))
  // The bulk buttons act on what is on screen (BB-127): a filter that hides a
  // threat keeps every bulk button away from it, and their counts match the list.
  const shownPending = $derived(filtered.filter(t => t.status === 'pending'))
  const criticalHighPending = $derived(shownPending.filter(t => { const s = severityOf(t); return s === 'critical' || s === 'high' }))
  const lowPending = $derived(shownPending.filter(t => severityOf(t) === 'low'))
  const filtersActive = $derived(
    (filter !== 'all' && filter !== 'pending') ||
    selectedCategories.length > 0 ||
    sourceFilter !== 'all' ||
    dreadMin > 0 || dreadMax < 10 ||
    cvssMin > 0 || cvssMax < 10 ||
    confMin > 0 || confMax < 100
  )
  const allLabel = $derived(filtersActive ? 'all shown' : 'all')

  // Selection is scoped to what is on screen by derivation rather than by a
  // cleanup pass, so a bulk action can never reach a threat the filter hides.
  const visibleSelected = $derived(filtered.filter(t => selectedIds.has(t.id)).map(t => t.id))
  const selectedCount = $derived(visibleSelected.length)
  const allFilteredSelected = $derived(filtered.length > 0 && visibleSelected.length === filtered.length)

  // Announce the result count when the filters change (BB-102), once they
  // settle, so typing in a range box isn't read out per keystroke. Sorting
  // keeps the count, and an approve or reject changes the list, not the
  // filters, so neither is announced; the initial load isn't either.
  const filterKey = $derived(JSON.stringify([
    filter, selectedCategories, sourceFilter, dreadMin, dreadMax, cvssMin, cvssMax, confMin, confMax,
  ]))
  let countMessage = $state('')
  let countSeq = $state(0)
  let announcedKey = null
  let countTimer = null

  $effect(() => {
    const key = filterKey
    const busy = loading
    untrack(() => {
      clearTimeout(countTimer)
      countTimer = null
      // While a model loads its filters are reset, not chosen.
      if (busy) { announcedKey = key; return }
      if (key === announcedKey) return
      countTimer = setTimeout(() => {
        countTimer = null
        announcedKey = key
        countMessage = resultCountAnnouncement(filtered.length, $threats.length)
        countSeq += 1
      }, ANNOUNCE_DELAY_MS)
    })
  })
  $effect(() => () => clearTimeout(countTimer))

  // Loads on mount and again when only the hash's model ID changes (BB-88):
  // svelte-spa-router keeps this instance for #/models/A/review -> B/review.
  let loadedId = null
  $effect(() => {
    const id = params.id
    if (id && id !== loadedId) untrack(() => loadModel(id))
  })

  function resetForModel() {
    filter = 'all'
    sortBy = 'default'
    sourceFilter = 'all'
    selectedCategories = []
    dreadMin = 0
    dreadMax = 10
    cvssMin = 0
    cvssMax = 10
    confMin = 0
    confMax = 100
    selectedIds.clear()
    commentCounts = {}
    threats.set([])
  }

  async function loadModel(id) {
    if (loadedId !== null) resetForModel()
    loadedId = id
    loading = true
    try {
      // scoring_method (which badges to show per threat) lives on the model.
      // $currentModel is usually already set by whoever navigated here
      // (Results.svelte), but a direct/refreshed load of this route wouldn't
      // have it — fetch it ourselves rather than silently falling back to
      // 'dread' (scoringMethod's default when $currentModel is unset).
      // .catch() here, not the outer try/catch: a failed model fetch must
      // not fail the whole threat list load — it only means the fallback
      // 'dread' gating applies instead of the real scoring_method.
      const needsModel = !$currentModel || $currentModel.id !== id
      const [data, rawCounts] = await Promise.all([
        getModelThreats(id),
        getCommentCounts(id).catch(() => []),
        needsModel
          ? getModel(id)
              .then(m => { if (id === params.id) currentModel.set(m) })
              .catch(err => console.warn('Failed to load model for scoring_method gating:', err.message))
          : Promise.resolve(),
      ])
      if (id !== params.id) return // another model was opened while this one loaded
      threats.set(data)
      commentCounts = threatCommentCounts(rawCounts)
    } catch (err) {
      if (id === params.id) notify('error', `Failed to load threats: ${err.message}`)
    } finally {
      if (id === params.id) loading = false
    }
  }

  function threatCommentCounts(rawCounts) {
    const counts = {}
    for (const row of rawCounts) {
      if (row.entity_type === 'threat' && row.entity_id) counts[row.entity_id] = row.count
    }
    return counts
  }

  // A run or extraction started elsewhere (BB-129): pause edits, follow it to
  // its end, then reload — the run replaced the threats this page holds.
  /** @type {{ kind: 'run' | 'extract', started_at: string } | null} */
  let activeRun = $state(null)
  let watcher = null
  let stopFollowing = null

  $effect(() => {
    const id = params.id
    if (!id) return
    untrack(() => {
      watcher = watchActiveRun(id, run => followActiveRun(id, run), { skip: () => activeRun !== null })
    })
    return () => {
      watcher?.stop()
      watcher = null
      stopFollowing?.()
      stopFollowing = null
      activeRun = null
    }
  })

  function followActiveRun(id, run) {
    activeRun = run
    selectedIds.clear()
    stopFollowing = followRun(id, () => {}, () => {}, () => {
      if (id !== params.id) return
      stopFollowing = null
      activeRun = null
      reloadThreats(id)
    })
  }

  async function reloadThreats(id) {
    try {
      const [data, rawCounts, model] = await Promise.all([
        getModelThreats(id),
        getCommentCounts(id).catch(() => []),
        getModel(id).catch(() => null),
      ])
      if (id !== params.id) return
      if (model) currentModel.set(model)
      threats.set(data)
      commentCounts = threatCommentCounts(rawCounts)
    } catch (err) {
      if (id === params.id) notify('error', `Failed to reload threats: ${err.message}`)
    }
  }

  /** A 409 means a run started since the last check: show the banner now. */
  function onMutationError(err, what) {
    notify('error', `${what}: ${err.message}`)
    if (err.status === 409) watcher?.check()
  }

  const scoringMethod = $derived($currentModel?.scoring_method ?? 'dread')
  const showDread = $derived(scoringMethod === 'dread' || scoringMethod === 'both')
  const showCvss = $derived(scoringMethod === 'cvss' || scoringMethod === 'both')

  // A viewer's approve/reject/score edits get a 403, so hide them. The model
  // may sit in another project than the active one; its role is then unknown.
  // While a run is going every edit is refused (409), so the controls go too.
  const canEdit = $derived(
    canEditProject($currentProject, $currentUser, $currentModel?.project_id) && !activeRun,
  )
  // Comments are open to viewers, so they follow the archive flag, not canEdit.
  // A run deletes the threats they would attach to, so they pause as well.
  const archived = $derived(
    !!$currentProject?.is_archived && $currentProject?.id === $currentModel?.project_id,
  )
  const commentsReadonly = $derived(archived || !!activeRun)

  // Dependency threats only exist when the run analysed a manifest, so the
  // option only appears for models that have some.
  const sourceOptions = $derived([
    ['all', 'All'], ['llm', 'LLM'], ['rule_engine', 'Rule Engine'],
    ...($threats.some(t => t.source === 'dependency') ? [['dependency', 'Dependency']] : []),
  ])

  /** @type {HTMLElement | undefined} */
  let listEl = $state()
  /** @type {HTMLElement | undefined} */
  let emptyEl = $state()

  /**
   * The clicked button is gone after a status change (Approve hides on an
   * approved card), so focus would fall to <body> (BB-99).
   * - The card is still listed: focus its status chip, which now reads the
   *   new status.
   * - A status tab filtered it out (Approve on the Pending tab): focus the
   *   first action of the card that took its place, else of the one above
   *   it, else the "No … threats" line. The list closes up under the
   *   pointer, and the keyboard follows it, so a run of triage is a run of
   *   Enter presses, the way archiving in a mail client moves to the next
   *   message.
   */
  async function focusAfterStatusChange(id, index) {
    await tick()
    const cardFor = cardId => [...(listEl?.querySelectorAll('[data-threat-id]') ?? [])]
      .find(el => el.getAttribute('data-threat-id') === cardId)
    if (filtered.some(t => t.id === id)) {
      cardFor(id)?.querySelector('[data-status-chip]')?.focus()
      return
    }
    const next = filtered[index] ?? filtered[index - 1]
    if (!next) {
      emptyEl?.focus()
      return
    }
    const card = cardFor(next.id)
    const target = card?.querySelector('[data-card-actions] button') ?? card?.querySelector('[data-status-chip]')
    target?.focus()
  }

  async function setThreatStatus(threat, status, verb) {
    const index = filtered.findIndex(t => t.id === threat.id)
    threats.update(ts => ts.map(t => t.id === threat.id ? { ...t, status } : t))
    focusAfterStatusChange(threat.id, index)
    try {
      await updateThreat(threat.id, { status })
    } catch (err) {
      threats.update(ts => ts.map(t => t.id === threat.id ? { ...t, status: threat.status } : t))
      onMutationError(err, `Failed to ${verb}`)
    }
  }

  const handleApprove = threat => setThreatStatus(threat, 'approved', 'approve')
  const handleReject = threat => setThreatStatus(threat, 'rejected', 'reject')
  const handleMitigate = threat => setThreatStatus(threat, 'mitigated', 'mark mitigated')

  function handleToggleSelect(threat) {
    if (selectedIds.has(threat.id)) {
      selectedIds.delete(threat.id)
    } else {
      selectedIds.add(threat.id)
    }
  }

  function toggleSelectAll() {
    const selectAll = !allFilteredSelected
    selectedIds.clear()
    if (selectAll) {
      for (const t of filtered) selectedIds.add(t.id)
    }
  }

  async function bulkAction(status) {
    const ids = visibleSelected
    if (ids.length === 0) return
    bulkBusy = true
    const idSet = new Set(ids)
    const originals = $threats.filter(t => idSet.has(t.id)).map(t => ({ id: t.id, status: t.status }))
    threats.update(ts => ts.map(t => idSet.has(t.id) ? { ...t, status } : t))
    try {
      const result = await bulkUpdateThreatStatus(ids, status)
      notify('success', `${plural(result.updated, 'threat')} ${status}`)
      selectedIds.clear()
    } catch (err) {
      threats.update(ts => ts.map(t => {
        const orig = originals.find(o => o.id === t.id)
        return orig ? { ...t, status: orig.status } : t
      }))
      onMutationError(err, `Bulk ${status} failed`)
    } finally {
      bulkBusy = false
    }
  }

  /**
   * Apply a bulk status change to an explicit list of threat IDs.
   * Used by the convenience buttons (approve all, reject low, etc.).
   */
  async function bulkActionFor(threatList, status, label) {
    const ids = threatList.map(t => t.id)
    if (ids.length === 0) return
    // A reject is the one people regret: confirm it with the count.
    if (status === 'rejected' && !confirm(`Reject ${plural(ids.length, 'threat')}?`)) return
    bulkBusy = true
    const idSet = new Set(ids)
    const originals = threatList.map(t => ({ id: t.id, status: t.status }))
    threats.update(ts => ts.map(t => idSet.has(t.id) ? { ...t, status } : t))
    try {
      const result = await bulkUpdateThreatStatus(ids, status)
      notify('success', `${label}: ${plural(result.updated, 'threat')}`)
    } catch (err) {
      threats.update(ts => ts.map(t => {
        const orig = originals.find(o => o.id === t.id)
        return orig ? { ...t, status: orig.status } : t
      }))
      onMutationError(err, `${label} failed`)
    } finally {
      bulkBusy = false
    }
  }

  function toggleCategory(cat) {
    if (selectedCategories.includes(cat)) {
      selectedCategories = selectedCategories.filter(c => c !== cat)
    } else {
      selectedCategories = [...selectedCategories, cat]
    }
  }
</script>

<div class="max-w-[920px] mx-auto space-y-5">
  <!-- Header -->
  <div class="flex items-center justify-between">
    <div>
      <h1 class="text-xl font-semibold text-c-text">Review Threats</h1>
      {#if $currentModel}
        <p class="text-sm text-c-muted mt-0.5">{$currentModel.title}</p>
      {/if}
    </div>
    <div class="flex items-center gap-2">
      <ExportMenu modelId={params.id} />
      <!-- A plain hash href: use:link only rewrites the href it saw at mount, so
           after a hash-only model change the link lost its # (BB-139). -->
      <a href="#/models/{params.id}" class="text-sm text-c-muted hover:text-c-text2">← Results</a>
    </div>
  </div>

  {#if activeRun}
    <ActiveRunBanner kind={activeRun.kind} />
  {/if}

  <!-- Status filters + bulk actions -->
  <div class="flex items-center justify-between gap-4 flex-wrap">
    <div class="flex gap-1" role="group" aria-label="Threat status">
      {#each STATUS_FILTERS as f}
        <button
          type="button"
          aria-pressed={filter === f}
          onclick={() => filter = f}
          class="inline-flex items-center gap-1 px-3 py-1 text-sm rounded-panel capitalize transition-colors
            {filter === f ? 'bg-c-accent text-[#04141A] font-medium' : 'text-c-muted hover:bg-c-well hover:text-c-text2'}">
          {#if filter === f}<CheckMark />{/if}
          {f}
          <span class="font-mono text-[11px] ml-0.5">
            {#if f === 'all'}({$threats.length}){:else if f === 'pending'}({pendingThreats.length}){:else}({$threats.filter(t => t.status === f).length}){/if}
          </span>
        </button>
      {/each}
    </div>
    <div class="flex items-center gap-3 flex-wrap">
      <button type="button" onclick={() => showFilters = !showFilters}
        class="text-xs font-medium text-c-accent hover:text-c-accent/80 transition-colors">
        {showFilters ? 'Hide filters' : 'Filters'}
      </button>
      {#if canEdit && shownPending.length > 0}
        {#if criticalHighPending.length > 0}
          <button type="button" onclick={() => bulkActionFor(criticalHighPending, 'approved', 'Approved Critical/High')} disabled={bulkBusy}
            class="text-xs font-medium text-c-green hover:text-c-green/80 transition-colors disabled:opacity-50">
            Approve Critical+High ({criticalHighPending.length})
          </button>
        {/if}
        {#if lowPending.length > 0}
          <button type="button" onclick={() => bulkActionFor(lowPending, 'rejected', 'Rejected Low')} disabled={bulkBusy}
            class="text-xs font-medium text-c-high hover:text-c-high/80 transition-colors disabled:opacity-50">
            Reject Low ({lowPending.length})
          </button>
        {/if}
        <button type="button" onclick={() => bulkActionFor(shownPending, 'approved', `Approved ${allLabel}`)} disabled={bulkBusy}
          class="text-xs font-medium text-c-green hover:text-c-green/80 transition-colors disabled:opacity-50">
          Approve {allLabel} ({shownPending.length})
        </button>
        <button type="button" onclick={() => bulkActionFor(shownPending, 'rejected', `Rejected ${allLabel}`)} disabled={bulkBusy}
          class="text-xs font-medium text-c-critical hover:text-c-critical/80 transition-colors disabled:opacity-50">
          Reject {allLabel} ({shownPending.length})
        </button>
      {/if}
    </div>
  </div>

  <!-- Advanced filters -->
  {#if showFilters}
    <div class="bg-c-well border border-c-border rounded-panel p-4 space-y-3">
      <div class="flex flex-wrap gap-4">
        <!-- STRIDE category -->
        <div class="space-y-1">
          <p class="font-mono text-[10px] font-semibold text-c-muted uppercase tracking-wide">STRIDE Category</p>
          <div class="flex flex-wrap gap-1" role="group" aria-label="STRIDE category">
            {#each STRIDE_CATEGORIES as cat}
              <button type="button" onclick={() => toggleCategory(cat)}
                aria-pressed={selectedCategories.includes(cat)}
                class="inline-flex items-center gap-1 px-2 py-0.5 text-[11px] font-mono rounded-chip border transition-colors
                  {selectedCategories.includes(cat) ? 'chip-accent' : 'chip-gray'}">
                {#if selectedCategories.includes(cat)}<CheckMark />{/if}
                {cat}
              </button>
            {/each}
          </div>
        </div>

        <!-- Source -->
        <div class="space-y-1">
          <p class="font-mono text-[10px] font-semibold text-c-muted uppercase tracking-wide">Source</p>
          <div class="flex gap-1" role="group" aria-label="Source">
            {#each sourceOptions as [val, label]}
              <button type="button" onclick={() => sourceFilter = val}
                aria-pressed={sourceFilter === val}
                class="inline-flex items-center gap-1 px-2 py-0.5 text-[11px] font-mono rounded-chip border transition-colors
                  {sourceFilter === val ? 'chip-accent' : 'chip-gray'}">
                {#if sourceFilter === val}<CheckMark />{/if}
                {label}
              </button>
            {/each}
          </div>
        </div>

        <!-- Sort -->
        <div class="space-y-1">
          <p class="font-mono text-[10px] font-semibold text-c-muted uppercase tracking-wide">Sort by</p>
          <select bind:value={sortBy} aria-label="Sort by"
            class="text-xs bg-c-input border border-c-border rounded px-2 py-1 text-c-text focus:outline-hidden focus:border-c-accent">
            <option value="default">Default</option>
            {#if showDread}<option value="dread">DREAD score</option>{/if}
            {#if showCvss}<option value="cvss">CVSS score</option>{/if}
            <option value="confidence">Confidence</option>
            <option value="category">Category</option>
          </select>
        </div>
      </div>

      <div class="flex flex-wrap gap-6">
        {#if showDread}
          <!-- DREAD range -->
          <div class="space-y-1">
            <p class="font-mono text-[10px] font-semibold text-c-muted uppercase tracking-wide">DREAD range</p>
            <div class="flex items-center gap-2">
              <input type="number" min="0" max="10" step="0.5" bind:value={dreadMin} aria-label="DREAD minimum"
                class="w-14 bg-c-input border border-c-border rounded px-1.5 py-0.5 text-xs font-mono text-c-text text-right focus:outline-hidden focus:border-c-accent" />
              <span class="text-c-faint text-xs">–</span>
              <input type="number" min="0" max="10" step="0.5" bind:value={dreadMax} aria-label="DREAD maximum"
                class="w-14 bg-c-input border border-c-border rounded px-1.5 py-0.5 text-xs font-mono text-c-text text-right focus:outline-hidden focus:border-c-accent" />
            </div>
          </div>
        {/if}

        <!-- Confidence range -->
        <div class="space-y-1">
          <p class="font-mono text-[10px] font-semibold text-c-muted uppercase tracking-wide">Confidence %</p>
          <div class="flex items-center gap-2">
            <input type="number" min="0" max="100" step="5" bind:value={confMin} aria-label="Confidence minimum (%)"
              class="w-14 bg-c-input border border-c-border rounded px-1.5 py-0.5 text-xs font-mono text-c-text text-right focus:outline-hidden focus:border-c-accent" />
            <span class="text-c-faint text-xs">–</span>
            <input type="number" min="0" max="100" step="5" bind:value={confMax} aria-label="Confidence maximum (%)"
              class="w-14 bg-c-input border border-c-border rounded px-1.5 py-0.5 text-xs font-mono text-c-text text-right focus:outline-hidden focus:border-c-accent" />
          </div>
        </div>

        {#if showCvss}
          <!-- CVSS range -->
          <div class="space-y-1">
            <p class="font-mono text-[10px] font-semibold text-c-muted uppercase tracking-wide">CVSS range</p>
            <div class="flex items-center gap-2">
              <input type="number" min="0" max="10" step="0.1" bind:value={cvssMin} aria-label="CVSS minimum"
                class="w-14 bg-c-input border border-c-border rounded px-1.5 py-0.5 text-xs font-mono text-c-text text-right focus:outline-hidden focus:border-c-accent" />
              <span class="text-c-faint text-xs">–</span>
              <input type="number" min="0" max="10" step="0.1" bind:value={cvssMax} aria-label="CVSS maximum"
                class="w-14 bg-c-input border border-c-border rounded px-1.5 py-0.5 text-xs font-mono text-c-text text-right focus:outline-hidden focus:border-c-accent" />
            </div>
          </div>
        {/if}
      </div>
    </div>
  {/if}

  <!-- Selection bar -->
  {#if canEdit && selectedCount > 0}
    <div class="flex items-center gap-3 bg-c-accent/10 border border-c-accent/30 rounded-panel px-4 py-2">
      <span class="text-xs font-medium text-c-text">{selectedCount} of {filtered.length} selected</span>
      <button type="button" onclick={() => bulkAction('approved')} disabled={bulkBusy}
        class="btn-primary text-xs px-3 py-1 disabled:opacity-50">
        Approve selected ({selectedCount})
      </button>
      <button type="button" onclick={() => bulkAction('rejected')} disabled={bulkBusy}
        class="btn-ghost text-xs px-3 py-1 disabled:opacity-50">
        Reject selected ({selectedCount})
      </button>
      <button type="button" onclick={() => selectedIds.clear()}
        class="ml-auto text-xs text-c-faint hover:text-c-text2 transition-colors">
        Clear selection
      </button>
    </div>
  {/if}

  <!-- Threat list. The H2 is screen-reader-only: the design shows no section title here. -->
  <h2 class="sr-only">Threats</h2>
  {#if loading}
    <div class="flex justify-center py-16">
      <div class="w-6 h-6 border-2 border-c-accent border-t-transparent rounded-full animate-spin-slow"></div>
    </div>
  {:else if filtered.length === 0}
    <div bind:this={emptyEl} tabindex="-1" class="text-center py-12 text-c-faint text-sm">
      No {filter === 'all' ? '' : filter} threats{selectedCategories.length > 0 || sourceFilter !== 'all' ? ' matching filters' : ''}.
    </div>
  {:else}
    <div class="flex items-center justify-between">
      {#if canEdit}
        <label class="flex items-center gap-2 text-xs text-c-muted cursor-pointer">
          <input type="checkbox" checked={allFilteredSelected} onchange={toggleSelectAll}
            class="w-3.5 h-3.5 rounded border-c-border-strong text-c-accent focus:ring-c-accent/30" />
          Select all ({filtered.length})
        </label>
      {/if}
      <span class="ml-auto text-xs text-c-faint font-mono">{plural(filtered.length, 'threat')}</span>
    </div>
    <div bind:this={listEl} class="space-y-4">
      {#each filtered as threat (threat.id)}
        <ThreatCard
          {threat}
          readonly={false}
          {canEdit}
          {commentsReadonly}
          selectable={canEdit}
          selected={selectedIds.has(threat.id)}
          modelId={params.id}
          commentCount={commentCounts[threat.id] || 0}
          {scoringMethod}
          onapprove={handleApprove}
          onreject={handleReject}
          onmitigate={handleMitigate}
          ontoggleSelect={handleToggleSelect}
          ondreadUpdated={updated => threats.update(ts => ts.map(t => t.id === updated.id ? { ...t, ...updated } : t))}
          oncvssUpdated={updated => threats.update(ts => ts.map(t => t.id === updated.id ? { ...t, ...updated } : t))}
          oncommentChange={detail => { commentCounts[threat.id] = (commentCounts[threat.id] || 0) + detail.delta }} />
      {/each}
    </div>
  {/if}
</div>

<!-- Outside the space-y-5 column: its margin would push the page 21px taller. -->
<LiveRegion message={countMessage} seq={countSeq} testId="count-announcer" />
