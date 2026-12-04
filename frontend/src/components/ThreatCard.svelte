<svelte:options runes={true} />

<script>
  import { link } from 'svelte-spa-router'
  import DreadBadge from './DreadBadge.svelte'
  import CvssBadge from './CvssBadge.svelte'
  import Comments from './Comments.svelte'
  import { scoreCvss, updateThreat } from '../lib/api.js'
  import { CVSS_METRICS, cvssVectorFromMetrics, cvssScoreLabel, normalizeCvssMetrics } from '../lib/utils.js'

  /**
   * @type {{
   *   threat?: object,
   *   readonly?: boolean,
   *   canEdit?: boolean,
   *   selectable?: boolean,
   *   selected?: boolean,
   *   modelId?: string,
   *   commentCount?: number,
   *   scoringMethod?: 'dread'|'cvss'|'both',
   *   onapprove?: (threat: object) => void,
   *   onreject?: (threat: object) => void,
   *   onmitigate?: (threat: object) => void,
   *   ontoggleSelect?: (threat: object) => void,
   *   ondreadUpdated?: (threat: object) => void,
   *   oncvssUpdated?: (threat: object) => void,
   *   oncommentChange?: (detail: { delta: number }) => void,
   *   commentsReadonly?: boolean,
   * }}
   */
  let {
    threat = {},
    readonly = false,
    // false for a project viewer: hides the controls the server would refuse
    // (approve/reject, score edits) while keeping the review links and comments.
    canEdit = true,
    selectable = false,
    selected = false,
    modelId = '',
    commentCount = 0,
    // 'both' is the default so call sites that don't know a model's
    // scoring_method (e.g. Library.svelte, which lists threats across
    // several models) keep today's behavior: show whichever badge has data.
    scoringMethod = 'both',
    onapprove,
    onreject,
    // Optional: only Review offers "Mark mitigated" (BB-130).
    onmitigate,
    ontoggleSelect,
    ondreadUpdated,
    oncvssUpdated,
    oncommentChange,
    // An archived project: its comments are shown but can't change.
    commentsReadonly = false,
  } = $props()

  // Plan: dread -> DREAD only, cvss -> CVSS only, both -> both. Gates the
  // badge AND its edit button together — on a dread-only model the LLM was
  // never asked for CVSS, so exposing a CVSS edit control there would be a
  // manual-override feature nobody asked for; same reasoning the other way
  // for DREAD on a cvss-only model.
  const showDread = $derived(scoringMethod === 'dread' || scoringMethod === 'both')
  const showCvss = $derived(scoringMethod === 'cvss' || scoringMethod === 'both')

  let showComments = $state(false)

  function handleCommentChange(detail) {
    // Posting the first comment takes commentCount from 0 to 1, which would
    // collapse the block to the "Show comments" chip and hide the new comment.
    // Only an increase opens it, so a deletion doesn't force the list open.
    if (detail.delta > 0) showComments = true
    oncommentChange?.(detail)
  }

  let editingDread = $state(false)
  let savingDread = $state(false)
  let dreadError = $state('')
  let draftDread = $state({})

  let editingCvss = $state(false)
  let savingCvss = $state(false)
  let cvssError = $state('')
  let draftCvss = $state({})
  let cvssPreview = $state(null)
  let cvssPreviewRequestId = 0

  function startEditCvss() {
    const defaults = Object.fromEntries(CVSS_METRICS.map(([, , key, labels]) => [key, Object.keys(labels)[0]]))
    // normalizeCvssMetrics() already resolves the dual-shape precedence
    // (cvss_vector over nested cvss — see its docstring in utils.js).
    draftCvss = { ...defaults, ...(normalizeCvssMetrics(threat) ?? {}) }
    cvssError = ''
    previewCvss()
    editingCvss = true
  }

  async function previewCvss() {
    // A later dropdown change can start a request that resolves before an
    // earlier one — drop any response that isn't for the most recent
    // request, so a slow/out-of-order response never overwrites a newer
    // preview with a stale score.
    const requestId = ++cvssPreviewRequestId
    try {
      const result = await scoreCvss(cvssVectorFromMetrics(draftCvss))
      if (requestId !== cvssPreviewRequestId) return
      cvssPreview = result
      cvssError = ''
    } catch (e) {
      if (requestId !== cvssPreviewRequestId) return
      cvssError = e.message
    }
  }

  async function saveCvss() {
    cvssError = ''
    savingCvss = true
    try {
      const vector = cvssVectorFromMetrics(draftCvss)
      const updated = await updateThreat(threat.id, { cvss_vector: vector })
      oncvssUpdated?.({ ...threat, ...updated })
      editingCvss = false
    } catch (e) {
      cvssError = e.message
    } finally {
      savingCvss = false
    }
  }

  async function clearCvss() {
    cvssError = ''
    savingCvss = true
    try {
      const updated = await updateThreat(threat.id, { cvss_vector: null })
      oncvssUpdated?.({ ...threat, ...updated })
      editingCvss = false
    } catch (e) {
      cvssError = e.message
    } finally {
      savingCvss = false
    }
  }

  const DREAD_DIMS = [
    ['Damage', 'dread_damage'],
    ['Reproducibility', 'dread_reproducibility'],
    ['Exploitability', 'dread_exploitability'],
    ['Affected Users', 'dread_affected_users'],
    ['Discoverability', 'dread_discoverability'],
  ]

  function startEditDread() {
    draftDread = {
      dread_damage: threat.dread_damage ?? '',
      dread_reproducibility: threat.dread_reproducibility ?? '',
      dread_exploitability: threat.dread_exploitability ?? '',
      dread_affected_users: threat.dread_affected_users ?? '',
      dread_discoverability: threat.dread_discoverability ?? '',
    }
    dreadError = ''
    editingDread = true
  }

  async function saveDread() {
    const body = {}
    for (const [, key] of DREAD_DIMS) {
      const v = draftDread[key]
      if (v === '' || v == null) continue
      const n = Number(v)
      if (!Number.isInteger(n) || n < 1 || n > 10) {
        dreadError = 'All scores must be integers between 1 and 10.'
        return
      }
      body[key] = n
    }
    dreadError = ''
    savingDread = true
    try {
      await updateThreat(threat.id, body)
      // Props are read-only under runes: the parent owns the threat list and
      // re-renders this card with the merged record.
      ondreadUpdated?.({ ...threat, ...body })
      editingDread = false
    } catch (e) {
      dreadError = e.message
    } finally {
      savingDread = false
    }
  }

  const STRIDE_CHIPS = {
    Spoofing:                 'chip-violet',
    Tampering:                'chip-red',
    Repudiation:              'chip-orange',
    'Information Disclosure': 'chip-amber',
    'Denial of Service':      'chip-red',
    'Elevation of Privilege': 'chip-violet',
  }

  const IMPACT_CHIPS = {
    low:      'chip-green',
    medium:   'chip-amber',
    high:     'chip-orange',
    critical: 'chip-red',
  }

  const STATUS_CHIPS = {
    pending:   'chip-gray',
    approved:  'chip-green',
    rejected:  'chip-red',
    mitigated: 'chip-blue',
  }

  // A mitigated threat was a real one: it keeps its attack tree and test cases.
  const hasEnrichment = $derived(
    !!threat.id && (threat.status === 'approved' || threat.status === 'mitigated'),
  )

  const category = $derived(threat.stride_category ?? threat.maestro_category ?? '')
  const categoryChip = $derived(threat.stride_category
    ? (STRIDE_CHIPS[threat.stride_category] ?? 'chip-blue')
    : 'chip-accent')
  const mitigations = $derived(typeof threat.mitigations === 'string'
    ? JSON.parse(threat.mitigations)
    : (threat.mitigations ?? []))

  const sourceChip = $derived(
    threat.source === 'dependency' ? 'chip-orange'
    : threat.source === 'rule_engine' ? 'chip-amber'
    : 'chip-blue'
  )
  const sourceLabel = $derived(
    threat.source === 'dependency' ? 'Dependency'
    : threat.source === 'rule_engine' ? 'Rule Engine'
    : 'LLM'
  )
  const dependencyLabel = $derived.by(() => {
    const ref = threat.dependency_ref
    if (!ref) return ''
    let label = `${ref.package}@${ref.version}`
    if (ref.file) label += ` · ${ref.file}${ref.line != null ? ':' + ref.line : ''}`
    return label
  })

  const attackTechniques = $derived.by(() => {
    const raw = threat.attack_techniques
    const list = typeof raw === 'string' ? JSON.parse(raw) : (raw ?? [])
    return Array.isArray(list) ? list : []
  })
  function techniqueUrl(tech) {
    return tech.url || (tech.id?.startsWith('AML.')
      ? `https://atlas.mitre.org/techniques/${tech.id}`
      : `https://attack.mitre.org/techniques/${tech.id}`)
  }
  // "embedding" matches are similarity guesses the golden-set test measures
  // well below the project's accuracy bar (see tests/live/test_attack_mapping_golden.py) —
  // shown distinctly from "table"/"seed" matches, which are deterministic lookups.
  function isSuggested(tech) {
    return tech.method === 'embedding' || tech.method == null
  }
  function techniqueTitle(tech) {
    const base = tech.name ?? tech.id
    return isSuggested(tech)
      ? `${base} — suggested match (similarity guess, unconfirmed)`
      : base
  }

  const confidencePct = $derived(threat.confidence != null ? Math.round(threat.confidence * 100) : null)
  const confidenceColor = $derived(confidencePct == null ? ''
    : confidencePct >= 70 ? 'text-c-green'
    : confidencePct >= 40 ? 'text-c-medium'
    : 'text-c-high')
</script>

<!-- data-threat-id, data-status-chip and data-card-actions are where Review
     puts focus after a status change (BB-99). -->
<div data-threat-id={threat.id} class="card p-5 space-y-3 {selectable && selected ? 'ring-2 ring-c-accent/40' : ''}">
  <!-- Header -->
  <div class="flex items-start justify-between gap-2">
    {#if selectable}
      <label class="flex items-center pt-0.5 cursor-pointer shrink-0">
        <input
          type="checkbox"
          aria-label={`Select threat: ${threat.name}`}
          checked={selected}
          onchange={() => ontoggleSelect?.(threat)}
          class="w-4 h-4 rounded border-c-border-strong text-c-accent focus:ring-c-accent/30" />
      </label>
    {/if}
    <div class="flex-1 min-w-0">
      <div class="flex items-center gap-2 flex-wrap mb-1.5">
        <span class="font-mono text-[11px] px-2 py-0.5 rounded-chip border {categoryChip}">{category}</span>
        {#if threat.stride_category && threat.maestro_category}
          <span class="font-mono text-[11px] px-2 py-0.5 rounded-chip border chip-violet" title="MAESTRO category">{threat.maestro_category}</span>
        {/if}
        {#if threat.status}
          <span data-status-chip tabindex="-1" class="font-mono text-[11px] px-2 py-0.5 rounded-chip border capitalize {STATUS_CHIPS[threat.status] ?? 'chip-gray'}">
            {threat.status}
          </span>
        {/if}
        {#if threat.source}
          <span class="font-mono text-[11px] px-2 py-0.5 rounded-chip border {sourceChip}">{sourceLabel}</span>
        {/if}
        {#if dependencyLabel}
          <span class="font-mono text-[11px] text-c-faint">{dependencyLabel}</span>
        {/if}
        {#each attackTechniques as tech (tech.id)}
          <a href={techniqueUrl(tech)} target="_blank" rel="noopener"
            class="font-mono text-[11px] px-2 py-0.5 rounded-chip border {isSuggested(tech) ? 'chip-gray border-dashed' : 'chip-blue'}"
            title={techniqueTitle(tech)}>{tech.id}{isSuggested(tech) ? ' (suggested)' : ''}</a>
        {/each}
        {#if showDread}<DreadBadge {threat} />{/if}
        {#if showCvss}<CvssBadge {threat} />{/if}
        {#if confidencePct != null}
          <span class="font-mono text-[11px] font-medium {confidenceColor}" title="Confidence: how well-grounded in the system description">{confidencePct}%</span>
        {/if}
        {#if commentCount > 0}
          <button type="button" onclick={e => { e.stopPropagation(); showComments = !showComments }}
            class="inline-flex items-center gap-0.5 font-mono text-[11px] text-c-faint hover:text-c-accent transition-colors"
            title="Comments">
            <svg class="w-3.5 h-3.5" viewBox="0 0 20 20" fill="currentColor"><path fill-rule="evenodd" d="M18 10c0 3.866-3.582 7-8 7a8.841 8.841 0 01-4.083-.98L2 17l1.338-3.123C2.493 12.767 2 11.434 2 10c0-3.866 3.582-7 8-7s8 3.134 8 7zM7 9H5v2h2V9zm8 0h-2v2h2V9zm-4 0H9v2h2V9z" clip-rule="evenodd"/></svg>
            {commentCount}
          </button>
        {/if}
        {#if !readonly && canEdit && threat.id && !editingDread && showDread}
          <button
            type="button"
            onclick={startEditDread}
            title="Edit DREAD scores"
            class="inline-flex items-center gap-0.5 font-mono text-[10px] px-1.5 py-0.5 text-c-faint hover:text-c-accent hover:bg-c-accent/10 rounded transition-colors">
            <svg class="w-3 h-3" viewBox="0 0 20 20" fill="currentColor"><path d="M13.586 3.586a2 2 0 112.828 2.828l-.793.793-2.828-2.828.793-.793zM11.379 5.793L3 14.172V17h2.828l8.38-8.379-2.83-2.828z"/></svg>
            DREAD
          </button>
        {/if}
        {#if !readonly && canEdit && threat.id && !editingCvss && showCvss}
          <button
            type="button"
            onclick={startEditCvss}
            title="Edit CVSS vector"
            class="inline-flex items-center gap-0.5 font-mono text-[10px] px-1.5 py-0.5 text-c-faint hover:text-c-accent hover:bg-c-accent/10 rounded transition-colors">
            <svg class="w-3 h-3" viewBox="0 0 20 20" fill="currentColor"><path d="M13.586 3.586a2 2 0 112.828 2.828l-.793.793-2.828-2.828.793-.793zM11.379 5.793L3 14.172V17h2.828l8.38-8.379-2.83-2.828z"/></svg>
            CVSS
          </button>
        {/if}
      </div>
      <h3 class="font-semibold text-c-text text-sm">{threat.name}</h3>
    </div>
  </div>

  <!-- DREAD edit form -->
  {#if editingDread}
    <div class="bg-c-well border border-c-border rounded-panel p-3 space-y-2">
      <p class="font-mono text-[10px] font-semibold text-c-muted uppercase tracking-wide">Edit DREAD scores <span class="font-normal normal-case text-c-faint">(1–10 each)</span></p>
      <div class="grid grid-cols-2 gap-x-4 gap-y-1.5">
        {#each DREAD_DIMS as [label, key]}
          <label class="flex items-center justify-between gap-2 text-xs">
            <span class="text-c-muted">{label}</span>
            <input
              type="number"
              min="1"
              max="10"
              bind:value={draftDread[key]}
              class="w-14 bg-c-input border border-c-border-strong rounded px-1.5 py-0.5 text-xs font-mono text-c-text text-right focus:outline-hidden focus:border-c-accent" />
          </label>
        {/each}
      </div>
      {#if dreadError}
        <p class="text-xs text-c-critical">{dreadError}</p>
      {/if}
      <div class="flex gap-2 pt-1">
        <button
          type="button"
          onclick={saveDread}
          disabled={savingDread}
          class="btn-primary text-xs px-3 py-1 disabled:opacity-50">
          {savingDread ? 'Saving…' : 'Save'}
        </button>
        <button
          type="button"
          onclick={() => { editingDread = false; dreadError = '' }}
          class="btn-ghost text-xs px-3 py-1">
          Cancel
        </button>
      </div>
    </div>
  {/if}

  <!-- CVSS edit form -->
  {#if editingCvss}
    <div class="bg-c-well border border-c-border rounded-panel p-3 space-y-2">
      <p class="font-mono text-[10px] font-semibold text-c-muted uppercase tracking-wide">Edit CVSS v3.1 vector</p>
      <div class="grid grid-cols-2 gap-x-4 gap-y-1.5">
        {#each CVSS_METRICS as [, label, key, valueLabels]}
          <label class="flex items-center justify-between gap-2 text-xs">
            <span class="text-c-muted">{label}</span>
            <select
              bind:value={draftCvss[key]}
              onchange={previewCvss}
              class="bg-c-input border border-c-border-strong rounded px-1.5 py-0.5 text-xs font-mono text-c-text focus:outline-hidden focus:border-c-accent">
              {#each Object.entries(valueLabels) as [code, codeLabel]}
                <option value={code}>{codeLabel}</option>
              {/each}
            </select>
          </label>
        {/each}
      </div>
      {#if cvssPreview}
        <p class="text-xs text-c-muted">Score preview: <span class="font-mono font-semibold text-c-text">{cvssScoreLabel(cvssPreview.score)}</span> ({cvssPreview.severity})</p>
      {/if}
      {#if cvssError}
        <p class="text-xs text-c-critical">{cvssError}</p>
      {/if}
      <div class="flex gap-2 pt-1">
        <button
          type="button"
          onclick={saveCvss}
          disabled={savingCvss}
          class="btn-primary text-xs px-3 py-1 disabled:opacity-50">
          {savingCvss ? 'Saving…' : 'Save'}
        </button>
        {#if threat.cvss_vector || threat.cvss_score != null}
          <button
            type="button"
            onclick={clearCvss}
            disabled={savingCvss}
            title="Remove the CVSS vector from this threat"
            class="btn-ghost text-xs px-3 py-1 disabled:opacity-50">
            Clear
          </button>
        {/if}
        <button
          type="button"
          onclick={() => { editingCvss = false; cvssError = '' }}
          class="btn-ghost text-xs px-3 py-1">
          Cancel
        </button>
      </div>
    </div>
  {/if}

  <!-- Description -->
  <p class="text-sm text-c-muted leading-relaxed">{threat.description}</p>

  <!-- Target + Impact / Likelihood -->
  <div class="flex flex-wrap gap-2 text-xs">
    {#if threat.target}
      <span class="text-c-faint">Target:
        {#if threat.target_asset_id}
          <span class="font-mono text-[11px] px-1.5 py-0.5 rounded-chip border chip-accent" title="Linked to an asset in this model">{threat.target}</span>
        {:else}
          <span class="font-medium text-c-text2">{threat.target}</span>
        {/if}
      </span>
    {/if}
    {#if threat.impact}
      {@const impactKey = threat.impact?.toLowerCase()}
      <span class="font-mono text-[11px] px-1.5 py-0.5 rounded-chip border capitalize {IMPACT_CHIPS[impactKey] ?? 'chip-gray'}">{threat.impact}</span>
    {/if}
    {#if threat.likelihood}
      <span class="font-mono text-[11px] px-1.5 py-0.5 rounded-chip border chip-gray capitalize">{threat.likelihood}</span>
    {/if}
  </div>

  <!-- Mitigations -->
  {#if mitigations.length > 0}
    <ul class="text-xs text-c-muted space-y-0.5 list-disc list-inside">
      {#each mitigations as m}
        <li>{m}</li>
      {/each}
    </ul>
  {/if}

  <!-- Actions -->
  {#if !readonly && (canEdit || hasEnrichment)}
    <div data-card-actions class="flex items-center gap-2 pt-1 border-t border-c-border">
      {#if canEdit && threat.status !== 'approved'}
        <button
          type="button"
          onclick={() => onapprove?.(threat)}
          aria-label="Approve threat: {threat.name}"
          class="flex items-center gap-1 px-3 py-1.5 text-xs font-medium text-[#04141A] bg-c-green rounded-panel hover:bg-c-green/80 transition-colors">
          <svg class="w-3.5 h-3.5" viewBox="0 0 20 20" fill="currentColor"><path fill-rule="evenodd" d="M16.707 5.293a1 1 0 010 1.414l-8 8a1 1 0 01-1.414 0l-4-4a1 1 0 011.414-1.414L8 12.586l7.293-7.293a1 1 0 011.414 0z" clip-rule="evenodd"/></svg>
          Approve
        </button>
      {/if}
      {#if canEdit && threat.status !== 'rejected'}
        <button
          type="button"
          onclick={() => onreject?.(threat)}
          aria-label="Reject threat: {threat.name}"
          class="flex items-center gap-1 px-3 py-1.5 text-xs font-medium text-c-muted bg-c-well border border-c-border rounded-panel hover:border-c-critical hover:text-c-critical transition-colors">
          <svg class="w-3.5 h-3.5" viewBox="0 0 20 20" fill="currentColor"><path fill-rule="evenodd" d="M4.293 4.293a1 1 0 011.414 0L10 8.586l4.293-4.293a1 1 0 111.414 1.414L11.414 10l4.293 4.293a1 1 0 01-1.414 1.414L10 11.414l-4.293 4.293a1 1 0 01-1.414-1.414L8.586 10 4.293 5.707a1 1 0 010-1.414z" clip-rule="evenodd"/></svg>
          Reject
        </button>
      {/if}
      {#if canEdit && onmitigate && threat.status !== 'mitigated'}
        <button
          type="button"
          onclick={() => onmitigate(threat)}
          aria-label="Mark mitigated: {threat.name}"
          class="flex items-center gap-1 px-3 py-1.5 text-xs font-medium text-c-muted bg-c-well border border-c-border rounded-panel hover:border-c-blue hover:text-c-blue transition-colors">
          <svg class="w-3.5 h-3.5" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M10 2.5l6 2.5v4.5c0 3.6-2.5 6.6-6 8-3.5-1.4-6-4.4-6-8V5l6-2.5z"/><path d="M7.5 10l1.8 1.8 3.2-3.6"/></svg>
          Mark mitigated
        </button>
      {/if}
      {#if hasEnrichment}
        <div class="ml-auto flex items-center gap-3">
          <a href="/threats/{threat.id}/attack-tree" use:link
            class="text-xs text-c-accent hover:underline">
            Attack tree →
          </a>
          <a href="/threats/{threat.id}/test-cases" use:link
            class="text-xs text-c-accent hover:underline">
            Test cases →
          </a>
        </div>
      {/if}
    </div>
  {/if}

  <!-- Inline comments -->
  {#if modelId && (showComments || commentCount === 0)}
    <Comments {modelId} entityType="threat" entityId={threat.id} compact={true}
      readonly={commentsReadonly} oncommentChange={handleCommentChange} />
  {:else if modelId && !showComments}
    <button type="button" onclick={() => showComments = true}
      class="text-xs text-c-faint hover:text-c-accent transition-colors pt-1">
      Show comments ({commentCount})
    </button>
  {/if}
</div>
