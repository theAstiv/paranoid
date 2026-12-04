<script>
  /**
   * PreFlightPanel — shows description or assumptions coverage gaps.
   *
   * Props:
   *   title        string   e.g. "Description coverage" | "Assumptions coverage"
   *   loading      boolean  show spinner while the LLM analysis is in-flight
   *   gaps         Array<{ field: string, severity: 'error'|'warning'|'info', message: string }>
   *   collapsed    boolean  start collapsed (default false)
   *   contradictions Array<{ kind: string, severity: 'error'|'warning'|'info', message: string,
   *                    left: { source: 'description'|'assumptions'|'diagram', excerpt: string },
   *                    right: { source: 'description'|'assumptions'|'diagram', excerpt: string } }>
   *                  claims in two inputs that can't both be true (default [])
   *   llmSkipped   'timeout'|null  the AI check ran out of time; only quick checks are shown
   */
  export let title = 'Coverage check'
  export let loading = false
  export let gaps = []
  export let collapsed = false
  export let contradictions = []
  export let llmSkipped = null

  let open = !collapsed

  $: errors   = gaps.filter(g => g.severity === 'error')
  $: warnings = gaps.filter(g => g.severity === 'warning')
  $: infos    = gaps.filter(g => g.severity === 'info')
  $: hasGaps  = gaps.length > 0
  $: hasContradictions = contradictions.length > 0
  $: hasIssues = hasGaps || hasContradictions
  $: isError   = errors.length > 0 || contradictions.some(c => c.severity === 'error')
  $: isWarning = warnings.length > 0 || hasContradictions
  $: sortedContradictions = [...contradictions].sort(
    (a, b) => (SEVERITY_ORDER[a.severity] ?? 3) - (SEVERITY_ORDER[b.severity] ?? 3)
  )
  $: summary = [
    hasGaps ? `${gaps.length} gap${gaps.length !== 1 ? 's' : ''} detected` : null,
    hasContradictions ? `${contradictions.length} contradiction${contradictions.length !== 1 ? 's' : ''}` : null,
  ].filter(Boolean).join(' · ')

  const SEVERITY_CHIP = {
    error:   'chip-red',
    warning: 'chip-amber',
    info:    'chip-blue',
  }
  const SEVERITY_ORDER = { error: 0, warning: 1, info: 2 }
  const SOURCE_LABEL = {
    description: 'Description',
    assumptions: 'Assumptions',
    diagram:     'Diagram',
  }
</script>

<div class="rounded-panel border text-sm transition-colors
  {isError   ? 'border-c-critical/30 bg-c-critical/5'  :
   isWarning ? 'border-c-high/30 bg-c-high/5'          :
   loading   ? 'border-c-border bg-c-panel'             :
               'border-c-green/30 bg-c-green/5'}">

  <!-- Header row -->
  <button
    type="button"
    on:click={() => open = !open}
    class="w-full flex items-center justify-between px-3 py-2.5 text-left">
    <span class="flex items-center gap-2 font-medium
      {isError   ? 'text-c-critical'  :
       isWarning ? 'text-c-high'      :
       loading   ? 'text-c-muted'     :
                   'text-c-green'}">

      {#if loading}
        <span class="w-3.5 h-3.5 border-2 border-c-muted border-t-transparent rounded-full animate-spin-slow flex-shrink-0"></span>
        Checking {title.toLowerCase()}…
      {:else if !hasIssues}
        <svg class="w-3.5 h-3.5 flex-shrink-0" viewBox="0 0 20 20" fill="currentColor">
          <path fill-rule="evenodd" d="M16.707 5.293a1 1 0 010 1.414l-8 8a1 1 0 01-1.414 0l-4-4a1 1 0 011.414-1.414L8 12.586l7.293-7.293a1 1 0 011.414 0z" clip-rule="evenodd"/>
        </svg>
        {title} looks good
      {:else}
        <svg class="w-3.5 h-3.5 flex-shrink-0" viewBox="0 0 20 20" fill="currentColor">
          <path fill-rule="evenodd" d="M8.257 3.099c.765-1.36 2.722-1.36 3.486 0l5.58 9.92c.75 1.334-.213 2.98-1.742 2.98H4.42c-1.53 0-2.493-1.646-1.743-2.98l5.58-9.92zM11 13a1 1 0 11-2 0 1 1 0 012 0zm-1-8a1 1 0 00-1 1v3a1 1 0 002 0V6a1 1 0 00-1-1z" clip-rule="evenodd"/>
        </svg>
        {title}: {summary}
      {/if}
    </span>

    {#if !loading}
      <svg class="w-3.5 h-3.5 flex-shrink-0 text-c-faint transition-transform {open ? 'rotate-180' : ''}"
           viewBox="0 0 20 20" fill="currentColor">
        <path fill-rule="evenodd" d="M5.293 7.293a1 1 0 011.414 0L10 10.586l3.293-3.293a1 1 0 111.414 1.414l-4 4a1 1 0 01-1.414 0l-4-4a1 1 0 010-1.414z" clip-rule="evenodd"/>
      </svg>
    {/if}
  </button>

  {#if open && !loading && hasGaps}
    <ul class="border-t border-c-border divide-y divide-c-divider px-3 py-1">
      <!-- Keyed by position: the AI check can report two gaps on the same field
           at the same severity, and a duplicate key crashes the whole step. -->
      {#each [...errors, ...warnings, ...infos] as gap, i (i)}
        <li class="flex items-start gap-2 py-2">
          <span class="mt-0.5 font-mono text-[10px] px-1.5 py-0.5 rounded-chip border flex-shrink-0
            {SEVERITY_CHIP[gap.severity] ?? 'chip-gray'}">
            {gap.severity}
          </span>
          <span class="text-c-muted leading-snug">
            <span class="font-medium text-c-text2">{gap.field.replace(/_/g, ' ')}:</span>
            {gap.message}
          </span>
        </li>
      {/each}
    </ul>
  {/if}

  {#if open && !loading && hasContradictions}
    <section class="border-t border-c-border px-3 py-2.5 space-y-2" aria-label="Contradictions">
      <p class="text-xs font-medium text-c-text2">Your inputs disagree</p>
      <ul class="space-y-2">
        {#each sortedContradictions as c, i (i)}
          <li class="rounded-panel border border-c-border bg-c-panel px-3 py-2">
            <div class="flex items-start gap-2">
              <span class="mt-0.5 font-mono text-[10px] px-1.5 py-0.5 rounded-chip border flex-shrink-0
                {SEVERITY_CHIP[c.severity] ?? 'chip-gray'}">
                {c.severity}
              </span>
              <span class="text-c-muted leading-snug">
                <span class="font-medium text-c-text2">{c.kind.replace(/_/g, ' ')}:</span>
                {c.message}
              </span>
            </div>
            <dl class="mt-2 grid grid-cols-[auto_1fr] gap-x-3 gap-y-1 text-xs">
              {#each [c.left, c.right] as side}
                <dt class="font-mono text-c-faint">{SOURCE_LABEL[side.source] ?? side.source}</dt>
                {#if side.excerpt}
                  <dd class="font-mono text-c-text2 break-words">{side.excerpt}</dd>
                {:else}
                  <dd class="text-c-faint italic">not mentioned</dd>
                {/if}
              {/each}
            </dl>
          </li>
        {/each}
      </ul>
    </section>
  {/if}

  {#if !loading && llmSkipped === 'timeout'}
    <p class="border-t border-c-border px-3 py-2 text-xs text-c-faint">
      The AI check took too long, so only the quick checks are shown.
    </p>
  {/if}
</div>
