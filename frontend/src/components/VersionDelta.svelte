<script>
  // "What changed in v4 since v3": the latest version's threat and context
  // delta against the version before it, with links into the full diff.
  import { link } from 'svelte-spa-router'
  import { contextChangeCounts, versionDiffPath } from '../lib/versions.js'
  import { plural } from '../lib/utils.js'

  export let modelId = ''
  /** @type {number} */
  export let base
  /** @type {number} */
  export let head
  /** @type {{ summary: Record<string, number>, context?: Record<string, any> }} the /diff response */
  export let diff
  /**
   * Review decisions `head`'s run carried from an earlier version (A6); null
   * hides the line.
   * @type {number | null}
   */
  export let carried = null
  /**
   * The version they were carried from. It differs from `base` when an
   * extract sits between them (an extract has no threats to carry); null means `base`.
   * @type {number | null}
   */
  export let carriedFrom = null

  $: s = diff?.summary ?? {}
  $: ctx = contextChangeCounts(diff?.context)
  $: threatChanges = (s.added ?? 0) + (s.removed ?? 0) + (s.changed ?? 0)
  $: contextParts = [
    ['added', ctx.added], ['removed', ctx.removed], ['renamed', ctx.renamed], ['changed', ctx.changed],
  ].filter(([, n]) => n > 0).map(([label, n]) => `${n} ${label}`)

  const STATS = [
    { key: 'added', symbol: '+', label: 'added', tone: 'text-c-green' },
    { key: 'removed', symbol: '−', label: 'removed', tone: 'text-c-critical' },
    { key: 'changed', symbol: '~', label: 'changed', tone: 'text-c-high' },
  ]
</script>

<section class="card p-5" data-testid="version-delta" aria-labelledby="version-delta-title">
  <div class="flex flex-wrap items-baseline justify-between gap-2 mb-3">
    <h2 id="version-delta-title" class="text-xs font-semibold text-c-muted uppercase tracking-wide">
      What changed in <span class="font-mono normal-case">v{head}</span> since <span class="font-mono normal-case">v{base}</span>
    </h2>
    <a href={versionDiffPath(modelId, base, head)} use:link class="text-xs text-c-accent hover:underline">
      Open the diff →
    </a>
  </div>

  {#if threatChanges === 0 && ctx.total === 0}
    <p class="text-sm text-c-muted">No threat or context changes ({plural(s.unchanged ?? 0, 'threat')} unchanged).</p>
  {:else}
    <div class="flex flex-wrap items-center gap-x-5 gap-y-2">
      {#each STATS as stat (stat.key)}
        <a href={versionDiffPath(modelId, base, head, stat.key)} use:link
          data-testid="delta-{stat.key}"
          class="flex items-baseline gap-1.5 rounded px-1 -mx-1 hover:bg-c-panel2">
          <span class="font-mono text-lg font-semibold {stat.tone}">{stat.symbol}{s[stat.key] ?? 0}</span>
          <span class="text-xs text-c-muted">{stat.label}</span>
        </a>
      {/each}
      <span class="text-xs text-c-faint font-mono">{s.unchanged ?? 0} unchanged</span>
    </div>
    <p class="text-xs text-c-muted mt-3" data-testid="delta-context">
      {#if contextParts.length}
        Context: <span class="font-mono text-c-text2">{contextParts.join(' · ')}</span>
        <span class="text-c-faint">(assets, flows and trust boundaries)</span>
      {:else}
        Context unchanged.
      {/if}
    </p>
  {/if}

  {#if carried != null}
    <p class="text-xs text-c-muted mt-2" data-testid="delta-carried">
      Carried {plural(carried, 'review decision')} from <span class="font-mono">v{carriedFrom ?? base}</span>.
    </p>
  {/if}
</section>
