<script>
  // A past version's threats, read-only (D5): no approve/reject, comments or
  // assignees, which apply to the current version only.
  import { dreadColor, plural } from '../lib/utils.js'

  /** @type {Array<Record<string, any>>} the snapshot's threat rows */
  export let threats = []

  const STATUS_CHIPS = { approved: 'chip-green', rejected: 'chip-red', pending: 'chip-gray' }

  function score(t) {
    return t?.dread_score == null ? null : Number(t.dread_score)
  }
</script>

<section class="card p-5" data-testid="snapshot-threats">
  <h2 class="text-xs font-semibold text-c-muted uppercase tracking-wide mb-3">{plural(threats.length, 'Threat')}</h2>
  {#if threats.length === 0}
    <p class="text-xs text-c-faint">This version has no threats.</p>
  {:else}
    <ul class="space-y-1">
      {#each threats as t, i (t.id ?? i)}
        {@const dread = score(t)}
        <li class="border-b border-c-divider last:border-0">
          <details>
            <summary class="flex items-center gap-2 text-sm py-1.5 cursor-pointer select-none">
              <span class="font-mono text-[11px] w-8 flex-shrink-0 text-right {dread == null ? 'text-c-faint' : dreadColor(dread)}">
                {dread == null ? '—' : dread.toFixed(1)}
              </span>
              <span class="text-c-text2 truncate">{t.name}</span>
              <span class="ml-auto flex-shrink-0 font-mono text-[11px] text-c-faint">{t.stride_category ?? t.maestro_category ?? ''}</span>
              <span class="flex-shrink-0 font-mono text-[11px] px-2 py-0.5 rounded-chip capitalize {STATUS_CHIPS[t.status] ?? 'chip-gray'}">{t.status ?? 'pending'}</span>
            </summary>
            <div class="pl-10 pb-3 space-y-2">
              {#if t.target}<p class="text-xs text-c-muted">Target: <span class="text-c-text2">{t.target}</span></p>{/if}
              <p class="text-xs text-c-text2 leading-relaxed whitespace-pre-line">{t.description ?? ''}</p>
              {#if t.mitigations?.length}
                <ul class="space-y-0.5">
                  {#each t.mitigations as m}
                    <li class="text-xs text-c-muted"><span class="text-c-accent">↳</span> {m}</li>
                  {/each}
                </ul>
              {/if}
            </div>
          </details>
        </li>
      {/each}
    </ul>
  {/if}
</section>
