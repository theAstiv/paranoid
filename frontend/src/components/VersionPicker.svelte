<script>
  // The Results header's version picker: "Current" (the live, reviewable
  // model) or one of its read-only snapshots, "v4 · run · 2h ago".
  import { versionLabel } from '../lib/versions.js'

  /** @type {Array<{ number: number, kind: string, created_at: string }>} newest first */
  export let versions = []
  /** @type {number | null} the version on screen; null = current */
  export let selected = null
  /** @type {(number: number | null) => void} */
  export let onSelect = () => {}
  export let disabled = false

  function onChange(event) {
    const raw = event.currentTarget.value
    onSelect(raw === '' ? null : Number(raw))
  }
</script>

<label class="inline-flex items-center gap-1.5">
  <span class="sr-only">Version</span>
  <svg class="w-3.5 h-3.5 text-c-faint flex-shrink-0" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="10" cy="10" r="7"/><path d="M10 6v4l2.5 2.5"/></svg>
  <select
    data-testid="version-picker"
    value={selected == null ? '' : String(selected)}
    on:change={onChange}
    {disabled}
    class="font-mono text-[11px] h-6 py-0 pl-2 pr-7 bg-c-input border border-c-border rounded-chip text-c-text2 focus:outline-hidden focus:border-c-accent disabled:opacity-50">
    <option value="">Current</option>
    {#each versions as v (v.number)}
      <option value={String(v.number)}>{versionLabel(v)}</option>
    {/each}
  </select>
</label>
