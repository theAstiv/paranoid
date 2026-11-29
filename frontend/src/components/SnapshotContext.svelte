<script>
  // A past version's gap notes and context (assets, flows, trust boundaries),
  // read-only: edits and comments apply to the current version only (D5).
  import ResourceList from './ResourceList.svelte'

  /** @type {{ gap_summaries?: string[], assets?: any[], flows?: any[], trust_boundaries?: any[] }} */
  export let snapshot

  const noop = () => Promise.resolve()

  $: sections = [
    {
      title: 'Assets',
      items: snapshot?.assets ?? [],
      empty: 'No assets in this version.',
      fields: [
        { key: 'name', label: 'Name' },
        { key: 'type', label: 'Type', display: 'badge' },
        { key: 'description', label: 'Description', type: 'textarea' },
      ],
    },
    {
      title: 'Data Flows',
      items: snapshot?.flows ?? [],
      empty: 'No data flows in this version.',
      fields: [
        { key: 'source_entity', label: 'Source', linkKey: 'source_asset_id' },
        { key: 'target_entity', label: 'Target', linkKey: 'target_asset_id' },
        { key: 'flow_description', label: 'Description', type: 'textarea' },
        { key: 'flow_type', label: 'Type', display: 'badge' },
      ],
    },
    {
      title: 'Trust Boundaries',
      items: snapshot?.trust_boundaries ?? [],
      empty: 'No trust boundaries in this version.',
      fields: [
        { key: 'source_entity', label: 'Source', linkKey: 'source_asset_id' },
        { key: 'target_entity', label: 'Target', linkKey: 'target_asset_id' },
        { key: 'purpose', label: 'Purpose', type: 'textarea' },
      ],
    },
  ]
</script>

{#if snapshot?.gap_summaries?.length}
  <div class="card p-5">
    <h2 class="text-xs font-semibold text-c-muted uppercase tracking-wide mb-4">Iteration Gap Analysis</h2>
    {#each snapshot.gap_summaries as gap, i}
      <div class="mt-3 pt-3 border-t border-c-border first:border-0 first:mt-0 first:pt-0">
        <p class="font-mono text-[11px] font-semibold text-c-accent uppercase tracking-wide">Iteration {i + 1}</p>
        <p class="text-sm text-c-text2 mt-1 whitespace-pre-line">{gap}</p>
      </div>
    {/each}
  </div>
{/if}

<div class="grid sm:grid-cols-3 gap-4" data-testid="snapshot-context">
  {#each sections as section (section.title)}
    <div class="card p-4">
      <h3 class="text-[10px] font-semibold text-c-faint uppercase tracking-wide mb-3">
        {section.title} {#if section.items.length > 0}<span class="normal-case font-mono text-c-muted">({section.items.length})</span>{/if}
      </h3>
      <ResourceList
        readonly
        items={section.items}
        fields={section.fields}
        onCreate={noop}
        onUpdate={noop}
        onDelete={noop}
        emptyLabel={section.empty}
      />
    </div>
  {/each}
</div>
