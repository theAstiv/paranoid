<svelte:options runes={true} />

<script>
  /**
   * @type {{
   *   steps?: string[],
   *   currentStep?: number,
   *   nextDisabled?: boolean,
   *   submitting?: boolean,
   *   onback?: () => void,
   *   onnext?: () => void,
   *   onsubmit?: () => void,
   *   children?: import('svelte').Snippet,
   * }}
   */
  let {
    steps = [],
    currentStep = 0,
    nextDisabled = false,
    submitting = false,
    onback,
    onnext,
    onsubmit,
    children,
  } = $props()

  const isLast = $derived(currentStep === steps.length - 1)
  const isFirst = $derived(currentStep === 0)

  // After a step change, focus goes to the new step's heading (BB-111, BB-99).
  // Next and Create & Run used to be one button whose label changed under the
  // focus, so a second Enter on "Next" started the run.
  /** @type {HTMLHeadingElement | undefined} */
  let heading = $state()
  let shownStep = -1
  $effect(() => {
    const stepNow = currentStep
    if (shownStep !== -1 && stepNow !== shownStep) heading?.focus()
    shownStep = stepNow
  })
</script>

<div class="card overflow-hidden">
  <!-- Step rail -->
  <div class="border-b border-c-border px-6 py-4 overflow-x-auto">
    <div class="flex items-center gap-2 flex-nowrap min-w-max">
      {#each steps as label, i}
        <div class="flex items-center gap-2 flex-shrink-0" aria-current={i === currentStep ? 'step' : undefined}>
          <div class="flex items-center justify-center w-6 h-6 rounded-panel text-xs font-semibold flex-shrink-0
            {i < currentStep
              ? 'bg-c-accent/20 text-c-accent border border-c-accent/40'
              : i === currentStep
              ? 'bg-c-accent text-[#04141A]'
              : 'bg-c-well text-c-faint border border-c-border'}">
            {#if i < currentStep}
              <svg class="w-3.5 h-3.5" viewBox="0 0 20 20" fill="currentColor"><path fill-rule="evenodd" d="M16.707 5.293a1 1 0 010 1.414l-8 8a1 1 0 01-1.414 0l-4-4a1 1 0 011.414-1.414L8 12.586l7.293-7.293a1 1 0 011.414 0z" clip-rule="evenodd"/></svg>
            {:else}
              {i + 1}
            {/if}
          </div>
          <span class="text-xs font-medium whitespace-nowrap hidden sm:block
            {i === currentStep ? 'text-c-text' : i < currentStep ? 'text-c-accent' : 'text-c-faint'}">
            {label}
          </span>
        </div>
        {#if i < steps.length - 1}
          <div class="h-px w-8 flex-shrink-0 {i < currentStep ? 'bg-c-accent/30' : 'bg-c-border'}"></div>
        {/if}
      {/each}
    </div>
  </div>

  <!-- Step content -->
  <div class="p-6">
    <h2 bind:this={heading} tabindex="-1" class="text-sm font-semibold text-c-text mb-4 focus:outline-hidden">
      <span class="font-mono text-c-faint mr-1.5">{currentStep + 1}/{steps.length}</span>{steps[currentStep] ?? ''}
    </h2>
    {@render children?.()}
  </div>

  <!-- Navigation. Next and Create & Run are different buttons, so the focus
       never sits on a button that turns into the one that starts the run. -->
  <div class="border-t border-c-border px-6 py-4 flex justify-between">
    <button
      type="button"
      onclick={() => onback?.()}
      disabled={isFirst}
      class="px-4 py-2 text-sm font-medium text-c-muted hover:text-c-text hover:bg-c-well rounded-panel disabled:opacity-30 disabled:cursor-not-allowed transition-colors">
      Back
    </button>
    {#if isLast}
      <button
        type="button"
        onclick={() => onsubmit?.()}
        disabled={nextDisabled || submitting}
        class="btn-primary disabled:opacity-50 disabled:cursor-not-allowed disabled:shadow-none">
        {#if submitting}
          <div class="w-3.5 h-3.5 border-2 border-[#04141A] border-t-transparent rounded-full animate-spin-slow"></div>
        {/if}
        Create & Run
      </button>
    {:else}
      <button
        type="button"
        onclick={() => onnext?.()}
        disabled={nextDisabled || submitting}
        class="btn-primary disabled:opacity-50 disabled:cursor-not-allowed disabled:shadow-none">
        Next
      </button>
    {/if}
  </div>
</div>
