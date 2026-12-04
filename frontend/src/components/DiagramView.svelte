<script context="module">
  // Registered once per page load, shared across every DiagramView instance —
  // mermaid.registerLayoutLoaders() is a global registration, not per-render.
  let elkRegisterPromise = null

  async function ensureElkRegistered(mermaid) {
    if (!elkRegisterPromise) {
      elkRegisterPromise = import('@mermaid-js/layout-elk').then((mod) => {
        mermaid.registerLayoutLoaders(mod.default)
      })
    }
    return elkRegisterPromise
  }
</script>

<script>
  import { sanitizeMermaidDetailed } from '../lib/mermaid_sanitize.js'
  import { isChunkLoadError } from '../lib/chunk_reload.js'
  import { diagramInitConfig, diagramThemeVariables } from '../lib/diagram_theme.js'

  /** @type {'mermaid'|'png'|'jpeg'} */
  export let kind = 'mermaid'
  /** @type {string} mermaid source text, or base64 data for png/jpeg */
  export let content = ''
  /** @type {string} */
  export let name = 'diagram'
  /** @type {string|null} required for png/jpeg */
  export let mediaType = null

  let container
  let viewport
  let renderError = null
  // Retrying a rejected or blank source renders the same input and fails the same way.
  let retryable = true
  // A failed chunk download is cached by the browser for the page's lifetime, so a
  // re-render fails again with no new request; only a page reload recovers (BB-58).
  let needsReload = false
  let showRawSource = false

  // Pan/zoom state — in-house, no new dependency.
  let scale = 1
  let translateX = 0
  let translateY = 0
  let dragging = false
  let dragStartX = 0
  let dragStartY = 0

  const REJECTED_MESSAGE =
    "This diagram's source was rejected during safety cleaning, so it isn't shown."
  const MIN_SCALE = 0.25
  const MAX_SCALE = 4
  const ZOOM_STEP = 1.1
  const PAN_STEP = 40
  const PAN_STEP_LARGE = 160
  const hintId = `diagram-hint-${Math.random().toString(36).slice(2)}`
  let focused = false

  $: isMermaid = kind === 'mermaid'
  // Keyed on the content itself, not its length — two different sources of
  // the same length (or a regenerated tree of identical length) must not be
  // treated as "already rendered".
  $: renderKey = `${kind}:${name}:${content ?? ''}`

  let lastRenderedKey = null
  // Reset when the render target unmounts (e.g. switching away from the
  // mermaid branch) so the next time it remounts, the same key still triggers
  // a fresh render rather than being treated as already-rendered.
  $: if (!container && lastRenderedKey !== null) {
    lastRenderedKey = null
  }
  // Gated on `container` itself (not just content), since bind:this only
  // resolves after the DOM mounts — a plain content-only reactive statement
  // can fire before the render target exists.
  $: if (container && isMermaid && renderKey !== lastRenderedKey) {
    lastRenderedKey = renderKey
    renderMermaid(content)
  }

  // Guards against two renders racing (e.g. quickly switching the Results
  // diagram <select>): only the latest call is allowed to touch the DOM.
  let renderSeq = 0

  async function renderMermaid(source) {
    const seq = ++renderSeq
    renderError = null
    retryable = true
    needsReload = false
    resetView()
    const { text: cleaned, removedUnsafe } = sanitizeMermaidDetailed(source)
    if (!cleaned) {
      if (seq !== renderSeq || !container) return
      retryable = false
      // sanitizeMermaid returns '' for a blank source and also for one it
      // rejects (never settles, or nothing left after cleaning).
      renderError = source?.trim() ? REJECTED_MESSAGE : 'Mermaid source is empty.'
      container.innerHTML = ''
      return
    }
    const renderId = `diagram-${Math.random().toString(36).slice(2)}`
    try {
      const mermaid = (await import('mermaid')).default
      await ensureElkRegistered(mermaid)
      if (seq !== renderSeq || !container) return
      mermaid.initialize(diagramInitConfig)
      const { svg } = await mermaid.render(renderId, cleaned)
      if (seq !== renderSeq || !container) return
      container.innerHTML = svg
      // Mermaid emits width="100%" plus a max-width style — inside this
      // absolutely-positioned, shrink-to-fit wrapper there's no containing
      // block for that percentage to resolve against, so the SVG falls back
      // to the browser's replaced-element default (300x150) instead of its
      // real size. Set explicit pixel dimensions from the viewBox so the
      // wrapper sizes to the diagram's actual content and fitToView/scale(1)
      // reflect its true dimensions.
      const svgEl = container.querySelector('svg')
      const viewBox = svgEl?.getAttribute('viewBox')?.split(/\s+/).map(Number)
      if (svgEl && viewBox?.length === 4 && viewBox[2] > 0 && viewBox[3] > 0) {
        svgEl.setAttribute('width', String(viewBox[2]))
        svgEl.setAttribute('height', String(viewBox[3]))
        svgEl.style.maxWidth = 'none'
      }
      requestAnimationFrame(fitToView)
    } catch (err) {
      // A failed ELK chunk load must not be cached — the next render attempt
      // re-imports instead of permanently failing. Resetting unconditionally
      // (not just for an ELK-specific error) costs one harmless re-import
      // (browser module cache) on a plain mermaid syntax error instead.
      elkRegisterPromise = null
      if (seq !== renderSeq || !container) return
      container.innerHTML = ''
      if (isChunkLoadError(err)) {
        // Not a verdict on the source, whatever the sanitizer removed (BB-59).
        needsReload = true
        renderError = 'Part of the diagram renderer failed to download. Reload the page to try again.'
      } else if (removedUnsafe) {
        // Stripping a payload can leave source Mermaid can't parse (a label emptied
        // to `A[""]`); that is the rejection, not a syntax error worth showing (BB-39).
        retryable = false
        renderError = REJECTED_MESSAGE
      } else {
        renderError = err?.message || 'Mermaid rendering failed.'
      }
    }
  }

  function resetView() {
    scale = 1
    translateX = 0
    translateY = 0
  }

  function fitToView() {
    if (!viewport) return
    const target = isMermaid ? container?.querySelector('svg') : viewport.querySelector('img')
    if (!target) return
    const vpRect = viewport.getBoundingClientRect()
    const targetRect = target.getBoundingClientRect()
    // getBoundingClientRect reflects the CURRENT scale/translate transform,
    // so divide those out to get the content's natural (unscaled) size.
    const naturalWidth = targetRect.width / scale
    const naturalHeight = targetRect.height / scale
    if (naturalWidth === 0 || naturalHeight === 0) return
    const fitScale = Math.min(vpRect.width / naturalWidth, vpRect.height / naturalHeight, MAX_SCALE)
    scale = Math.max(MIN_SCALE, fitScale)
    translateX = (vpRect.width - naturalWidth * scale) / 2
    translateY = (vpRect.height - naturalHeight * scale) / 2
  }

  function onWheel(event) {
    if (!(event.ctrlKey || event.metaKey)) return // let the page scroll normally
    event.preventDefault()
    const delta = event.deltaY < 0 ? 1.1 : 1 / 1.1
    zoomBy(delta)
  }

  function zoomBy(factor) {
    scale = Math.min(MAX_SCALE, Math.max(MIN_SCALE, scale * factor))
  }

  // Keyboard equivalent of drag-pan and the zoom buttons (WCAG 2.1.1). The handler is
  // on the focused viewport, so it only sees keys while the viewport has focus. Only
  // handled keys are prevented, so Tab and browser shortcuts (Ctrl+0, Ctrl+-) pass.
  function onKeyDown(event) {
    if (event.ctrlKey || event.metaKey || event.altKey) return
    const step = event.shiftKey ? PAN_STEP_LARGE : PAN_STEP
    // Content moves opposite to the arrow, like scrolling: ArrowRight shows what is to the right.
    switch (event.key) {
      case 'ArrowLeft':
        translateX += step
        break
      case 'ArrowRight':
        translateX -= step
        break
      case 'ArrowUp':
        translateY += step
        break
      case 'ArrowDown':
        translateY -= step
        break
      case '+':
      case '=':
        zoomBy(ZOOM_STEP)
        break
      case '-':
        zoomBy(1 / ZOOM_STEP)
        break
      case '0':
        resetView()
        break
      default:
        return
    }
    event.preventDefault()
  }

  function onPointerDown(event) {
    dragging = true
    dragStartX = event.clientX - translateX
    dragStartY = event.clientY - translateY
  }

  function onPointerMove(event) {
    if (!dragging) return
    translateX = event.clientX - dragStartX
    translateY = event.clientY - dragStartY
  }

  function onPointerUp() {
    dragging = false
  }

  function exportSvg() {
    const svg = container?.querySelector('svg')
    if (!svg) return
    // Mermaid's SVG has no background rect — on a light-colored viewer
    // (most of them) the light text from our dark theme becomes unreadable.
    // Paint the same bg the in-app viewport uses so the exported file stands
    // on its own.
    const clone = svg.cloneNode(true)
    clone.style.background = diagramThemeVariables.background
    const blob = new Blob([clone.outerHTML], { type: 'image/svg+xml' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = `${name || 'diagram'}.svg`
    a.click()
    URL.revokeObjectURL(url)
  }
</script>

<div class="space-y-2">
  <div class="flex items-center justify-end gap-2">
    <button type="button" class="btn-ghost text-xs px-2 py-1" aria-label="Zoom out" on:click={() => zoomBy(1 / ZOOM_STEP)}>−</button>
    <button type="button" class="btn-ghost text-xs px-2 py-1" on:click={resetView}>Reset</button>
    <button type="button" class="btn-ghost text-xs px-2 py-1" aria-label="Fit to view" on:click={fitToView}>Fit</button>
    <button type="button" class="btn-ghost text-xs px-2 py-1" aria-label="Zoom in" on:click={() => zoomBy(ZOOM_STEP)}>+</button>
    {#if isMermaid}
      <button type="button" class="btn-ghost text-xs px-2 py-1" on:click={exportSvg} disabled={!!renderError}>
        Export SVG
      </button>
    {/if}
  </div>

  <!-- role="application" because the widget handles its own arrow/+/-/0 keys (screen
       readers pass them through instead of using browse mode); Svelte does not count
       it as interactive, hence the ignores. -->
  <!-- svelte-ignore a11y_no_noninteractive_tabindex, a11y_no_noninteractive_element_interactions -->
  <div
    bind:this={viewport}
    role="application"
    tabindex="0"
    aria-label="{name} diagram"
    aria-describedby={hintId}
    class="relative overflow-hidden rounded-panel border border-c-border bg-c-well h-[480px] cursor-grab
           focus:outline-hidden focus-visible:ring-2 focus-visible:ring-c-accent"
    on:keydown={onKeyDown}
    on:focus={() => (focused = true)}
    on:blur={() => (focused = false)}
    on:wheel={onWheel}
    on:pointerdown={onPointerDown}
    on:pointermove={onPointerMove}
    on:pointerup={onPointerUp}
    on:pointerleave={onPointerUp}
  >
    <div
      class="absolute top-0 left-0 origin-top-left"
      style="transform: translate({translateX}px, {translateY}px) scale({scale});"
    >
      {#if isMermaid}
        <div bind:this={container} class="diagram-svg" class:hidden={renderError !== null}></div>
      {:else}
        <img src={`data:${mediaType};base64,${content}`} alt={name} draggable="false" on:load={fitToView} />
      {/if}
    </div>
    <!-- Always in the DOM for aria-describedby; only drawn while the viewport has focus. -->
    <p
      id={hintId}
      class={focused
        ? 'absolute bottom-2 left-2 right-2 rounded-panel border border-c-border bg-c-panel/90 px-2 py-1 text-xs text-c-text2 pointer-events-none'
        : 'sr-only'}
    >
      Arrow keys pan (Shift for larger steps), + and − zoom, 0 resets. Ctrl or Cmd with scroll also zooms.
    </p>
  </div>

  {#if renderError}
    <div class="rounded-panel border border-c-high/40 bg-c-high/5 px-4 py-4 space-y-3">
      <p class="text-sm font-medium text-c-high">Diagram rendering failed</p>
      <p class="text-xs text-c-muted">{renderError}</p>
      <div class="flex gap-2">
        {#if needsReload}
          <button type="button" class="btn-ghost text-xs px-3 py-1.5" on:click={() => window.location.reload()}>
            Reload page
          </button>
        {:else if retryable}
          <button type="button" class="btn-ghost text-xs px-3 py-1.5" on:click={() => renderMermaid(content)}>
            Retry
          </button>
        {/if}
        <button type="button" class="btn-ghost text-xs px-3 py-1.5" on:click={() => (showRawSource = !showRawSource)}>
          {showRawSource ? 'Hide' : 'Show'} raw source
        </button>
      </div>
      {#if showRawSource}
        <pre class="font-mono text-xs text-c-text2 bg-c-well border border-c-border rounded-panel p-3 overflow-auto max-h-80 whitespace-pre">{content}</pre>
      {/if}
    </div>
  {/if}
</div>

<style>
  /* Mermaid's default flowchart output is square-cornered and flat; these
     soften it to match the rest of the app's rounded, shadowed cards.
     Scoped to .diagram-svg so it never touches markup outside this component. */
  .diagram-svg :global(.node rect) {
    /* rx/ry only apply to rect/ellipse — a polygon node (diamond/hexagon
       decision shapes) has no equivalent SVG attribute for rounding. */
    rx: 6px;
    ry: 6px;
  }
  .diagram-svg :global(.node rect),
  .diagram-svg :global(.node polygon) {
    filter: drop-shadow(0 2px 4px rgba(0, 0, 0, 0.35));
  }
  /* Mermaid's .cluster class covers every subgraph, not specifically trust
     boundaries (it has no separate concept of one) — dashing every subgraph
     border is an acceptable broadening for uploaded architecture diagrams. */
  .diagram-svg :global(.cluster rect) {
    rx: 10px;
    ry: 10px;
    stroke-dasharray: 4 3;
  }
</style>
