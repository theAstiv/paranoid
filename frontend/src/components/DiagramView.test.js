import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { render, screen, fireEvent, waitFor } from '@testing-library/svelte'
import DiagramView from './DiagramView.svelte'

const mermaidRender = vi.fn()
const mermaidInitialize = vi.fn()
const mermaidRegisterLayoutLoaders = vi.fn()
vi.mock('mermaid', () => ({
  default: {
    initialize: (...args) => mermaidInitialize(...args),
    render: (...args) => mermaidRender(...args),
    registerLayoutLoaders: (...args) => mermaidRegisterLayoutLoaders(...args),
  },
}))
vi.mock('@mermaid-js/layout-elk', () => ({ default: ['elk-layout-stub'] }))

beforeEach(() => {
  vi.clearAllMocks()
  mermaidRender.mockResolvedValue({ svg: '<svg><g class="node"><rect/></g></svg>' })
})

describe('DiagramView — mermaid', () => {
  it('registers the ELK layout loader before the first render', async () => {
    // elkRegisterPromise (module scope) caches after the first call, so this
    // must stay the first test in the file to observe the registration call.
    render(DiagramView, {
      props: { kind: 'mermaid', content: 'graph TD; A-->B', name: 'arch' },
    })
    await waitFor(() => expect(mermaidRegisterLayoutLoaders).toHaveBeenCalledWith(['elk-layout-stub']))
    expect(mermaidInitialize).toHaveBeenCalledWith(expect.objectContaining({ layout: 'elk' }))
  })

  it('renders mermaid source into the container', async () => {
    const { container } = render(DiagramView, {
      props: { kind: 'mermaid', content: 'graph TD; A-->B', name: 'arch' },
    })
    await waitFor(() => expect(mermaidRender).toHaveBeenCalled())
    expect(container.querySelector('.diagram-svg svg')).not.toBeNull()
  })

  it('sets explicit width/height from the viewBox instead of the 100% mermaid emits', async () => {
    // Mermaid's real output: width="100%" + a max-width style + a viewBox
    // that carries the diagram's actual size. Inside this absolutely
    // positioned, shrink-to-fit wrapper, width="100%" has no containing
    // block to resolve against and silently falls back to the browser's
    // 300x150 replaced-element default — this pins the fix for that.
    mermaidRender.mockResolvedValue({
      svg: '<svg width="100%" style="max-width: 909px;" viewBox="0 0 909 611"><g class="node"><rect/></g></svg>',
    })
    const { container } = render(DiagramView, {
      props: { kind: 'mermaid', content: 'graph TD; A-->B', name: 'arch' },
    })
    await waitFor(() => expect(container.querySelector('.diagram-svg svg')).not.toBeNull())

    const svg = container.querySelector('.diagram-svg svg')
    expect(svg.getAttribute('width')).toBe('909')
    expect(svg.getAttribute('height')).toBe('611')
    expect(svg.style.maxWidth).toBe('none')
  })

  it('shows a render-failure panel with a raw-source toggle when rendering throws', async () => {
    mermaidRender.mockRejectedValue(new Error('Parse error'))
    render(DiagramView, { props: { kind: 'mermaid', content: 'graph TD; broken!!!', name: 'arch' } })

    await waitFor(() => expect(screen.getByText('Diagram rendering failed')).toBeInTheDocument())
    expect(screen.queryByText('graph TD; broken!!!')).toBeNull()

    await fireEvent.click(screen.getByText('Show raw source'))
    expect(screen.getByText('graph TD; broken!!!')).toBeInTheDocument()
  })

  it('shows an empty-source message without calling mermaid.render', async () => {
    render(DiagramView, { props: { kind: 'mermaid', content: '', name: 'arch' } })
    await waitFor(() => expect(screen.getByText('Mermaid source is empty.')).toBeInTheDocument())
    expect(mermaidRender).not.toHaveBeenCalled()
  })

  // BB-26: a payload that keeps rebuilding what the sanitizer strips never
  // settles, so sanitizeMermaid returns '' — that is a rejection, not an empty source.
  it('says a never-settling source was rejected, not that it is empty', async () => {
    const unsettled = 'graph TD\nA --> B\n' + '<scr'.repeat(12) + '<script>' + 'ipt>'.repeat(12)
    render(DiagramView, { props: { kind: 'mermaid', content: unsettled, name: 'arch' } })
    await waitFor(() => expect(screen.getByText(/rejected during safety cleaning/i)).toBeInTheDocument())
    expect(screen.queryByText('Mermaid source is empty.')).toBeNull()
    expect(mermaidRender).not.toHaveBeenCalled()
  })

  // BB-39: stripping a payload can leave a label Mermaid can't parse. That is the
  // rejection, so say so instead of showing the parse error.
  it('says a stripped payload was rejected when Mermaid then fails to parse it', async () => {
    mermaidRender.mockRejectedValue(new Error('Parse error on line 2: A[""]'))
    render(DiagramView, {
      props: { kind: 'mermaid', content: 'graph TD\nA[<script>x</script>] --> B', name: 'arch' },
    })
    await waitFor(() => expect(screen.getByText(/rejected during safety cleaning/i)).toBeInTheDocument())
    expect(screen.queryByText(/Parse error/)).toBeNull()
    expect(screen.queryByText('Retry')).toBeNull()
  })

  it('still shows the parse error, with Retry, when nothing unsafe was stripped', async () => {
    mermaidRender.mockRejectedValue(new Error('Parse error on line 2'))
    render(DiagramView, { props: { kind: 'mermaid', content: 'graph TD\nA -->', name: 'arch' } })
    await waitFor(() => expect(screen.getByText(/Parse error on line 2/)).toBeInTheDocument())
    expect(screen.getByText('Retry')).toBeInTheDocument()
  })

  // BB-38: retrying a rejected or blank source renders the same input again.
  it('offers no Retry for a rejected or a blank source', async () => {
    const unsettled = 'graph TD\nA --> B\n' + '<scr'.repeat(12) + '<script>' + 'ipt>'.repeat(12)
    const { unmount } = render(DiagramView, { props: { kind: 'mermaid', content: unsettled, name: 'arch' } })
    await waitFor(() => expect(screen.getByText(/rejected during safety cleaning/i)).toBeInTheDocument())
    expect(screen.queryByText('Retry')).toBeNull()
    expect(screen.getByText(/raw source/i)).toBeInTheDocument()
    unmount()

    render(DiagramView, { props: { kind: 'mermaid', content: '', name: 'arch' } })
    await waitFor(() => expect(screen.getByText('Mermaid source is empty.')).toBeInTheDocument())
    expect(screen.queryByText('Retry')).toBeNull()
  })

  it('still calls a whitespace-only source empty', async () => {
    render(DiagramView, { props: { kind: 'mermaid', content: '  \n ', name: 'arch' } })
    await waitFor(() => expect(screen.getByText('Mermaid source is empty.')).toBeInTheDocument())
    expect(mermaidRender).not.toHaveBeenCalled()
  })

  it('re-renders when content changes even if the length stays the same', async () => {
    const { rerender } = render(DiagramView, {
      props: { kind: 'mermaid', content: 'graph TD; A-->B', name: 'arch' },
    })
    await waitFor(() => expect(mermaidRender).toHaveBeenCalledTimes(1))

    mermaidRender.mockResolvedValue({ svg: '<svg><g class="node"><rect/></g>second</svg>' })
    await rerender({ kind: 'mermaid', content: 'graph TD; C-->D', name: 'arch' }) // same length as the first source
    await waitFor(() => expect(mermaidRender).toHaveBeenCalledTimes(2))
  })

  it('drops a stale render that resolves after a newer one started', async () => {
    let resolveFirst
    mermaidRender.mockImplementationOnce(
      () => new Promise((resolve) => { resolveFirst = resolve })
    )
    const { rerender, container } = render(DiagramView, {
      props: { kind: 'mermaid', content: 'graph TD; A-->B', name: 'arch' },
    })
    await waitFor(() => expect(mermaidRender).toHaveBeenCalledTimes(1))

    mermaidRender.mockResolvedValueOnce({ svg: '<svg id="second"></svg>' })
    await rerender({ kind: 'mermaid', content: 'graph TD; C-->D', name: 'arch' })
    await waitFor(() => expect(mermaidRender).toHaveBeenCalledTimes(2))

    // The first (stale) render finally resolves — it must not overwrite the second's result.
    resolveFirst({ svg: '<svg id="first"></svg>' })
    await waitFor(() => expect(container.querySelector('#second')).not.toBeNull())
    expect(container.querySelector('#first')).toBeNull()
  })

  it('re-renders after switching away to an image and back to the same mermaid source', async () => {
    // Regression: the mermaid branch's container unmounts while kind is
    // 'png', so lastRenderedKey must reset — otherwise switching back to the
    // exact same mermaid content leaves the viewport blank.
    const { rerender, container } = render(DiagramView, {
      props: { kind: 'mermaid', content: 'graph TD; A-->B', name: 'arch' },
    })
    await waitFor(() => expect(mermaidRender).toHaveBeenCalledTimes(1))

    await rerender({ kind: 'png', content: 'aGVsbG8=', mediaType: 'image/png', name: 'arch' })
    expect(container.querySelector('.diagram-svg')).toBeNull()

    await rerender({ kind: 'mermaid', content: 'graph TD; A-->B', name: 'arch' })
    await waitFor(() => expect(mermaidRender).toHaveBeenCalledTimes(2))
    expect(container.querySelector('.diagram-svg svg')).not.toBeNull()
  })
})

describe('DiagramView — ELK failure and retry', () => {
  it('resets the cached ELK registration on any render failure so a retry can re-import and succeed', async () => {
    // Force a failure first so the catch block resets the module-scope
    // elkRegisterPromise back to null — otherwise a prior successful
    // registration (from an earlier test in this file) would mask this
    // scenario, since ensureElkRegistered only re-imports when it's null.
    mermaidRender.mockRejectedValueOnce(new Error('boom'))
    render(DiagramView, { props: { kind: 'mermaid', content: 'graph TD; A-->B', name: 'arch' } })
    await waitFor(() => expect(screen.getByText('Diagram rendering failed')).toBeInTheDocument())

    // ELK registration itself fails on the next attempt.
    mermaidRegisterLayoutLoaders.mockImplementationOnce(() => { throw new Error('chunk load failed') })
    await fireEvent.click(screen.getByText('Retry'))
    await waitFor(() => expect(screen.getByText('Diagram rendering failed')).toBeInTheDocument())

    // ELK registration succeeds this time — Retry should now render normally.
    await fireEvent.click(screen.getByText('Retry'))
    await waitFor(() => expect(screen.queryByText('Diagram rendering failed')).toBeNull())
  })
})

describe('DiagramView — chunk-load failure (BB-58, BB-59)', () => {
  const chunkError = () => new TypeError('Failed to fetch dynamically imported module: /assets/flowDiagram-x.js')
  let reload

  beforeEach(() => {
    reload = vi.fn()
    vi.stubGlobal('location', { ...window.location, reload })
  })
  afterEach(() => vi.unstubAllGlobals())

  it('offers Reload page, not a Retry that cannot work', async () => {
    mermaidRender.mockRejectedValue(chunkError())
    render(DiagramView, { props: { kind: 'mermaid', content: 'graph TD\nA --> B', name: 'arch' } })
    await waitFor(() => expect(screen.getByText('Reload page')).toBeInTheDocument())
    expect(screen.queryByText('Retry')).toBeNull()
    expect(screen.getByText(/failed to download/i)).toBeInTheDocument()

    await fireEvent.click(screen.getByText('Reload page'))
    expect(reload).toHaveBeenCalledTimes(1)
  })

  it('blames the download, not the sanitizer, when the source lost something to it', async () => {
    mermaidRender.mockRejectedValue(chunkError())
    render(DiagramView, {
      props: { kind: 'mermaid', content: 'graph TD\nA[<img src=x>ok] --> B', name: 'arch' },
    })
    await waitFor(() => expect(screen.getByText('Reload page')).toBeInTheDocument())
    expect(screen.queryByText(/rejected during safety cleaning/i)).toBeNull()
  })

  it('still reports a sanitized source that fails to parse as rejected', async () => {
    mermaidRender.mockRejectedValue(new Error('Parse error on line 2'))
    render(DiagramView, {
      props: { kind: 'mermaid', content: 'graph TD\nA[<img src=x>ok] --> B', name: 'arch' },
    })
    await waitFor(() => expect(screen.getByText(/rejected during safety cleaning/i)).toBeInTheDocument())
    expect(screen.queryByText('Reload page')).toBeNull()
  })
})

describe('DiagramView — fit to view', () => {
  it('scales and centers the content to fill the viewport', async () => {
    const { container } = render(DiagramView, {
      props: { kind: 'mermaid', content: 'graph TD; A-->B', name: 'arch' },
    })
    await waitFor(() => expect(container.querySelector('.diagram-svg svg')).not.toBeNull())

    const viewport = container.querySelector('[role="application"]')
    viewport.getBoundingClientRect = () => ({ width: 480, height: 480, top: 0, left: 0, right: 480, bottom: 480 })
    const svg = container.querySelector('.diagram-svg svg')
    svg.getBoundingClientRect = () => ({ width: 1200, height: 600, top: 0, left: 0, right: 1200, bottom: 600 })

    await fireEvent.click(screen.getByLabelText('Fit to view'))

    // 480x480 viewport, 1200x600 content at scale 1: the width ratio (0.4) is
    // the binding constraint, so it scales to 0.4 and centers vertically —
    // (480 - 600*0.4) / 2 = 120px of vertical letterboxing, 0px horizontal.
    const transform = container.querySelector('.absolute').style.transform
    expect(transform).toBe('translate(0px, 120px) scale(0.4)')
  })
})

describe('DiagramView — wheel gating', () => {
  it('does not preventDefault or zoom on a plain wheel event', async () => {
    const { container } = render(DiagramView, { props: { kind: 'mermaid', content: 'graph TD; A-->B', name: 'arch' } })
    await waitFor(() => expect(container.querySelector('.diagram-svg svg')).not.toBeNull())
    const viewport = container.querySelector('[role="application"]')
    const evt = new WheelEvent('wheel', { deltaY: -100, cancelable: true })
    viewport.dispatchEvent(evt)
    expect(evt.defaultPrevented).toBe(false)
  })

  it('zooms and preventDefaults when ctrlKey is held', async () => {
    const { container } = render(DiagramView, { props: { kind: 'mermaid', content: 'graph TD; A-->B', name: 'arch' } })
    await waitFor(() => expect(container.querySelector('.diagram-svg svg')).not.toBeNull())
    const viewport = container.querySelector('[role="application"]')
    const evt = new WheelEvent('wheel', { deltaY: -100, cancelable: true, ctrlKey: true })
    viewport.dispatchEvent(evt)
    expect(evt.defaultPrevented).toBe(true)
  })
})

// BB-105: keyboard pan, zoom and reset (WCAG 2.1.1).
describe('DiagramView — keyboard', () => {
  function setup() {
    const { container } = render(DiagramView, {
      props: { kind: 'png', content: 'aGVsbG8=', mediaType: 'image/png', name: 'arch' },
    })
    const viewport = container.querySelector('[role="application"]')
    const readTransform = () => {
      const m = container.querySelector('.absolute').style.transform.match(
        /translate\((-?[\d.]+)px, (-?[\d.]+)px\) scale\(([\d.]+)\)/,
      )
      return { x: Number(m[1]), y: Number(m[2]), scale: Number(m[3]) }
    }
    return { viewport, readTransform }
  }

  it('is focusable, labelled, and described by the visible instructions', () => {
    const { viewport } = setup()
    expect(viewport.getAttribute('tabindex')).toBe('0')
    expect(viewport.getAttribute('aria-label')).toBe('arch diagram')
    const hint = document.getElementById(viewport.getAttribute('aria-describedby'))
    expect(hint).not.toBeNull()
    expect(hint.textContent).toMatch(/Arrow keys pan/)
    expect(hint.textContent).toMatch(/0 resets/)
  })

  it('shows the instructions only while the viewport has focus', async () => {
    const { viewport } = setup()
    const hint = document.getElementById(viewport.getAttribute('aria-describedby'))
    expect(hint.classList.contains('sr-only')).toBe(true)
    await fireEvent.focus(viewport)
    expect(hint.classList.contains('sr-only')).toBe(false)
    await fireEvent.blur(viewport)
    expect(hint.classList.contains('sr-only')).toBe(true)
  })

  it('pans with the arrow keys, moving the view the way the arrow points', async () => {
    const { viewport, readTransform } = setup()
    await fireEvent.keyDown(viewport, { key: 'ArrowRight' })
    expect(readTransform()).toMatchObject({ x: -40, y: 0 })
    await fireEvent.keyDown(viewport, { key: 'ArrowLeft' })
    expect(readTransform()).toMatchObject({ x: 0, y: 0 })
    await fireEvent.keyDown(viewport, { key: 'ArrowDown' })
    expect(readTransform()).toMatchObject({ x: 0, y: -40 })
    await fireEvent.keyDown(viewport, { key: 'ArrowUp' })
    expect(readTransform()).toMatchObject({ x: 0, y: 0 })
  })

  it('pans four times as far with Shift', async () => {
    const { viewport, readTransform } = setup()
    await fireEvent.keyDown(viewport, { key: 'ArrowRight', shiftKey: true })
    expect(readTransform().x).toBe(-160)
  })

  it('zooms with + and =, and out with -', async () => {
    const { viewport, readTransform } = setup()
    await fireEvent.keyDown(viewport, { key: '+' })
    expect(readTransform().scale).toBeCloseTo(1.1)
    await fireEvent.keyDown(viewport, { key: '=' })
    expect(readTransform().scale).toBeCloseTo(1.21)
    await fireEvent.keyDown(viewport, { key: '-' })
    expect(readTransform().scale).toBeCloseTo(1.1)
  })

  it('stops zooming at the same limits as the mouse (0.25 to 4)', async () => {
    const { viewport, readTransform } = setup()
    for (let i = 0; i < 40; i++) await fireEvent.keyDown(viewport, { key: '+' })
    expect(readTransform().scale).toBe(4)
    for (let i = 0; i < 40; i++) await fireEvent.keyDown(viewport, { key: '-' })
    expect(readTransform().scale).toBe(0.25)
  })

  it('resets pan and zoom with 0', async () => {
    const { viewport, readTransform } = setup()
    await fireEvent.keyDown(viewport, { key: 'ArrowRight' })
    await fireEvent.keyDown(viewport, { key: '+' })
    await fireEvent.keyDown(viewport, { key: '0' })
    expect(readTransform()).toEqual({ x: 0, y: 0, scale: 1 })
  })

  it('prevents default only for the keys it handles, and never for Tab', async () => {
    const { viewport } = setup()
    // fireEvent returns false when the event was default-prevented.
    expect(await fireEvent.keyDown(viewport, { key: 'ArrowDown' })).toBe(false)
    expect(await fireEvent.keyDown(viewport, { key: '+' })).toBe(false)
    expect(await fireEvent.keyDown(viewport, { key: '0' })).toBe(false)
    expect(await fireEvent.keyDown(viewport, { key: 'Tab' })).toBe(true)
    expect(await fireEvent.keyDown(viewport, { key: 'Tab', shiftKey: true })).toBe(true)
    expect(await fireEvent.keyDown(viewport, { key: 'a' })).toBe(true)
  })

  it('leaves browser shortcuts such as Ctrl+0 and Ctrl+- alone', async () => {
    const { viewport, readTransform } = setup()
    await fireEvent.keyDown(viewport, { key: '+' })
    expect(await fireEvent.keyDown(viewport, { key: '0', ctrlKey: true })).toBe(true)
    expect(await fireEvent.keyDown(viewport, { key: '-', metaKey: true })).toBe(true)
    expect(readTransform().scale).toBeCloseTo(1.1)
  })

  it('ignores keys pressed elsewhere on the page', async () => {
    const { readTransform } = setup()
    await fireEvent.keyDown(document.body, { key: 'ArrowRight' })
    await fireEvent.keyDown(screen.getByRole('button', { name: 'Fit to view' }), { key: '+' })
    expect(readTransform()).toEqual({ x: 0, y: 0, scale: 1 })
  })
})

describe('DiagramView — image', () => {
  it('renders a base64 png as an <img>', () => {
    const { container } = render(DiagramView, {
      props: { kind: 'png', content: 'aGVsbG8=', mediaType: 'image/png', name: 'arch' },
    })
    const img = container.querySelector('img')
    expect(img).not.toBeNull()
    expect(img.getAttribute('src')).toBe('data:image/png;base64,aGVsbG8=')
  })

  it('does not show the Export SVG button for images', () => {
    render(DiagramView, {
      props: { kind: 'png', content: 'aGVsbG8=', mediaType: 'image/png', name: 'arch' },
    })
    expect(screen.queryByText('Export SVG')).toBeNull()
  })
})
