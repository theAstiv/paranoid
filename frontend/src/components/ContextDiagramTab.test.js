import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, fireEvent, waitFor } from '@testing-library/svelte'
import ContextDiagramTab from './ContextDiagramTab.svelte'

const mermaidRender = vi.fn()
vi.mock('mermaid', () => ({
  default: {
    initialize: vi.fn(),
    render: (...args) => mermaidRender(...args),
    registerLayoutLoaders: vi.fn(),
  },
}))
vi.mock('@mermaid-js/layout-elk', () => ({ default: [] }))

vi.mock('../lib/api.js', () => ({
  getContextDiagram: vi.fn(),
  saveGeneratedDiagram: vi.fn(),
}))

vi.mock('../lib/stores.js', async (importOriginal) => {
  const actual = await importOriginal()
  return { ...actual, notify: vi.fn() }
})

import { getContextDiagram, saveGeneratedDiagram } from '../lib/api.js'
import { notify } from '../lib/stores.js'

const GENERATED = 'flowchart LR\n    n1["API"]\n'
const EDITED = 'flowchart LR\n    a["Browser"] --> b["API"]\n'

/** What reached mermaid.render, padded back to the fixtures' trailing newline (the sanitizer trims it). */
function renderedSources() {
  return mermaidRender.mock.calls.map(call => `${call[1]}\n`)
}

beforeEach(() => {
  vi.clearAllMocks()
  mermaidRender.mockResolvedValue({ svg: '<svg></svg>' })
  getContextDiagram.mockResolvedValue({ source: GENERATED, route_count: 0, routes_shown: 0, edited: null })
})

describe('ContextDiagramTab', () => {
  it('renders the generated diagram with the Re-extract note', async () => {
    render(ContextDiagramTab, { props: { modelId: 'm1' } })

    await waitFor(() => expect(renderedSources()).toContain(GENERATED))
    expect(getContextDiagram).toHaveBeenCalledWith('m1')
    expect(screen.getByText('generated')).toBeInTheDocument()
    expect(screen.getByText(/edited diagram will be used on the next Re-extract/)).toBeInTheDocument()
  })

  it('shows the saved edit instead of the generated diagram', async () => {
    getContextDiagram.mockResolvedValue({
      source: GENERATED, route_count: 0, routes_shown: 0, edited: { content: EDITED },
    })
    render(ContextDiagramTab, { props: { modelId: 'm1' } })

    await waitFor(() => expect(renderedSources()).toContain(EDITED))
    expect(renderedSources()).not.toContain(GENERATED)
    expect(screen.getByText('edited')).toBeInTheDocument()
    expect(screen.getByText(/The edited diagram will be used on the next Re-extract/)).toBeInTheDocument()
  })

  it('says how many code routes were left out', async () => {
    getContextDiagram.mockResolvedValue({ source: GENERATED, route_count: 40, routes_shown: 15, edited: null })
    render(ContextDiagramTab, { props: { modelId: 'm1' } })

    await waitFor(() => expect(screen.getByText('15 of 40 code routes shown')).toBeInTheDocument())
  })

  it('shows an empty state when there is no context', async () => {
    getContextDiagram.mockResolvedValue({ source: '', route_count: 0, routes_shown: 0, edited: null })
    render(ContextDiagramTab, { props: { modelId: 'm1' } })

    await waitFor(() => expect(screen.getByText(/No context to draw yet/)).toBeInTheDocument())
    expect(screen.queryByText('Edit')).toBeNull()
  })

  it('hides Edit from a viewer and while a run is in progress', async () => {
    const { rerender } = render(ContextDiagramTab, { props: { modelId: 'm1', canEdit: false } })
    await waitFor(() => expect(renderedSources()).toContain(GENERATED))
    expect(screen.queryByText('Edit')).toBeNull()

    await rerender({ modelId: 'm1', canEdit: true, locked: true })
    expect(screen.queryByText('Edit')).toBeNull()

    await rerender({ modelId: 'm1', canEdit: true, locked: false })
    expect(screen.getByText('Edit')).toBeInTheDocument()
  })

  it('edits with a live preview that goes through the sanitizer', async () => {
    render(ContextDiagramTab, { props: { modelId: 'm1' } })
    await waitFor(() => expect(screen.getByText('Edit')).toBeInTheDocument())

    await fireEvent.click(screen.getByText('Edit'))
    const textarea = screen.getByLabelText('Mermaid source')
    expect(textarea.value).toBe(GENERATED)

    const hostile = 'flowchart LR\n    a["x<img src=x onerror=alert(1)>"] --> b["Live"]\n'
    await fireEvent.input(textarea, { target: { value: hostile } })

    await waitFor(() => expect(renderedSources().some(s => s.includes('b["Live"]'))).toBe(true))
    const previewed = renderedSources().find(s => s.includes('b["Live"]'))
    expect(previewed).not.toMatch(/<img|onerror/i)
  })

  it('saves the draft and shows it as the edited diagram', async () => {
    saveGeneratedDiagram.mockResolvedValue({ id: 'd1', name: 'generated', content: EDITED })
    render(ContextDiagramTab, { props: { modelId: 'm1' } })
    await waitFor(() => expect(screen.getByText('Edit')).toBeInTheDocument())

    await fireEvent.click(screen.getByText('Edit'))
    await fireEvent.input(screen.getByLabelText('Mermaid source'), { target: { value: EDITED } })
    await fireEvent.click(screen.getByText('Save'))

    await waitFor(() => expect(saveGeneratedDiagram).toHaveBeenCalledWith('m1', EDITED))
    await waitFor(() => expect(screen.queryByLabelText('Mermaid source')).toBeNull())
    expect(screen.getByText('edited')).toBeInTheDocument()
    expect(notify).toHaveBeenCalledWith('success', expect.stringContaining('next Re-extract'))
  })

  it('reports a refused save and keeps the draft open', async () => {
    const err = Object.assign(new Error('This model already has a run in progress.'), { status: 409 })
    saveGeneratedDiagram.mockRejectedValue(err)
    const onSaveError = vi.fn()
    render(ContextDiagramTab, { props: { modelId: 'm1', onSaveError } })
    await waitFor(() => expect(screen.getByText('Edit')).toBeInTheDocument())

    await fireEvent.click(screen.getByText('Edit'))
    await fireEvent.click(screen.getByText('Save'))

    await waitFor(() => expect(notify).toHaveBeenCalledWith('error', expect.stringContaining('run in progress')))
    expect(onSaveError).toHaveBeenCalledWith(err)
    expect(screen.getByLabelText('Mermaid source')).toBeInTheDocument()
  })

  it('cancel discards the draft without saving', async () => {
    render(ContextDiagramTab, { props: { modelId: 'm1' } })
    await waitFor(() => expect(screen.getByText('Edit')).toBeInTheDocument())

    await fireEvent.click(screen.getByText('Edit'))
    await fireEvent.input(screen.getByLabelText('Mermaid source'), { target: { value: EDITED } })
    await fireEvent.click(screen.getByText('Cancel'))

    expect(screen.queryByLabelText('Mermaid source')).toBeNull()
    expect(saveGeneratedDiagram).not.toHaveBeenCalled()
    expect(screen.getByText('generated')).toBeInTheDocument()

    await fireEvent.click(screen.getByText('Edit'))
    expect(screen.getByLabelText('Mermaid source').value).toBe(GENERATED)
  })

  it('can start an edit over from the generated diagram', async () => {
    getContextDiagram.mockResolvedValue({
      source: GENERATED, route_count: 0, routes_shown: 0, edited: { content: EDITED },
    })
    render(ContextDiagramTab, { props: { modelId: 'm1' } })
    await waitFor(() => expect(screen.getByText('Edit')).toBeInTheDocument())

    await fireEvent.click(screen.getByText('Edit'))
    expect(screen.getByLabelText('Mermaid source').value).toBe(EDITED)
    await fireEvent.click(screen.getByText('Start from the generated diagram'))
    expect(screen.getByLabelText('Mermaid source').value).toBe(GENERATED)
  })

  it('fetches again when the page bumps refreshKey', async () => {
    const { rerender } = render(ContextDiagramTab, { props: { modelId: 'm1', refreshKey: 0 } })
    await waitFor(() => expect(getContextDiagram).toHaveBeenCalledTimes(1))

    await rerender({ modelId: 'm1', refreshKey: 1 })
    await waitFor(() => expect(getContextDiagram).toHaveBeenCalledTimes(2))
  })
})
