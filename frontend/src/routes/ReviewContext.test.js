import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, fireEvent, waitFor } from '@testing-library/svelte'
import ReviewContext from './ReviewContext.svelte'

vi.mock('svelte-spa-router', () => ({
  link: () => ({ destroy: () => {} }),
}))

vi.mock('../lib/api.js', () => ({
  getModel: vi.fn(),
  getModelAssets: vi.fn(),
  getModelFlows: vi.fn(),
  getModelTrustBoundaries: vi.fn(),
  createAsset: vi.fn(),
  updateAsset: vi.fn(),
  deleteAsset: vi.fn(),
  createFlow: vi.fn(),
  updateFlow: vi.fn(),
  deleteFlow: vi.fn(),
  createTrustBoundary: vi.fn(),
  updateTrustBoundary: vi.fn(),
  deleteTrustBoundary: vi.fn(),
  subscribeToExtract: vi.fn(() => vi.fn()),
  getActiveRun: vi.fn(),
  followRun: vi.fn(() => vi.fn()),
  getContextDiagram: vi.fn(),
  saveGeneratedDiagram: vi.fn(),
}))

vi.mock('mermaid', () => ({
  default: {
    initialize: vi.fn(),
    render: vi.fn(async () => ({ svg: '<svg></svg>' })),
    registerLayoutLoaders: vi.fn(),
  },
}))
vi.mock('@mermaid-js/layout-elk', () => ({ default: [] }))

vi.mock('../lib/stores.js', async (importOriginal) => {
  const actual = await importOriginal()
  return { ...actual, notify: vi.fn() }
})

import {
  getModel, getModelAssets, getModelFlows, getModelTrustBoundaries,
  createAsset, updateAsset, deleteAsset,
  createFlow, deleteFlow,
  createTrustBoundary, deleteTrustBoundary,
  subscribeToExtract, getActiveRun, followRun, getContextDiagram,
} from '../lib/api.js'
import { notify, currentProject, currentUser } from '../lib/stores.js'

const baseModel = { id: 'm1', title: 'Payments Service' }
const assetA = { id: 'a1', name: 'User DB', description: 'Stores user records', type: 'Asset' }
const flowA = { id: 'f1', source_entity: 'Client', target_entity: 'API', flow_description: 'HTTPS request' }
const boundaryA = { id: 'b1', source_entity: 'Internet', target_entity: 'VPC', purpose: 'Perimeter' }

beforeEach(() => {
  vi.clearAllMocks()
  getModel.mockResolvedValue(baseModel)
  getModelAssets.mockResolvedValue([])
  getModelFlows.mockResolvedValue([])
  getModelTrustBoundaries.mockResolvedValue([])
  subscribeToExtract.mockReturnValue(vi.fn())
  getActiveRun.mockResolvedValue({ active_run: null })
  followRun.mockReturnValue(vi.fn())
  getContextDiagram.mockResolvedValue({
    source: 'flowchart LR\n    n1["API"]\n', route_count: 0, routes_shown: 0, edited: null,
  })
  currentProject.set(null)
  currentUser.set(null)
})

describe('ReviewContext — loading', () => {
  it('loads model and context data on mount', async () => {
    render(ReviewContext, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByText('Payments Service')).toBeInTheDocument())
    expect(getModelAssets).toHaveBeenCalledWith('m1')
    expect(getModelFlows).toHaveBeenCalledWith('m1')
    expect(getModelTrustBoundaries).toHaveBeenCalledWith('m1')
  })

  it('notifies on load failure', async () => {
    getModel.mockRejectedValue(new Error('not found'))
    render(ReviewContext, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(notify).toHaveBeenCalledWith('error', expect.stringContaining('not found')))
  })

  it('shows section counts', async () => {
    getModelAssets.mockResolvedValue([assetA])
    getModelFlows.mockResolvedValue([flowA])
    getModelTrustBoundaries.mockResolvedValue([boundaryA])
    render(ReviewContext, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getAllByText('(1)')).toHaveLength(3))
  })
})

describe('ReviewContext — re-extract', () => {
  it('streams extraction events into the log and reloads on completion', async () => {
    let onEvent, onDone
    subscribeToExtract.mockImplementation((id, evtCb, errCb, doneCb) => {
      onEvent = evtCb; onDone = doneCb
      return vi.fn()
    })
    render(ReviewContext, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByText('Payments Service')).toBeInTheDocument())

    await fireEvent.click(screen.getByText('Re-extract from description'))
    expect(screen.getByText('Extracting…')).toBeInTheDocument()

    onEvent({ step: 'summarize', message: 'Summarizing…' })
    await waitFor(() => expect(screen.getByText('[summarize] Summarizing…')).toBeInTheDocument())

    getModelAssets.mockResolvedValue([assetA])
    await onDone()
    await waitFor(() => expect(notify).toHaveBeenCalledWith('success', 'Context extracted successfully'))
    expect(screen.getByText('User DB')).toBeInTheDocument()
  })

  it('notifies and stops on extraction error', async () => {
    let onErr
    subscribeToExtract.mockImplementation((id, evtCb, errCb) => { onErr = errCb; return vi.fn() })
    render(ReviewContext, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByText('Payments Service')).toBeInTheDocument())

    await fireEvent.click(screen.getByText('Re-extract from description'))
    onErr(new Error('LLM down'))

    await waitFor(() => expect(notify).toHaveBeenCalledWith('error', expect.stringContaining('LLM down')))
    expect(screen.getByText('Re-extract from description')).toBeInTheDocument()
  })

  it('a refused extraction (409) is not reported as a success', async () => {
    // subscribeSSE always calls onDone after onError.
    subscribeToExtract.mockImplementation((id, evtCb, errCb, doneCb) => {
      const err = Object.assign(new Error('This model already has a run in progress.'), { status: 409 })
      queueMicrotask(async () => { errCb(err); await doneCb() })
      return vi.fn()
    })
    render(ReviewContext, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByText('Payments Service')).toBeInTheDocument())

    await fireEvent.click(screen.getByText('Re-extract from description'))

    await waitFor(() => expect(notify).toHaveBeenCalledWith(
      'error', 'Extraction not started: This model already has a run in progress.',
    ))
    await waitFor(() => expect(screen.getByText('Re-extract from description')).toBeInTheDocument())
    expect(notify).not.toHaveBeenCalledWith('success', expect.anything())
  })

  it('a failed complete event is reported as a failure, not a success', async () => {
    subscribeToExtract.mockImplementation((id, evtCb, errCb, doneCb) => {
      queueMicrotask(async () => {
        evtCb({ step: 'complete', status: 'failed', message: 'Extraction failed; see server logs.' })
        await doneCb()
      })
      return vi.fn()
    })
    render(ReviewContext, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByText('Payments Service')).toBeInTheDocument())

    await fireEvent.click(screen.getByText('Re-extract from description'))

    await waitFor(() => expect(notify).toHaveBeenCalledWith('error', expect.stringContaining('see server logs')))
    await waitFor(() => expect(getModelAssets).toHaveBeenCalledTimes(2))
    expect(notify).not.toHaveBeenCalledWith('success', expect.anything())
  })
})

describe('ReviewContext — assets CRUD', () => {
  it('adds a new asset', async () => {
    createAsset.mockResolvedValue({ id: 'a2', name: 'New Asset', description: '', type: 'Asset' })
    render(ReviewContext, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByText('Payments Service')).toBeInTheDocument())

    await fireEvent.click(screen.getByText('+ Add asset'))
    await fireEvent.input(screen.getByLabelText('New asset name'), { target: { value: 'New Asset' } })
    await fireEvent.click(screen.getByText('Add'))

    await waitFor(() => expect(createAsset).toHaveBeenCalledWith('m1', expect.objectContaining({ name: 'New Asset' })))
    await waitFor(() => expect(screen.getByText('New Asset')).toBeInTheDocument())
  })

  it('does not submit a new asset with a blank name', async () => {
    render(ReviewContext, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByText('Payments Service')).toBeInTheDocument())

    await fireEvent.click(screen.getByText('+ Add asset'))
    await fireEvent.click(screen.getByText('Add'))

    expect(createAsset).not.toHaveBeenCalled()
  })

  it('edits an existing asset', async () => {
    getModelAssets.mockResolvedValue([assetA])
    updateAsset.mockResolvedValue({})
    render(ReviewContext, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByText('User DB')).toBeInTheDocument())

    const [editBtn] = screen.getAllByRole('button').filter(b => b.querySelector('path[d^="M13.586"]'))
    await fireEvent.click(editBtn)
    await fireEvent.input(screen.getByLabelText('Asset name'), { target: { value: 'Renamed DB' } })
    await fireEvent.click(screen.getByText('Save'))

    await waitFor(() => expect(updateAsset).toHaveBeenCalledWith('m1', 'a1', expect.objectContaining({ name: 'Renamed DB' })))
    await waitFor(() => expect(screen.getByText('Renamed DB')).toBeInTheDocument())
  })

  it('deletes an asset', async () => {
    getModelAssets.mockResolvedValue([assetA])
    deleteAsset.mockResolvedValue(null)
    render(ReviewContext, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByText('User DB')).toBeInTheDocument())

    const [, deleteBtn] = screen.getAllByRole('button').filter(b => b.querySelector('path[fill-rule="evenodd"]'))
    await fireEvent.click(deleteBtn)

    await waitFor(() => expect(deleteAsset).toHaveBeenCalledWith('m1', 'a1'))
    await waitFor(() => expect(screen.queryByText('User DB')).toBeNull())
  })

  it('notifies on asset create failure', async () => {
    createAsset.mockRejectedValue(new Error('duplicate'))
    render(ReviewContext, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByText('Payments Service')).toBeInTheDocument())

    await fireEvent.click(screen.getByText('+ Add asset'))
    await fireEvent.input(screen.getByLabelText('New asset name'), { target: { value: 'Dup' } })
    await fireEvent.click(screen.getByText('Add'))

    await waitFor(() => expect(notify).toHaveBeenCalledWith('error', expect.stringContaining('duplicate')))
  })
})

describe('ReviewContext — flows CRUD', () => {
  it('adds a new flow requiring both source and target', async () => {
    createFlow.mockResolvedValue({ id: 'f2', source_entity: 'A', target_entity: 'B', flow_description: '' })
    render(ReviewContext, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByText('Payments Service')).toBeInTheDocument())

    await fireEvent.click(screen.getByText('+ Add flow'))
    await fireEvent.click(screen.getByText('Add'))
    expect(createFlow).not.toHaveBeenCalled()

    await fireEvent.input(screen.getByLabelText('New flow source'), { target: { value: 'A' } })
    await fireEvent.input(screen.getByLabelText('New flow target'), { target: { value: 'B' } })
    await fireEvent.click(screen.getByText('Add'))

    await waitFor(() => expect(createFlow).toHaveBeenCalledWith('m1', expect.objectContaining({ source_entity: 'A', target_entity: 'B' })))
  })

  it('deletes a flow', async () => {
    getModelFlows.mockResolvedValue([flowA])
    deleteFlow.mockResolvedValue(null)
    render(ReviewContext, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByText('HTTPS request')).toBeInTheDocument())

    const [, deleteBtn] = screen.getAllByRole('button').filter(b => b.querySelector('path[fill-rule="evenodd"]'))
    await fireEvent.click(deleteBtn)

    await waitFor(() => expect(deleteFlow).toHaveBeenCalledWith('m1', 'f1'))
    await waitFor(() => expect(screen.queryByText('HTTPS request')).toBeNull())
  })
})

describe('ReviewContext — trust boundaries CRUD', () => {
  it('adds a new trust boundary requiring both source and target', async () => {
    createTrustBoundary.mockResolvedValue({ id: 'b2', source_entity: 'X', target_entity: 'Y', purpose: '' })
    render(ReviewContext, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByText('Payments Service')).toBeInTheDocument())

    await fireEvent.click(screen.getByText('+ Add boundary'))
    await fireEvent.input(screen.getByLabelText('New boundary source'), { target: { value: 'X' } })
    await fireEvent.input(screen.getByLabelText('New boundary target'), { target: { value: 'Y' } })
    await fireEvent.click(screen.getByText('Add'))

    await waitFor(() => expect(createTrustBoundary).toHaveBeenCalledWith('m1', expect.objectContaining({ source_entity: 'X', target_entity: 'Y' })))
  })

  it('deletes a trust boundary', async () => {
    getModelTrustBoundaries.mockResolvedValue([boundaryA])
    deleteTrustBoundary.mockResolvedValue(null)
    render(ReviewContext, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByText('Perimeter')).toBeInTheDocument())

    const [, deleteBtn] = screen.getAllByRole('button').filter(b => b.querySelector('path[fill-rule="evenodd"]'))
    await fireEvent.click(deleteBtn)

    await waitFor(() => expect(deleteTrustBoundary).toHaveBeenCalledWith('m1', 'b1'))
    await waitFor(() => expect(screen.queryByText('Perimeter')).toBeNull())
  })
})

describe('ReviewContext — a run in progress (BB-129)', () => {
  function runInProgress(kind) {
    const follow = {}
    getActiveRun.mockResolvedValue({ active_run: { kind, started_at: '2026-11-19T10:00:00Z' } })
    followRun.mockImplementation((id, onEvent, onError, onDone) => {
      follow.event = onEvent
      follow.done = onDone
      return vi.fn()
    })
    return follow
  }

  it('follows an extraction in flight instead of offering Re-extract', async () => {
    getModelAssets.mockResolvedValue([assetA])
    const follow = runInProgress('extract')
    render(ReviewContext, { props: { params: { id: 'm1' } } })

    await waitFor(() => expect(screen.getByText(/A context extraction is in progress/)).toBeInTheDocument())
    const button = screen.getByRole('button', { name: /Extracting/ })
    expect(button).toBeDisabled()
    expect(screen.queryByText('+ Add asset')).toBeNull()
    expect(screen.queryByLabelText('Edit asset User DB')).toBeNull()
    expect(screen.queryByLabelText('Delete asset User DB')).toBeNull()

    follow.event({ step: 'extract_assets', message: 'Found 4 assets' })
    await waitFor(() => expect(screen.getByText('[extract_assets] Found 4 assets')).toBeInTheDocument())
  })

  it('reloads the context when the run ends and lets edits back', async () => {
    const follow = runInProgress('extract')
    render(ReviewContext, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(follow.done).toBeTypeOf('function'))
    getActiveRun.mockResolvedValue({ active_run: null })
    getModelAssets.mockResolvedValue([assetA])

    await follow.done()

    await waitFor(() => expect(screen.getByText('User DB')).toBeInTheDocument())
    expect(screen.queryByText(/is in progress/)).toBeNull()
    expect(screen.getByRole('button', { name: /Re-extract from description/ })).not.toBeDisabled()
    expect(screen.getByText('+ Add asset')).toBeInTheDocument()
    expect(getModelAssets).toHaveBeenCalledTimes(2)
  })

  it('pauses edits during a re-run without showing an extract log', async () => {
    const follow = runInProgress('run')
    render(ReviewContext, { props: { params: { id: 'm1' } } })

    await waitFor(() => expect(screen.getByText(/A re-run is in progress/)).toBeInTheDocument())
    expect(screen.getByRole('button', { name: /Re-extract from description/ })).toBeDisabled()
    follow.event({ step: 'generate_threats', message: 'Iteration 1' })
    await Promise.resolve()
    expect(screen.queryByText(/generate_threats/)).toBeNull()
  })

  it('does not follow its own extraction a second time', async () => {
    render(ReviewContext, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByText('Payments Service')).toBeInTheDocument())
    await waitFor(() => expect(getActiveRun).toHaveBeenCalledTimes(1))
    await fireEvent.click(screen.getByRole('button', { name: /Re-extract from description/ }))
    expect(subscribeToExtract).toHaveBeenCalled()
    runInProgress('extract')

    // The tab coming back into view triggers a check; the page's own stream covers it.
    document.dispatchEvent(new Event('visibilitychange'))
    await Promise.resolve()

    expect(getActiveRun).toHaveBeenCalledTimes(1)
    expect(followRun).not.toHaveBeenCalled()
  })

  it('checks at once when an edit is refused with 409', async () => {
    getModelAssets.mockResolvedValue([assetA])
    deleteAsset.mockRejectedValue(Object.assign(new Error('in progress'), { status: 409 }))
    render(ReviewContext, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByText('User DB')).toBeInTheDocument())
    await waitFor(() => expect(getActiveRun).toHaveBeenCalledTimes(1))
    runInProgress('run')

    await fireEvent.click(screen.getByLabelText('Delete asset User DB'))

    await waitFor(() => expect(screen.getByText(/A re-run is in progress/)).toBeInTheDocument())
    expect(screen.getByText('User DB')).toBeInTheDocument()
  })
})

describe('ReviewContext — Diagram tab (B2)', () => {
  it('switches between the context lists and the diagram', async () => {
    getModelAssets.mockResolvedValue([assetA])
    render(ReviewContext, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByText('User DB')).toBeInTheDocument())
    expect(screen.getByRole('tab', { name: 'Context' })).toHaveAttribute('aria-selected', 'true')
    expect(getContextDiagram).not.toHaveBeenCalled()

    await fireEvent.click(screen.getByRole('tab', { name: 'Diagram' }))

    expect(screen.getByRole('tab', { name: 'Diagram' })).toHaveAttribute('aria-selected', 'true')
    await waitFor(() => expect(getContextDiagram).toHaveBeenCalledWith('m1'))
    expect(screen.queryByText('User DB')).toBeNull()
    await waitFor(() => expect(screen.getByRole('button', { name: /Edit/ })).toBeInTheDocument())

    await fireEvent.keyDown(screen.getByRole('tab', { name: 'Diagram' }), { key: 'ArrowLeft' })
    expect(screen.getByRole('tab', { name: 'Context' })).toHaveAttribute('aria-selected', 'true')
    expect(screen.getByText('User DB')).toBeInTheDocument()
  })

  it('a viewer sees the diagram but no Edit', async () => {
    getModel.mockResolvedValue({ ...baseModel, project_id: 'p1' })
    currentProject.set({ id: 'p1', member_role: 'viewer' })
    currentUser.set({ id: 'u1', is_admin: false })
    render(ReviewContext, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByText('Payments Service')).toBeInTheDocument())

    await fireEvent.click(screen.getByRole('tab', { name: 'Diagram' }))

    await waitFor(() => expect(screen.getByText('Context diagram')).toBeInTheDocument())
    expect(screen.queryByRole('button', { name: /Edit/ })).toBeNull()
  })

  it('an editor of the project gets Edit', async () => {
    getModel.mockResolvedValue({ ...baseModel, project_id: 'p1' })
    currentProject.set({ id: 'p1', member_role: 'editor' })
    currentUser.set({ id: 'u1', is_admin: false })
    render(ReviewContext, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByText('Payments Service')).toBeInTheDocument())

    await fireEvent.click(screen.getByRole('tab', { name: 'Diagram' }))

    await waitFor(() => expect(screen.getByRole('button', { name: /Edit/ })).toBeInTheDocument())
  })
})

describe('ReviewContext — add button names (BB-110)', () => {
  it('gives the Add asset / flow / boundary buttons accessible names', async () => {
    render(ReviewContext, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByText('Payments Service')).toBeInTheDocument())
    expect(screen.getByRole('button', { name: 'Add asset' })).toHaveTextContent('+ Add asset')
    expect(screen.getByRole('button', { name: 'Add flow' })).toHaveTextContent('+ Add flow')
    expect(screen.getByRole('button', { name: 'Add boundary' })).toHaveTextContent('+ Add boundary')
  })
})
