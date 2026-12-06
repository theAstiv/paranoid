import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, fireEvent, waitFor, within } from '@testing-library/svelte'
import { tick } from 'svelte'
import { get } from 'svelte/store'
import Results from './Results.svelte'

vi.mock('svelte-spa-router', async () => {
  const { writable } = await import('svelte/store')
  return {
    link: () => ({ destroy: () => {} }),
    push: vi.fn(),
    querystring: writable(''),
  }
})

vi.mock('../lib/api.js', () => ({
  getModel: vi.fn(),
  updateModel: vi.fn(),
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
  subscribeToRun: vi.fn(() => vi.fn()),
  followRun: vi.fn(() => vi.fn()),
  getActiveRun: vi.fn(),
  exportUrl: vi.fn(() => '/api/export/x'),
  // Transitively required by child components (Assignees, Comments)
  listAssignees: vi.fn().mockResolvedValue([]),
  addAssignee: vi.fn(),
  removeAssignee: vi.fn(),
  listProjectMembers: vi.fn().mockResolvedValue([]),
  listComments: vi.fn().mockResolvedValue([]),
  createComment: vi.fn(),
  updateComment: vi.fn(),
  deleteComment: vi.fn(),
  getCommentCounts: vi.fn().mockResolvedValue([]),
  getModelDependencies: vi.fn().mockResolvedValue([]),
  getMaestroCoverage: vi.fn().mockResolvedValue(null),
  listModelDiagrams: vi.fn().mockResolvedValue([]),
  getModelDiagram: vi.fn(),
  listModelVersions: vi.fn().mockResolvedValue([]),
  getModelVersion: vi.fn(),
  compareVersions: vi.fn(),
}))

vi.mock('../lib/stores.js', async (importOriginal) => {
  const actual = await importOriginal()
  return { ...actual, notify: vi.fn() }
})

const mermaidRender = vi.fn().mockResolvedValue({ svg: '<svg>diagram</svg>' })
vi.mock('mermaid', () => ({
  default: { initialize: vi.fn(), render: (...args) => mermaidRender(...args), registerLayoutLoaders: vi.fn() },
}))
vi.mock('@mermaid-js/layout-elk', () => ({ default: [] }))

import {
  getModel, updateModel, getModelAssets, getModelFlows, getModelTrustBoundaries, subscribeToRun,
  followRun, getModelDependencies, listModelDiagrams, getModelDiagram, getMaestroCoverage,
  getActiveRun, listModelVersions, getModelVersion, compareVersions,
} from '../lib/api.js'
import { push, querystring } from 'svelte-spa-router'
import {
  notify, currentModel, threats, pipelineEvents, pipelineRunning, abortRun, config, currentUser,
  currentProject,
} from '../lib/stores.js'

const baseModel = {
  id: 'm1',
  title: 'Payments Service',
  status: 'completed',
  framework: 'STRIDE',
  project_id: 'p1',
  iteration_count: 3,
  gap_summaries: [],
  threats: [],
}

beforeEach(() => {
  vi.clearAllMocks()
  currentModel.set(null)
  threats.set([])
  pipelineEvents.set([])
  pipelineRunning.set(false)
  abortRun.set(null)
  config.set(null)
  currentUser.set(null)
  currentProject.set(null)
  getModel.mockResolvedValue(baseModel)
  getModelAssets.mockResolvedValue([])
  getModelFlows.mockResolvedValue([])
  getModelTrustBoundaries.mockResolvedValue([])
  getModelDependencies.mockResolvedValue([])
  listModelDiagrams.mockResolvedValue([])
  getMaestroCoverage.mockResolvedValue(null)
  getActiveRun.mockResolvedValue({ active_run: null })
  querystring.set('')
  listModelVersions.mockResolvedValue([])
})

describe('Results — loading', () => {
  it('loads the model on mount and renders its title', async () => {
    render(Results, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(getModel).toHaveBeenCalledWith('m1'))
    await waitFor(() => expect(screen.getByText('Payments Service')).toBeInTheDocument())
  })

  // BB-29: #/models/a -> #/models/b changes only the param; the instance is kept.
  it('loads the new model when only params.id changes', async () => {
    const other = { ...baseModel, id: 'm2', title: 'Search Service' }
    getModel.mockImplementation(async (id) => (id === 'm2' ? other : baseModel))
    const { rerender } = render(Results, { props: { params: { id: 'm1' } } })
    await screen.findByText('Payments Service')

    await rerender({ params: { id: 'm2' } })

    await waitFor(() => expect(getModel).toHaveBeenCalledWith('m2'))
    await screen.findByText('Search Service')
    expect(screen.queryByText('Payments Service')).toBeNull()
    expect(getModelAssets).toHaveBeenCalledWith('m2')
  })

  it('ignores a slow response for a model that was navigated away from', async () => {
    let releaseFirst
    const other = { ...baseModel, id: 'm2', title: 'Search Service' }
    getModel.mockImplementation((id) => (id === 'm2'
      ? Promise.resolve(other)
      : new Promise((resolve) => { releaseFirst = () => resolve(baseModel) })))
    const { rerender } = render(Results, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(getModel).toHaveBeenCalledWith('m1'))

    await rerender({ params: { id: 'm2' } })
    await screen.findByText('Search Service')
    releaseFirst()
    await tick()

    expect(screen.queryByText('Payments Service')).toBeNull()
    expect(get(currentModel).id).toBe('m2')
  })

  // BB-28: an unwrappable header row (title + 642px button group) widened the page
  // past a ~1024px window. Class check only; jsdom has no layout.
  it('lets the header row and its button group wrap', async () => {
    render(Results, { props: { params: { id: 'm1' } } })
    const title = await screen.findByText('Payments Service')
    const row = title.closest('.justify-between')
    expect(row).toHaveClass('flex-wrap')
    const group = row.querySelector('.gap-3')
    expect(group).toHaveClass('flex-wrap')
    expect(group).not.toHaveClass('flex-shrink-0')
  })

  it('notifies on load failure', async () => {
    getModel.mockRejectedValue(new Error('not found'))
    render(Results, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(notify).toHaveBeenCalledWith('error', expect.stringContaining('not found')))
  })

  it('loads supplementary assets/flows/boundaries for a completed model', async () => {
    render(Results, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(getModelAssets).toHaveBeenCalledWith('m1'))
    expect(getModelFlows).toHaveBeenCalledWith('m1')
    expect(getModelTrustBoundaries).toHaveBeenCalledWith('m1')
    expect(getModelDependencies).toHaveBeenCalledWith('m1')
  })
})

describe('Results — read-only states (PR 9)', () => {
  const asset = { id: 'a1', name: 'Orders DB', type: 'Asset', description: '' }

  async function renderWith(project) {
    currentProject.set(project)
    getModelAssets.mockResolvedValue([asset])
    render(Results, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByText('Orders DB')).toBeInTheDocument())
  }

  it('offers Add, edit and Post to an editor', async () => {
    await renderWith({ id: 'p1', member_role: 'editor', is_archived: 0 })
    expect(screen.getAllByText('Add')).toHaveLength(3)
    expect(screen.getAllByTitle('Edit').length).toBeGreaterThan(0)
    expect(screen.getByText('Post')).toBeInTheDocument()
  })

  it('hides Add and edit from a viewer but keeps Post (viewers may comment)', async () => {
    await renderWith({ id: 'p1', member_role: 'viewer', is_archived: 0 })
    expect(screen.queryByText('Add')).toBeNull()
    expect(screen.queryByTitle('Edit')).toBeNull()
    expect(screen.getByText('Post')).toBeInTheDocument()
  })

  it('hides Add, edit and comment controls in an archived project, even from an owner', async () => {
    await renderWith({ id: 'p1', member_role: 'owner', is_archived: 1 })
    expect(screen.queryByText('Add')).toBeNull()
    expect(screen.queryByTitle('Edit')).toBeNull()
    expect(screen.queryByText('Post')).toBeNull()
    expect(screen.getByText(/comments are read-only/)).toBeInTheDocument()
  })
})

describe('Results — dependencies', () => {
  it('hides the Dependencies section when there are no scans', async () => {
    render(Results, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(getModelDependencies).toHaveBeenCalled())
    expect(screen.queryByText(/^Dependencies/)).toBeNull()
  })

  it('renders the Dependencies section with the scan count when scans exist', async () => {
    getModelDependencies.mockResolvedValue([
      {
        id: 'scan-1',
        package: 'lodash',
        version: '4.17.21',
        analysis: { ref: { name: 'lodash', version: '4.17.21' }, npm_profile: { status: 'ok', evidence: [] } },
      },
    ])
    render(Results, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByText('lodash@4.17.21')).toBeInTheDocument())
    expect(screen.getByText('(1)')).toBeInTheDocument()
  })
})

describe('Results — MAESTRO coverage', () => {
  const coverage = {
    assessed: true,
    categories: [
      { category: 'LLM Security', status: 'covered', threats: 2 },
      { category: 'Reinforcement Learning', status: 'na', threats: 0 },
    ],
  }

  it('shows the coverage panel for a MAESTRO model', async () => {
    getModel.mockResolvedValue({ ...baseModel, framework: 'MAESTRO' })
    getMaestroCoverage.mockResolvedValue(coverage)
    render(Results, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByTestId('maestro-coverage')).toBeInTheDocument())
    expect(screen.getByTestId('maestro-Reinforcement Learning')).toHaveTextContent('N/A')
  })

  it('hides the panel for a STRIDE model without MAESTRO threats', async () => {
    getMaestroCoverage.mockResolvedValue({
      assessed: false,
      categories: [{ category: 'Privacy', status: 'not_assessed', threats: 0 }],
    })
    render(Results, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(getMaestroCoverage).toHaveBeenCalledWith('m1'))
    expect(screen.queryByTestId('maestro-coverage')).toBeNull()
  })

  it('shows the panel for a STRIDE model that has MAESTRO threats', async () => {
    getMaestroCoverage.mockResolvedValue(coverage)
    render(Results, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByTestId('maestro-coverage')).toBeInTheDocument())
  })

  it('still renders the page when the coverage request fails', async () => {
    getModel.mockResolvedValue({ ...baseModel, framework: 'MAESTRO' })
    getMaestroCoverage.mockRejectedValue(new Error('boom'))
    render(Results, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByText('Payments Service')).toBeInTheDocument())
    expect(screen.queryByTestId('maestro-coverage')).toBeNull()
  })
})

describe('Results — diagram', () => {
  it('hides the Diagram section when no diagram was uploaded', async () => {
    render(Results, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(listModelDiagrams).toHaveBeenCalled())
    expect(screen.queryByText(/^Diagram/)).toBeNull()
  })

  it('renders the Diagram section and the diagram when one exists', async () => {
    listModelDiagrams.mockResolvedValue([
      { id: 'd1', name: 'arch.mmd', kind: 'mermaid', content: 'graph TD; A-->B', media_type: null },
    ])
    render(Results, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByText('Diagram')).toBeInTheDocument())
    await waitFor(() => expect(mermaidRender).toHaveBeenCalled())
  })
})

describe('Results — diagram tabs', () => {
  it('shows a tablist with multiple diagrams and lazily fetches a non-mermaid tab on click', async () => {
    listModelDiagrams.mockResolvedValue([
      { id: 'd1', name: 'flow', kind: 'mermaid', content: 'graph TD; A-->B', media_type: null },
      { id: 'd2', name: 'photo', kind: 'png', content: null, has_content: false, media_type: 'image/png' },
    ])
    getModelDiagram.mockResolvedValue({ id: 'd2', content: 'aGVsbG8=', media_type: 'image/png' })

    render(Results, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByRole('tablist', { name: 'Diagrams' })).toBeInTheDocument())
    await waitFor(() => expect(mermaidRender).toHaveBeenCalled())
    expect(getModelDiagram).not.toHaveBeenCalled()

    await fireEvent.click(screen.getByRole('tab', { name: 'photo' }))

    await waitFor(() => expect(getModelDiagram).toHaveBeenCalledWith('m1', 'd2'))
    await waitFor(() => {
      const img = document.querySelector('img[alt="photo"]')
      expect(img?.getAttribute('src')).toBe('data:image/png;base64,aGVsbG8=')
    })
  })

  // BB-106: the selected tab is underlined, not just tinted.
  it('underlines only the selected diagram tab', async () => {
    listModelDiagrams.mockResolvedValue([
      { id: 'd1', name: 'flow', kind: 'mermaid', content: 'graph TD; A-->B', media_type: null },
      { id: 'd2', name: 'other', kind: 'mermaid', content: 'graph TD; C-->D', media_type: null },
    ])
    render(Results, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByRole('tablist', { name: 'Diagrams' })).toBeInTheDocument())
    const flow = screen.getByRole('tab', { name: 'flow' })
    const other = screen.getByRole('tab', { name: 'other' })
    expect(flow).toHaveAttribute('aria-selected', 'true')
    expect(flow.classList).toContain('underline')
    expect(other.classList).not.toContain('underline')

    await fireEvent.click(other)
    await waitFor(() => expect(other).toHaveAttribute('aria-selected', 'true'))
    expect(other.classList).toContain('underline')
    expect(flow.classList).not.toContain('underline')
  })

  it('shows a retry state and does not keep retrying when the fetch fails', async () => {
    listModelDiagrams.mockResolvedValue([
      { id: 'd1', name: 'flow', kind: 'mermaid', content: 'graph TD; A-->B', media_type: null },
      { id: 'd2', name: 'photo', kind: 'png', content: null, has_content: false, media_type: 'image/png' },
    ])
    getModelDiagram.mockRejectedValue(new Error('404 Not Found'))

    render(Results, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByRole('tablist', { name: 'Diagrams' })).toBeInTheDocument())

    await fireEvent.click(screen.getByRole('tab', { name: 'photo' }))

    await waitFor(() => expect(screen.getByText("Couldn't load diagram")).toBeInTheDocument())
    expect(getModelDiagram).toHaveBeenCalledTimes(1)

    // Switching away and back must not re-trigger the fetch for the failed id.
    await fireEvent.click(screen.getByRole('tab', { name: 'flow' }))
    await fireEvent.click(screen.getByRole('tab', { name: 'photo' }))
    expect(getModelDiagram).toHaveBeenCalledTimes(1)

    // Retry clears the error and fetches again.
    getModelDiagram.mockResolvedValue({ id: 'd2', content: 'aGVsbG8=', media_type: 'image/png' })
    await fireEvent.click(screen.getByText('Retry'))
    await waitFor(() => expect(getModelDiagram).toHaveBeenCalledTimes(2))
    await waitFor(() => expect(document.querySelector('img[alt="photo"]')).not.toBeNull())
  })

  it('does not start a duplicate fetch when the diagram list reloads mid-fetch', async () => {
    // A re-run with no new upload reuses the same diagram ids — simulated
    // here by listModelDiagrams returning the same ids again on a reload.
    listModelDiagrams.mockResolvedValue([
      { id: 'd1', name: 'flow', kind: 'mermaid', content: 'graph TD; A-->B', media_type: null },
      { id: 'd2', name: 'photo', kind: 'png', content: null, has_content: false, media_type: 'image/png' },
    ])
    let resolveFetch
    getModelDiagram.mockImplementation(() => new Promise((resolve) => { resolveFetch = resolve }))

    render(Results, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByRole('tablist', { name: 'Diagrams' })).toBeInTheDocument())

    await fireEvent.click(screen.getByRole('tab', { name: 'photo' }))
    await waitFor(() => expect(getModelDiagram).toHaveBeenCalledTimes(1))

    // Reload the list while that fetch is still in flight (e.g. a re-run finishing).
    // A tick() between the two store writes is needed so the component's
    // "just stopped running" watcher sees a true→false transition rather
    // than both writes collapsing into a single flush.
    pipelineRunning.set(true)
    await tick()
    pipelineRunning.set(false)
    await waitFor(() => expect(listModelDiagrams).toHaveBeenCalledTimes(2))
    // Wait for the reload's own state updates (selectedDiagramId reset to the
    // list default) to land, not just the network call, before interacting again.
    await waitFor(() => expect(screen.getByRole('tab', { name: 'flow' })).toHaveAttribute('aria-selected', 'true'))

    // Re-selecting the same tab after the reload must not start a second request.
    await fireEvent.click(screen.getByRole('tab', { name: 'photo' }))
    expect(getModelDiagram).toHaveBeenCalledTimes(1)

    resolveFetch({ id: 'd2', content: 'aGVsbG8=', media_type: 'image/png' })
    await waitFor(() => expect(document.querySelector('img[alt="photo"]')).not.toBeNull())
    expect(getModelDiagram).toHaveBeenCalledTimes(1)
  })

  it('shows no tablist with only one diagram', async () => {
    listModelDiagrams.mockResolvedValue([
      { id: 'd1', name: 'arch.mmd', kind: 'mermaid', content: 'graph TD; A-->B', media_type: null },
    ])
    render(Results, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByText('Diagram')).toBeInTheDocument())
    expect(screen.queryByRole('tablist')).toBeNull()
  })

  it('hides the Diagram section while a pipeline run is in progress', async () => {
    listModelDiagrams.mockResolvedValue([
      { id: 'd1', name: 'flow', kind: 'mermaid', content: 'graph TD; A-->B', media_type: null },
      { id: 'd2', name: 'photo', kind: 'png', content: null, has_content: false, media_type: 'image/png' },
    ])
    render(Results, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByRole('tablist', { name: 'Diagrams' })).toBeInTheDocument())

    pipelineRunning.set(true)

    await waitFor(() => expect(screen.queryByRole('tablist')).toBeNull())
  })
})

describe('Results — header', () => {
  it('shows the status chip and framework', async () => {
    render(Results, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByText('completed')).toBeInTheDocument())
    expect(screen.getByText('STRIDE')).toBeInTheDocument()
  })

  it('shows a Re-run button for a completed model and triggers subscribeToRun', async () => {
    render(Results, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByText('Re-run')).toBeInTheDocument())

    await fireEvent.click(screen.getByText('Re-run'))

    expect(subscribeToRun).toHaveBeenCalled()
    expect(subscribeToRun.mock.calls[0][0]).toBe('m1')
  })

  // BB-82: Re-run used to post `assumptions: []`, which the run route saved over the
  // model's stored assumptions. (It still sends no dependency manifest.)
  it('re-runs with the model\'s stored assumptions', async () => {
    getModel.mockResolvedValue({ ...baseModel, assumptions: '["TLS terminates at the load balancer"]' })
    render(Results, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByText('Re-run')).toBeInTheDocument())

    await fireEvent.click(screen.getByText('Re-run'))

    const fd = subscribeToRun.mock.calls[0][1]
    expect(JSON.parse(fd.get('assumptions'))).toEqual(['TLS terminates at the load balancer'])
  })

  it('leaves the AI flag out of a re-run so the server reuses the stored one (BB-82)', async () => {
    render(Results, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByText('Re-run')).toBeInTheDocument())

    await fireEvent.click(screen.getByText('Re-run'))

    const fd = subscribeToRun.mock.calls[0][1]
    expect(fd.has('has_ai_components')).toBe(false)
    expect(JSON.parse(fd.get('assumptions'))).toEqual([])
  })

  it('says in its tooltip that a re-run reuses the context and dependencies', async () => {
    render(Results, { props: { params: { id: 'm1' } } })
    const button = await screen.findByText('Re-run')
    const title = button.closest('button').getAttribute('title')
    expect(title).toContain('current context')
    expect(title).toContain('dependency analysis')
    expect(title).toContain('Re-extract')
  })

  // A7: the context a Re-run reuses was extracted from other inputs.
  describe('stale context', () => {
    it('asks to re-extract first instead of re-running', async () => {
      getModel.mockResolvedValue({ ...baseModel, context_stale: true })
      render(Results, { props: { params: { id: 'm1' } } })
      await fireEvent.click(await screen.findByText('Re-run'))

      const dialog = await screen.findByRole('alertdialog')
      expect(dialog).toHaveTextContent('description, diagrams or code changed since the context was extracted')
      expect(subscribeToRun).not.toHaveBeenCalled()
      const reextract = within(dialog).getByText('Edit Context → Re-extract')
      expect(reextract.getAttribute('href')).toBe('/models/m1/context')
      expect(document.activeElement).toBe(reextract)
    })

    it('re-runs anyway on request', async () => {
      getModel.mockResolvedValue({ ...baseModel, context_stale: true })
      render(Results, { props: { params: { id: 'm1' } } })
      await fireEvent.click(await screen.findByText('Re-run'))

      await fireEvent.click(await screen.findByText('Re-run anyway'))

      expect(subscribeToRun).toHaveBeenCalledTimes(1)
      expect(screen.queryByRole('alertdialog')).toBeNull()
    })

    it('closes on Cancel and on Escape without running', async () => {
      getModel.mockResolvedValue({ ...baseModel, context_stale: true })
      render(Results, { props: { params: { id: 'm1' } } })
      await fireEvent.click(await screen.findByText('Re-run'))
      await fireEvent.click(await screen.findByText('Cancel'))
      expect(screen.queryByRole('alertdialog')).toBeNull()

      await fireEvent.click(screen.getByText('Re-run'))
      await fireEvent.keyDown(await screen.findByRole('alertdialog'), { key: 'Escape' })

      expect(screen.queryByRole('alertdialog')).toBeNull()
      expect(subscribeToRun).not.toHaveBeenCalled()
    })

    it('re-runs straight away when the context is current', async () => {
      getModel.mockResolvedValue({ ...baseModel, context_stale: false })
      render(Results, { props: { params: { id: 'm1' } } })
      await fireEvent.click(await screen.findByText('Re-run'))

      expect(subscribeToRun).toHaveBeenCalledTimes(1)
      expect(screen.queryByRole('alertdialog')).toBeNull()
    })
  })

  it('blocks re-run and notifies when the configured provider has no API key', async () => {
    config.set({ default_provider: 'anthropic', anthropic_api_key_set: false })
    getModel.mockResolvedValue({ ...baseModel, provider: 'anthropic' })
    render(Results, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByText('Re-run')).toBeInTheDocument())

    await fireEvent.click(screen.getByText('Re-run'))

    expect(subscribeToRun).not.toHaveBeenCalled()
    expect(notify).toHaveBeenCalledWith('error', expect.stringContaining('No API key configured'))
  })

  it('shows a "Review Threats" link only for a completed model', async () => {
    render(Results, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByText('Review Threats')).toBeInTheDocument())
  })

  it('does not show "Review Threats" for a pending model', async () => {
    getModel.mockResolvedValue({ ...baseModel, status: 'pending' })
    render(Results, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByText('pending')).toBeInTheDocument())
    expect(screen.queryByText('Review Threats')).toBeNull()
  })
})

// BB-71: a run is a server-side background task, so a page opened mid-run
// follows it instead of polling, and a run with nothing behind it can be re-run.
describe('Results — opened mid-run', () => {
  const running = { ...baseModel, status: 'in_progress' }

  /** Capture followRun's callbacks so a test can drive the stream. */
  function captureFollow() {
    const stream = { abort: vi.fn() }
    followRun.mockImplementation((id, onEvent, onError, onDone) => {
      Object.assign(stream, { id, onEvent, onError, onDone })
      return stream.abort
    })
    return stream
  }

  it('follows the live run and loads the results when it completes', async () => {
    const stream = captureFollow()
    getModel.mockResolvedValueOnce(running).mockResolvedValue(baseModel)
    render(Results, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(followRun).toHaveBeenCalled())
    expect(stream.id).toBe('m1')
    expect(get(pipelineRunning)).toBe(true)

    stream.onEvent({ step: 'summarize', status: 'started', message: 'go' })
    expect(get(pipelineEvents)).toHaveLength(1)
    await stream.onDone()

    expect(get(pipelineRunning)).toBe(false)
    await waitFor(() => expect(screen.getByText('completed')).toBeInTheDocument())
    expect(getModelAssets).toHaveBeenCalledWith('m1')
    expect(screen.queryByText(/Polling for completion/)).toBeNull()
  })

  it('shows why a failed model failed and offers Re-run', async () => {
    getModel.mockResolvedValue({
      ...running,
      status: 'failed',
      last_run_failure: 'Run interrupted: the server stopped before it finished.',
    })
    render(Results, { props: { params: { id: 'm1' } } })

    await screen.findByText('This run did not finish')
    expect(screen.getByText(/the server stopped before it finished/)).toBeInTheDocument()
    expect(followRun).not.toHaveBeenCalled()
    await fireEvent.click(screen.getByText('Re-run'))
    expect(subscribeToRun).toHaveBeenCalled()
  })

  it('does not repeat the failure when the pipeline panel already shows it', async () => {
    const message = 'Run interrupted: the server stopped before it finished.'
    getModel.mockResolvedValue({ ...running, status: 'failed', last_run_failure: message })
    render(Results, { props: { params: { id: 'm1' } } })
    // A fresh page load shows the reason in the banner...
    await screen.findByText('This run did not finish')

    // ...but a run that fails while watched already shows it in the pipeline panel.
    pipelineEvents.set([{ step: 'complete', status: 'failed', message, timestamp: 1 }])
    await waitFor(() => expect(screen.queryByText('This run did not finish')).toBeNull())
  })

  it('does not say the pipeline did not finish while it is still polling', async () => {
    const stream = captureFollow()
    getModel.mockResolvedValue(running)
    render(Results, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(followRun).toHaveBeenCalled())

    stream.onEvent({ step: 'summarize', status: 'started', message: 'go', timestamp: 1 })
    stream.onError(new Error('Failed to fetch'))
    await stream.onDone()

    await screen.findByText(/Polling for completion/)
    expect(screen.queryByText('Did not finish')).toBeNull()
  })

  it('falls back to polling when the live stream fails for another reason', async () => {
    const stream = captureFollow()
    getModel.mockResolvedValue(running)
    render(Results, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(followRun).toHaveBeenCalled())

    stream.onError(new Error('Failed to fetch'))
    await stream.onDone()

    await screen.findByText(/Polling for completion/)
    expect(screen.queryByText('Re-run')).toBeNull()
  })

  it('stops following, not the run, when the page is left', async () => {
    const stream = captureFollow()
    getModel.mockResolvedValue(running)
    const { unmount } = render(Results, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(followRun).toHaveBeenCalled())

    unmount()
    expect(stream.abort).toHaveBeenCalled()
    expect(get(pipelineRunning)).toBe(false)
    // The abort ends the stream; that must not start polling a page that's gone.
    await stream.onDone()
    expect(getModel).toHaveBeenCalledTimes(1)
  })

  it('does not start polling when the page is left while the run end is being handled', async () => {
    const stream = captureFollow()
    let failRefresh
    getModel
      .mockResolvedValueOnce(running)
      .mockImplementationOnce(() => new Promise((_, reject) => { failRefresh = reject }))
    const setIntervalSpy = vi.spyOn(globalThis, 'setInterval')
    const { unmount } = render(Results, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(followRun).toHaveBeenCalled())

    const done = stream.onDone()
    unmount()
    failRefresh(new Error('Failed to fetch'))
    await done

    // waitFor polls with its own setInterval; Results polls every 3000ms.
    expect(setIntervalSpy.mock.calls.filter(([, ms]) => ms === 3000)).toHaveLength(0)
    setIntervalSpy.mockRestore()
  })
})

// BB-137: the wizard owns the run's stream and navigates here mid-run, so this
// page has to reload the model itself when pipelineRunning goes false.
describe('Results — opened from the wizard mid-run', () => {
  const running = { ...baseModel, status: 'in_progress' }
  const finished = { ...baseModel, gap_summaries: ['Missing auth coverage'] }

  it('reloads the model and its panels when the run ends', async () => {
    pipelineRunning.set(true)
    getModel.mockResolvedValueOnce(running).mockResolvedValue(finished)
    render(Results, { props: { params: { id: 'm1' } } })
    await screen.findByText('Payments Service')
    expect(followRun).not.toHaveBeenCalled()
    expect(getModelAssets).not.toHaveBeenCalled()

    pipelineRunning.set(false)

    await screen.findByText('Missing auth coverage')
    expect(screen.getByText('completed')).toBeInTheDocument()
    expect(getModel).toHaveBeenCalledTimes(2)
    expect(getModelAssets).toHaveBeenCalledWith('m1')
    expect(get(currentModel).status).toBe('completed')
  })

  it('follows the run when the model is still pending on arrival', async () => {
    pipelineRunning.set(true)
    getModel.mockResolvedValueOnce({ ...baseModel, status: 'pending' }).mockResolvedValue(finished)
    render(Results, { props: { params: { id: 'm1' } } })
    await screen.findByText('Payments Service')

    pipelineRunning.set(false)

    await screen.findByText('Missing auth coverage')
    expect(screen.getByText('completed')).toBeInTheDocument()
    expect(getModel).toHaveBeenCalledTimes(2)
  })

  it('reloads at once when the run ended while the model was loading', async () => {
    pipelineRunning.set(true)
    let releaseFirst
    getModel
      .mockImplementationOnce(() => new Promise((resolve) => { releaseFirst = () => resolve(running) }))
      .mockResolvedValue(finished)
    render(Results, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(getModel).toHaveBeenCalledTimes(1))

    pipelineRunning.set(false)
    releaseFirst()

    await screen.findByText('Missing auth coverage')
    expect(getModel).toHaveBeenCalledTimes(2)
    expect(getModelAssets).toHaveBeenCalledWith('m1')
  })

  it('does not reload a model that was navigated away from', async () => {
    pipelineRunning.set(true)
    const other = { ...baseModel, id: 'm2', title: 'Search Service' }
    getModel.mockImplementation(async (id) => (id === 'm2' ? other : running))
    const { rerender } = render(Results, { props: { params: { id: 'm1' } } })
    await screen.findByText('Payments Service')

    await rerender({ params: { id: 'm2' } })
    await screen.findByText('Search Service')
    pipelineRunning.set(false)
    await tick()

    expect(getModel.mock.calls.map(([id]) => id)).toEqual(['m1', 'm2'])
  })
})

describe('Results — status workflow actions', () => {
  it('shows "Send to review" for a completed model and transitions on click', async () => {
    const updated = { ...baseModel, status: 'in_review' }
    updateModel.mockResolvedValue(updated)
    render(Results, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByText('Send to review')).toBeInTheDocument())

    await fireEvent.click(screen.getByText('Send to review'))

    await waitFor(() => expect(updateModel).toHaveBeenCalledWith('m1', { status: 'in_review' }))
    await waitFor(() => expect(screen.getByText('in review')).toBeInTheDocument())
  })

  it('shows Approve/Back/Archive for an in_review model', async () => {
    getModel.mockResolvedValue({ ...baseModel, status: 'in_review' })
    render(Results, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByText('Approve')).toBeInTheDocument())
    expect(screen.getByText('Back to completed')).toBeInTheDocument()
    expect(screen.getByText('Archive')).toBeInTheDocument()
  })

  it('notifies on a failed status change', async () => {
    updateModel.mockRejectedValue(new Error('forbidden'))
    render(Results, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByText('Send to review')).toBeInTheDocument())

    await fireEvent.click(screen.getByText('Send to review'))

    await waitFor(() => expect(notify).toHaveBeenCalledWith('error', expect.stringContaining('forbidden')))
  })

  it('shows no status actions for a pending model', async () => {
    getModel.mockResolvedValue({ ...baseModel, status: 'pending' })
    render(Results, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByText('pending')).toBeInTheDocument())
    expect(screen.queryByText('Send to review')).toBeNull()
    expect(screen.queryByText('Approve')).toBeNull()
  })
})

describe('Results — versions (Phase 2 A5)', () => {
  const now = Date.now()
  const hoursAgo = (h) => new Date(now - h * 3600_000).toISOString()
  const VERSIONS = [
    { id: 'v3', number: 3, kind: 'run', run_id: 'r3', threat_count: 2, created_by: null, created_at: hoursAgo(2) },
    { id: 'v2', number: 2, kind: 'extract', run_id: 'r2', threat_count: 0, created_by: null, created_at: hoursAgo(30) },
  ]
  const SNAPSHOT = {
    threats: [
      { id: 't-old', name: 'Old token replay', status: 'approved', stride_category: 'Spoofing', dread_score: 8.2, description: 'Replay', mitigations: [] },
    ],
    assets: [{ id: 'a-old', name: 'Legacy DB', type: 'Asset', description: '' }],
    flows: [],
    trust_boundaries: [],
    gap_summaries: ['Missing repudiation coverage'],
    code_summary: null,
    usage_summary: null,
  }
  const DIFF = {
    summary: { base_count: 3, head_count: 4, added: 2, removed: 1, changed: 1, unchanged: 0 },
    threats: [],
    context: {
      assets: { added: [{}], removed: [], renamed: [{}], changed: [], unchanged: 2 },
      flows: { added: [], removed: [{}], renamed: [], changed: [], unchanged: 1 },
      trust_boundaries: { added: [], removed: [], renamed: [], changed: [], unchanged: 0 },
    },
  }

  function asOwner() {
    currentUser.set({ id: 'u1', is_admin: false })
    currentProject.set({ id: 'p1', name: 'P', member_role: 'owner' })
  }

  beforeEach(() => {
    listModelVersions.mockResolvedValue(VERSIONS)
    compareVersions.mockResolvedValue(DIFF)
    getModelVersion.mockResolvedValue({ ...VERSIONS[1], snapshot: SNAPSHOT })
  })

  it('lists the versions in the header picker, current selected, and puts a pick in the URL', async () => {
    render(Results, { props: { params: { id: 'm1' } } })
    const picker = await screen.findByTestId('version-picker')

    const labels = within(picker).getAllByRole('option').map((o) => o.textContent.trim())
    expect(labels).toEqual(['Current', 'v3 · run · 2h ago', 'v2 · extract · 1d ago'])
    expect(picker.value).toBe('')

    await fireEvent.change(picker, { target: { value: '2' } })
    expect(push).toHaveBeenCalledWith('/models/m1?version=2')
  })

  it('renders ?version=N read-only from the snapshot, even for an owner', async () => {
    asOwner()
    querystring.set('version=2')
    render(Results, { props: { params: { id: 'm1' } } })

    await screen.findByText('Old token replay')
    expect(getModelVersion).toHaveBeenCalledWith('m1', 2)
    expect(screen.getByTestId('version-banner')).toHaveTextContent(/viewing v2 · extract · 1d ago, a read-only snapshot/)
    expect(screen.getByTestId('version-picker').value).toBe('2')
    expect(screen.getByText('Legacy DB')).toBeInTheDocument()
    expect(screen.getByText('Missing repudiation coverage')).toBeInTheDocument()

    for (const hidden of ['Re-run', 'Edit Context', 'Review Threats', 'Send to review', 'Discussion']) {
      expect(screen.queryByText(hidden)).toBeNull()
    }
    expect(screen.queryByLabelText('Rename model')).toBeNull()
    expect(screen.queryByLabelText('Add a comment')).toBeNull()
    expect(screen.queryByTestId('version-delta')).toBeNull()
    expect(within(screen.getByTestId('snapshot-context')).queryByText('Edit')).toBeNull()

    await fireEvent.click(screen.getByText('Back to current'))
    expect(push).toHaveBeenCalledWith('/models/m1')
  })

  it('goes back to the current, editable view when the URL drops ?version', async () => {
    asOwner()
    querystring.set('version=2')
    render(Results, { props: { params: { id: 'm1' } } })
    await screen.findByText('Old token replay')

    querystring.set('')

    await waitFor(() => expect(screen.getByText('Re-run')).toBeInTheDocument())
    expect(screen.queryByTestId('version-banner')).toBeNull()
    expect(screen.queryByText('Old token replay')).toBeNull()
  })

  it('says so when the version does not exist', async () => {
    querystring.set('version=9')
    getModelVersion.mockRejectedValue(Object.assign(new Error('Model has no version 9'), { status: 404 }))
    render(Results, { props: { params: { id: 'm1' } } })

    expect(await screen.findByText('This model has no version 9.')).toBeInTheDocument()
    expect(screen.getByText('Back to current')).toBeInTheDocument()
  })

  it('shows what changed in the latest version since the one before, with links into the diff', async () => {
    render(Results, { props: { params: { id: 'm1' } } })
    const card = await screen.findByTestId('version-delta')

    expect(compareVersions).toHaveBeenCalledWith('m1', 2, 3)
    expect(card).toHaveTextContent('What changed in v3 since v2')
    expect(within(card).getByTestId('delta-added')).toHaveTextContent('+2')
    expect(within(card).getByTestId('delta-removed')).toHaveTextContent('−1')
    expect(within(card).getByTestId('delta-changed')).toHaveTextContent('~1')
    expect(within(card).getByTestId('delta-context')).toHaveTextContent('1 added · 1 removed · 1 renamed')
    expect(within(card).getByTestId('delta-added').getAttribute('href'))
      .toBe('/models/m1/diff?base_version=2&head_version=3&filter=added')
    expect(within(card).getByText('Open the diff →').getAttribute('href'))
      .toBe('/models/m1/diff?base_version=2&head_version=3')
    // Nothing carried (no carried_review on v3): the line stays hidden.
    expect(within(card).queryByTestId('delta-carried')).toBeNull()
  })

  it('says how many review decisions the latest run carried, and from which version', async () => {
    // v2 is an extract, so the run behind v3 carried from v1, not from the delta's base.
    listModelVersions.mockResolvedValue([
      { ...VERSIONS[0], carried_review: { from_version: 1, decisions: 4, matched: 6 } },
      VERSIONS[1],
    ])
    render(Results, { props: { params: { id: 'm1' } } })
    const card = await screen.findByTestId('version-delta')

    expect(card).toHaveTextContent('What changed in v3 since v2')
    expect(within(card).getByTestId('delta-carried')).toHaveTextContent('Carried 4 review decisions from v1.')
  })

  it('hides the carried line when the run matched threats but carried no decisions', async () => {
    listModelVersions.mockResolvedValue([
      { ...VERSIONS[0], carried_review: { from_version: 1, decisions: 0, matched: 6 } },
      VERSIONS[1],
    ])
    render(Results, { props: { params: { id: 'm1' } } })
    const card = await screen.findByTestId('version-delta')

    expect(within(card).queryByTestId('delta-carried')).toBeNull()
  })

  it('shows no delta card for a model with a single version', async () => {
    listModelVersions.mockResolvedValue([VERSIONS[0]])
    render(Results, { props: { params: { id: 'm1' } } })
    await screen.findByTestId('version-picker')
    await tick()

    expect(compareVersions).not.toHaveBeenCalled()
    expect(screen.queryByTestId('version-delta')).toBeNull()
  })

  it('works without versions when the list fails to load', async () => {
    listModelVersions.mockRejectedValue(new Error('boom'))
    render(Results, { props: { params: { id: 'm1' } } })
    await screen.findByText('Payments Service')
    await tick()

    expect(screen.queryByTestId('version-picker')).toBeNull()
    expect(notify).not.toHaveBeenCalled()
  })
})

describe('Results — role gating (BB-62)', () => {
  function asRole(role) {
    currentUser.set({ id: 'u1', is_admin: false })
    currentProject.set({ id: 'p1', name: 'P', member_role: role })
  }

  it('hides Re-run, Edit Context and the status buttons from a viewer', async () => {
    asRole('viewer')
    render(Results, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByText('Review Threats')).toBeInTheDocument())

    expect(screen.queryByText('Re-run')).toBeNull()
    expect(screen.queryByText('Edit Context')).toBeNull()
    expect(screen.queryByText('Send to review')).toBeNull()
  })

  it('hides the in_review status buttons from a viewer', async () => {
    asRole('viewer')
    getModel.mockResolvedValue({ ...baseModel, status: 'in_review' })
    render(Results, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByText('in review')).toBeInTheDocument())

    expect(screen.queryByText('Approve')).toBeNull()
    expect(screen.queryByText('Back to completed')).toBeNull()
    expect(screen.queryByText('Archive')).toBeNull()
  })

  it.each(['owner', 'editor'])('shows them to an %s', async role => {
    asRole(role)
    render(Results, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByText('Re-run')).toBeInTheDocument())

    expect(screen.getByText('Edit Context')).toBeInTheDocument()
    expect(screen.getByText('Send to review')).toBeInTheDocument()
  })
})

describe('Results — rename (BB-144)', () => {
  async function openRename() {
    render(Results, { props: { params: { id: 'm1' } } })
    await fireEvent.click(await screen.findByRole('button', { name: 'Rename model' }))
    return screen.getByRole('textbox', { name: 'Model title' })
  }

  it('saves a new title on Enter', async () => {
    updateModel.mockResolvedValue({ ...baseModel, title: 'Checkout Service' })
    const input = await openRename()
    expect(input.value).toBe('Payments Service')

    await fireEvent.input(input, { target: { value: '  Checkout Service ' } })
    await fireEvent.keyDown(input, { key: 'Enter' })

    await waitFor(() => expect(updateModel).toHaveBeenCalledWith('m1', { title: 'Checkout Service' }))
    expect(await screen.findByRole('heading', { name: 'Checkout Service' })).toBeInTheDocument()
    expect(screen.queryByRole('textbox', { name: 'Model title' })).toBeNull()
    expect(get(currentModel).title).toBe('Checkout Service')
  })

  it('cancels on Escape without saving', async () => {
    const input = await openRename()
    await fireEvent.input(input, { target: { value: 'Something else' } })
    await fireEvent.keyDown(input, { key: 'Escape' })

    expect(screen.queryByRole('textbox', { name: 'Model title' })).toBeNull()
    expect(screen.getByRole('heading', { name: 'Payments Service' })).toBeInTheDocument()
    expect(updateModel).not.toHaveBeenCalled()
  })

  it('rejects an empty title', async () => {
    const input = await openRename()
    await fireEvent.input(input, { target: { value: '   ' } })
    await fireEvent.keyDown(input, { key: 'Enter' })

    expect(screen.getByRole('alert')).toHaveTextContent('can’t be empty')
    expect(updateModel).not.toHaveBeenCalled()
    expect(screen.getByRole('textbox', { name: 'Model title' })).toBeInTheDocument()
  })

  it('keeps the edit open and shows the error when the save fails', async () => {
    updateModel.mockRejectedValue(new Error('title: too long'))
    const input = await openRename()
    await fireEvent.input(input, { target: { value: 'New name' } })
    await fireEvent.keyDown(input, { key: 'Enter' })

    await waitFor(() => expect(screen.getByRole('alert')).toHaveTextContent('title: too long'))
    expect(screen.getByRole('textbox', { name: 'Model title' })).toBeInTheDocument()
  })

  it('is not offered to a viewer', async () => {
    currentUser.set({ id: 'u1', is_admin: false })
    currentProject.set({ id: 'p1', name: 'P', member_role: 'viewer' })
    render(Results, { props: { params: { id: 'm1' } } })
    await screen.findByRole('heading', { name: 'Payments Service' })
    expect(screen.queryByRole('button', { name: 'Rename model' })).toBeNull()
  })

  it('is disabled while a run is going', async () => {
    getModel.mockResolvedValue({ ...baseModel, status: 'in_progress' })
    render(Results, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(get(pipelineRunning)).toBe(true))
    expect(screen.getByRole('button', { name: 'Rename model' })).toBeDisabled()
  })

  it('locks an open edit when a run starts', async () => {
    const input = await openRename()
    await fireEvent.input(input, { target: { value: 'New name' } })
    pipelineRunning.set(true)
    await tick()

    expect(input).toBeDisabled()
    await fireEvent.keyDown(input, { key: 'Enter' })
    expect(updateModel).not.toHaveBeenCalled()
  })
})

describe('Results — plural counts (BB-65)', () => {
  it('says "1 Threat", not "1 Threats"', async () => {
    getModel.mockResolvedValue({ ...baseModel, threats: [{ id: 't1', name: 'Only one' }] })
    render(Results, { props: { params: { id: 'm1' } } })
    expect(await screen.findByText('1 Threat')).toBeInTheDocument()
  })
})

describe('Results — threats and resource panels', () => {
  it('shows the threat summary with up to 5 threats and a "+N more" line', async () => {
    const many = Array.from({ length: 7 }, (_, i) => ({ id: `t${i}`, name: `Threat ${i}`, stride_category: 'Spoofing' }))
    getModel.mockResolvedValue({ ...baseModel, threats: many })
    render(Results, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByText('7 Threats')).toBeInTheDocument())
    expect(screen.getByText('Threat 0')).toBeInTheDocument()
    expect(screen.queryByText('Threat 6')).toBeNull()
    expect(screen.getByText('+2 more')).toBeInTheDocument()
  })

  it('does not show the threat summary when there are no threats', async () => {
    render(Results, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByText('Payments Service')).toBeInTheDocument())
    expect(screen.queryByText(/^\d+ Threats$/)).toBeNull()
  })

  it('renders empty-state labels for assets, flows, and trust boundaries', async () => {
    render(Results, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByText('No assets yet.')).toBeInTheDocument())
    expect(screen.getByText('No data flows yet.')).toBeInTheDocument()
    expect(screen.getByText('No trust boundaries yet.')).toBeInTheDocument()
  })

  it('shows the gap-satisfied message when threats exist but there are no gap summaries', async () => {
    getModel.mockResolvedValue({ ...baseModel, threats: [{ id: 't1', name: 'X' }], gap_summaries: [] })
    render(Results, { props: { params: { id: 'm1' } } })
    await waitFor(() =>
      expect(screen.getByText(/coverage was sufficient after iteration 1/)).toBeInTheDocument()
    )
  })

  it("says gap analysis didn't run on a rules-only run (BB-131)", async () => {
    getModel.mockResolvedValue({
      ...baseModel,
      threats: [{ id: 't1', name: 'X' }],
      gap_summaries: [],
      usage: { stopped_reason: 'provider_offline' },
    })
    render(Results, { props: { params: { id: 'm1' } } })
    await waitFor(() =>
      expect(screen.getByText("Gap analysis didn't run (rule engine only).")).toBeInTheDocument()
    )
    expect(screen.queryByText(/coverage was sufficient/)).toBeNull()
  })

  it('renders per-iteration gap analysis when gap_summaries are present', async () => {
    getModel.mockResolvedValue({ ...baseModel, gap_summaries: ['Missing auth coverage', 'Missing DoS coverage'] })
    render(Results, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByText('Missing auth coverage')).toBeInTheDocument())
    expect(screen.getByText('Missing DoS coverage')).toBeInTheDocument()
  })
})

describe('Results — code analysis panel', () => {
  it('renders code analysis when the model has a code_summary', async () => {
    getModel.mockResolvedValue({
      ...baseModel,
      code_summary: {
        tech_stack: ['Python', 'FastAPI'],
        auth_patterns: ['JWT'],
        entry_points: ['GET /api/models'],
        security_observations: ['CRITICAL: hardcoded secret'],
      },
    })
    render(Results, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByText('Code Analysis')).toBeInTheDocument())
    expect(screen.getByText('Python')).toBeInTheDocument()
    expect(screen.getByText('JWT')).toBeInTheDocument()
    expect(screen.getByText('/api/models')).toBeInTheDocument()
    expect(screen.getByText('CRITICAL: hardcoded secret')).toBeInTheDocument()
  })

  it('omits the code analysis panel when there is no code_summary', async () => {
    render(Results, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByText('Payments Service')).toBeInTheDocument())
    expect(screen.queryByText('Code Analysis')).toBeNull()
  })
})

describe('Results — run summary panel', () => {
  // Persisted fallback (threat_models.usage_summary, exposed as model.usage) —
  // the realistic case, since onMount clears pipelineEvents unless a pipeline
  // is actively streaming, so a page reload after completion has none.
  it('renders per-model token totals and the fast-model share from the persisted model', async () => {
    getModel.mockResolvedValue({
      ...baseModel,
      usage: {
        by_model: [
          { model: 'claude-sonnet-5', calls: 2, total_tokens: 300 },
          { model: 'claude-haiku-4-5', calls: 2, total_tokens: 120 },
        ],
        total_tokens: 420,
        fast_model: 'claude-haiku-4-5',
        fast_model_share: 0.2857,
      },
    })
    render(Results, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByText('Run Summary')).toBeInTheDocument())
    expect(screen.getByText('claude-sonnet-5')).toBeInTheDocument()
    expect(screen.getByText('claude-haiku-4-5')).toBeInTheDocument()
    expect(screen.getByText('300 tokens · 2 calls')).toBeInTheDocument()
    expect(screen.getByText('420 tokens')).toBeInTheDocument()
    expect(screen.getByText('29% of tokens served by claude-haiku-4-5')).toBeInTheDocument()
  })

  it('shows why the run stopped and what the coverage guard did, from the persisted model', async () => {
    getModel.mockResolvedValue({
      ...baseModel,
      usage: {
        by_model: [{ model: 'claude-sonnet-5', calls: 4, total_tokens: 600 }],
        total_tokens: 600,
        stopped_reason: 'gap_satisfied',
        coverage_guard: {
          triggered: true,
          iteration: 1,
          targeted: ['Tampering'],
          still_empty: ['Tampering'],
          na_maestro: ['Privacy'],
          unknown_maestro: false,
        },
      },
    })
    render(Results, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByTestId('run-coverage')).toBeInTheDocument())
    const panel = screen.getByTestId('run-coverage')
    expect(panel).toHaveTextContent('Stopped: gap analysis satisfied')
    expect(panel).toHaveTextContent('Coverage guard overrode the stop at iteration 1 for Tampering')
    expect(panel).toHaveTextContent('No LLM threats: Tampering after a targeted pass')
    expect(panel).toHaveTextContent('MAESTRO N/A (no matching component): Privacy')
  })

  // Saved runs keep the tag-based na_maestro list; the panel below is computed
  // from the threats, so the summary must not list what the panel shows covered.
  it('drops a MAESTRO N/A category that the coverage panel shows as covered', async () => {
    getModel.mockResolvedValue({
      ...baseModel,
      usage: {
        by_model: [{ model: 'claude-sonnet-5', calls: 4, total_tokens: 600 }],
        total_tokens: 600,
        coverage_guard: {
          triggered: false,
          still_empty: [],
          na_maestro: ['Privacy', 'Supply Chain', 'Fairness'],
          unknown_maestro: false,
        },
      },
    })
    getMaestroCoverage.mockResolvedValue({
      assessed: true,
      categories: [
        { category: 'Privacy', status: 'covered', threats: 2 },
        { category: 'Supply Chain', status: 'covered', threats: 1 },
        { category: 'Fairness', status: 'na', threats: 0 },
      ],
    })
    render(Results, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByTestId('run-coverage')).toBeInTheDocument())
    const panel = screen.getByTestId('run-coverage')
    await waitFor(() => expect(panel).toHaveTextContent('MAESTRO N/A (no matching component): Fairness'))
    expect(panel).not.toHaveTextContent('Privacy')
    expect(panel).not.toHaveTextContent('Supply Chain')
  })

  it('shows no N/A line when every listed category is covered', async () => {
    getModel.mockResolvedValue({
      ...baseModel,
      usage: {
        by_model: [{ model: 'claude-sonnet-5', calls: 4, total_tokens: 600 }],
        total_tokens: 600,
        coverage_guard: { triggered: false, still_empty: [], na_maestro: ['Privacy'], unknown_maestro: false },
        stopped_reason: 'max_iterations',
      },
    })
    getMaestroCoverage.mockResolvedValue({
      assessed: true,
      categories: [{ category: 'Privacy', status: 'covered', threats: 1 }],
    })
    render(Results, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByTestId('run-coverage')).toBeInTheDocument())
    await waitFor(() => expect(getMaestroCoverage).toHaveBeenCalled())
    await waitFor(() => expect(screen.queryByText(/MAESTRO N\/A/)).toBeNull())
  })

  it('says MAESTRO applicability is unknown when no component matched a rule', async () => {
    getModel.mockResolvedValue({
      ...baseModel,
      usage: {
        by_model: [{ model: 'claude-sonnet-5', calls: 4, total_tokens: 600 }],
        total_tokens: 600,
        coverage_guard: { triggered: false, still_empty: [], na_maestro: [], unknown_maestro: true },
      },
    })
    render(Results, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByTestId('run-coverage')).toBeInTheDocument())
    expect(screen.getByTestId('run-coverage')).toHaveTextContent('not assessed')
    expect(screen.queryByText(/overrode the stop/)).toBeNull()
  })

  it('has no coverage block for a model saved before the field existed', async () => {
    getModel.mockResolvedValue({
      ...baseModel,
      usage: { by_model: [{ model: 'claude-sonnet-5', calls: 4, total_tokens: 600 }], total_tokens: 600 },
    })
    render(Results, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByText('Run Summary')).toBeInTheDocument())
    expect(screen.queryByTestId('run-coverage')).toBeNull()
  })

  it('omits the fast-model line when the run used no distinct fast model', async () => {
    getModel.mockResolvedValue({
      ...baseModel,
      usage: {
        by_model: [{ model: 'claude-sonnet-5', calls: 4, total_tokens: 600 }],
        total_tokens: 600,
        fast_model: null,
        fast_model_share: null,
      },
    })
    render(Results, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByText('Run Summary')).toBeInTheDocument())
    expect(screen.queryByText(/served by/)).toBeNull()
  })

  it('lists per-step rows with the token split and marks fast-model steps', async () => {
    getModel.mockResolvedValue({
      ...baseModel,
      usage: {
        steps: [
          {
            step: 'summarize', iteration: 0, status: 'completed', provider: 'anthropic',
            model: 'claude-sonnet-5', duration_ms: 900,
            usage: [{ model: 'claude-sonnet-5', input_tokens: 101, output_tokens: 22, cache_read_tokens: 303, cache_write_tokens: 44, total_tokens: 470 }],
          },
          {
            step: 'extract_assets', iteration: 0, status: 'completed', provider: 'anthropic',
            model: 'claude-haiku-4-5', duration_ms: 400,
            usage: [{ model: 'claude-haiku-4-5', input_tokens: 55, output_tokens: 66, cache_read_tokens: 0, cache_write_tokens: 0, total_tokens: 121 }],
          },
        ],
        by_model: [
          { model: 'claude-sonnet-5', calls: 1, total_tokens: 470 },
          { model: 'claude-haiku-4-5', calls: 1, total_tokens: 121 },
        ],
        total_tokens: 591,
        fast_model: 'claude-haiku-4-5',
        fast_model_share: 0.2047,
        fast_routing_disabled: false,
      },
    })
    render(Results, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByText('By step (2)')).toBeInTheDocument())

    const summarizeRow = screen.getByText('summarize').closest('tr')
    for (const value of ['101', '22', '303', '44']) {
      expect(within(summarizeRow).getByText(value)).toBeInTheDocument()
    }
    expect(within(summarizeRow).queryByText('fast')).toBeNull()

    const assetsRow = screen.getByText('extract_assets').closest('tr')
    expect(within(assetsRow).getByText('fast')).toBeInTheDocument()
    expect(within(assetsRow).getByText('55')).toBeInTheDocument()
    expect(screen.queryByText(/fast routing disabled/)).toBeNull()
  })

  it('flags a run where fast routing was disabled mid-run', async () => {
    getModel.mockResolvedValue({
      ...baseModel,
      usage: {
        steps: [],
        by_model: [{ model: 'claude-sonnet-5', calls: 4, total_tokens: 600 }],
        total_tokens: 600,
        fast_model: 'claude-haiku-4-5',
        fast_model_share: 0,
        fast_routing_disabled: true,
      },
    })
    render(Results, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByText('fast routing disabled mid-run')).toBeInTheDocument())
  })

  it('omits the per-step section for summaries saved without steps', async () => {
    getModel.mockResolvedValue({
      ...baseModel,
      usage: { by_model: [{ model: 'claude-sonnet-5', calls: 4, total_tokens: 600 }], total_tokens: 600 },
    })
    render(Results, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByText('Run Summary')).toBeInTheDocument())
    expect(screen.queryByText(/By step/)).toBeNull()
  })

  it('omits the run summary panel when the model has no usage data', async () => {
    render(Results, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByText('Payments Service')).toBeInTheDocument())
    expect(screen.queryByText('Run Summary')).toBeNull()
  })

  it('prefers the live complete event over the persisted model when both are present', async () => {
    getModel.mockResolvedValue({
      ...baseModel,
      usage: { by_model: [{ model: 'stale-model', calls: 1, total_tokens: 1 }], total_tokens: 1 },
    })
    // onMount clears pipelineEvents unless a pipeline is already streaming —
    // mark one as running so the seeded event below survives mount.
    pipelineRunning.set(true)
    pipelineEvents.set([
      {
        step: 'complete',
        status: 'completed',
        data: {
          usage: {
            by_model: [{ model: 'live-model', calls: 1, total_tokens: 50 }],
            total_tokens: 50,
          },
        },
      },
    ])
    render(Results, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByText('Run Summary')).toBeInTheDocument())
    expect(screen.getByText('live-model')).toBeInTheDocument()
    expect(screen.queryByText('stale-model')).toBeNull()
  })
})

// BB-129: a run or extraction started elsewhere, or one the status doesn't show.
describe('Results — a run it did not start', () => {
  const extracting = { kind: 'extract', started_at: '2026-11-19T10:00:00Z' }

  it('follows an extraction in flight although the model says completed', async () => {
    getModel.mockResolvedValue({ ...baseModel, threats: [{ id: 't1', name: 'Old threat' }], active_run: extracting })
    render(Results, { props: { params: { id: 'm1' } } })

    await waitFor(() => expect(followRun).toHaveBeenCalledWith('m1', expect.any(Function), expect.any(Function), expect.any(Function)))
    expect(get(pipelineRunning)).toBe(true)
    // The progress panel replaces the threat summary and its stale count.
    expect(screen.getByText('Pipeline')).toBeInTheDocument()
    expect(screen.queryByText('1 Threat')).toBeNull()
  })

  it('attaches when a check finds a run started elsewhere', async () => {
    render(Results, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByText('Payments Service')).toBeInTheDocument())
    expect(followRun).not.toHaveBeenCalled()
    getActiveRun.mockResolvedValue({ active_run: { kind: 'run', started_at: '2026-11-19T10:00:00Z' } })

    document.dispatchEvent(new Event('visibilitychange'))

    await waitFor(() => expect(followRun).toHaveBeenCalledTimes(1))
    expect(get(pipelineRunning)).toBe(true)
  })

  it('does not check while it is already following a run', async () => {
    getModel.mockResolvedValue({ ...baseModel, status: 'in_progress' })
    render(Results, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(followRun).toHaveBeenCalledTimes(1))
    getActiveRun.mockResolvedValue({ active_run: { kind: 'run', started_at: '2026-11-19T10:00:00Z' } })

    document.dispatchEvent(new Event('visibilitychange'))
    await tick()

    expect(getActiveRun).not.toHaveBeenCalled()
    expect(followRun).toHaveBeenCalledTimes(1)
  })
})
