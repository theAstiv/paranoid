import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, fireEvent, waitFor, within } from '@testing-library/svelte'
import ModelDiff from './ModelDiff.svelte'

vi.mock('svelte-spa-router', async () => {
  const { writable } = await import('svelte/store')
  return {
    link: () => ({ destroy: () => {} }),
    querystring: writable(''),
  }
})

vi.mock('../lib/api.js', () => ({
  getModel: vi.fn(),
  listModels: vi.fn(),
  compareModels: vi.fn(),
  listModelVersions: vi.fn(),
  compareVersions: vi.fn(),
}))

vi.mock('../lib/stores.js', async (importOriginal) => {
  const actual = await importOriginal()
  return { ...actual, notify: vi.fn() }
})

import { querystring } from 'svelte-spa-router'
import { getModel, listModels, compareModels, listModelVersions, compareVersions } from '../lib/api.js'
import { notify } from '../lib/stores.js'

const HEAD = { id: 'm1', title: 'Payments Service', status: 'completed', framework: 'STRIDE' }
const now = Date.now()
const VERSIONS = [
  { number: 3, kind: 'run', created_at: new Date(now - 2 * 3600_000).toISOString() },
  { number: 2, kind: 'run', created_at: new Date(now - 5 * 3600_000).toISOString() },
  { number: 1, kind: 'imported', created_at: new Date(now - 72 * 3600_000).toISOString() },
]
const threat = (name, extra = {}) => ({ name, target: 'API', description: `${name} desc`, stride_category: 'Spoofing', ...extra })
const VERSION_DIFF = {
  model_id: 'm1',
  base_version: 2,
  head_version: 3,
  summary: { base_count: 2, head_count: 2, added: 1, removed: 1, changed: 0, unchanged: 1 },
  threats: [
    { status: 'added', head: threat('New SSRF'), base: null },
    { status: 'removed', head: null, base: threat('Old replay') },
    { status: 'unchanged', head: threat('Kept'), base: threat('Kept') },
  ],
  context: {
    assets: {
      added: [{ name: 'Queue' }], removed: [],
      renamed: [{ base: { name: 'DB' }, head: { name: 'Orders DB' } }], changed: [], unchanged: 1,
    },
    flows: { added: [], removed: [{ source_entity: 'API', target_entity: 'Cache' }], renamed: [], changed: [], unchanged: 0 },
    trust_boundaries: { added: [], removed: [], renamed: [], changed: [], unchanged: 0 },
  },
}

beforeEach(() => {
  vi.clearAllMocks()
  querystring.set('')
  getModel.mockResolvedValue(HEAD)
  listModelVersions.mockResolvedValue(VERSIONS)
  listModels.mockResolvedValue([
    HEAD,
    { id: 'm2', title: 'Search Service', status: 'completed', framework: 'STRIDE' },
  ])
  compareVersions.mockResolvedValue(VERSION_DIFF)
  compareModels.mockResolvedValue({
    summary: { added: 0, removed: 0, changed: 0, unchanged: 1 },
    threats: [{ status: 'unchanged', head: threat('Kept'), base: threat('Kept') }],
  })
})

describe('ModelDiff — version mode', () => {
  it('defaults to an earlier version, latest run against the one before, without loading other models', async () => {
    render(ModelDiff, { props: { params: { id: 'm1' } } })

    const from = await screen.findByLabelText('From')
    expect(from.value).toBe('2')
    expect(screen.getByLabelText('To').value).toBe('3')
    expect(screen.getByRole('button', { name: 'An earlier version of this model' }))
      .toHaveAttribute('aria-pressed', 'true')
    expect(listModels).not.toHaveBeenCalled()

    await fireEvent.click(screen.getByRole('button', { name: 'Compare' }))

    await waitFor(() => expect(compareVersions).toHaveBeenCalledWith('m1', 2, 3))
    expect(await screen.findByText('New SSRF')).toBeInTheDocument()
    const context = screen.getByTestId('context-diff')
    expect(context).toHaveTextContent('v2 → v3')
    expect(within(context).getByText('Queue')).toBeInTheDocument()
    expect(within(context).getByText('DB renamed to Orders DB')).toBeInTheDocument()
    expect(within(context).getByText('API → Cache')).toBeInTheDocument()
  })

  it('compares against current when picked', async () => {
    render(ModelDiff, { props: { params: { id: 'm1' } } })
    const to = await screen.findByLabelText('To')

    await fireEvent.change(to, { target: { value: 'current' } })
    await fireEvent.click(screen.getByRole('button', { name: 'Compare' }))

    await waitFor(() => expect(compareVersions).toHaveBeenCalledWith('m1', 2, 'current'))
  })

  it('runs the diff from the URL the Results delta card links to, with its filter', async () => {
    querystring.set('base_version=1&head_version=current&filter=added')
    render(ModelDiff, { props: { params: { id: 'm1' } } })

    await waitFor(() => expect(compareVersions).toHaveBeenCalledWith('m1', 1, 'current'))
    expect(await screen.findByText('New SSRF')).toBeInTheDocument()
    // The 'added' filter is applied: the removed and unchanged threats are not listed.
    expect(screen.queryByText('Old replay')).toBeNull()
    expect(screen.queryByText('Kept')).toBeNull()
  })

  it('will not compare a version with itself', async () => {
    render(ModelDiff, { props: { params: { id: 'm1' } } })
    const to = await screen.findByLabelText('To')

    await fireEvent.change(to, { target: { value: '2' } })

    expect(screen.getByRole('button', { name: 'Compare' })).toBeDisabled()
    expect(screen.getByText('Pick two different versions.')).toBeInTheDocument()
  })

  it('reports a refused diff (a run in progress) instead of showing results', async () => {
    compareVersions.mockRejectedValue(Object.assign(new Error('This model has a run in progress.'), { status: 409 }))
    querystring.set('base_version=2&head_version=current')
    render(ModelDiff, { props: { params: { id: 'm1' } } })

    await waitFor(() => expect(notify).toHaveBeenCalledWith('error', 'Diff failed: This model has a run in progress.'))
    expect(screen.queryByTestId('context-diff')).toBeNull()
  })
})

describe('ModelDiff — model mode', () => {
  it('switches to another model, loads the list then, and diffs against it', async () => {
    render(ModelDiff, { props: { params: { id: 'm1' } } })
    await screen.findByLabelText('From')

    await fireEvent.click(screen.getByRole('button', { name: 'Another model' }))
    const select = await screen.findByLabelText('Compare against')
    expect(listModels).toHaveBeenCalledWith({ limit: 50 })
    await waitFor(() => expect(within(select).getByText(/Search Service/)).toBeInTheDocument())
    // This model itself is not offered as its own base.
    expect(within(select).queryByText(/Payments Service/)).toBeNull()

    await fireEvent.change(select, { target: { value: 'm2' } })
    await fireEvent.click(screen.getByRole('button', { name: 'Compare' }))

    await waitFor(() => expect(compareModels).toHaveBeenCalledWith('m1', 'm2'))
    expect(compareVersions).not.toHaveBeenCalled()
    expect(screen.queryByTestId('context-diff')).toBeNull()
  })

  it('starts in model mode, with the version option disabled, when there are no versions', async () => {
    listModelVersions.mockResolvedValue([])
    render(ModelDiff, { props: { params: { id: 'm1' } } })

    expect(await screen.findByLabelText('Compare against')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'An earlier version of this model' })).toBeDisabled()
  })
})
