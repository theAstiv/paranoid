import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, fireEvent, waitFor } from '@testing-library/svelte'
import ModelDiff from './ModelDiff.svelte'

vi.mock('svelte-spa-router', () => ({
  link: () => ({ destroy: () => {} }),
}))

vi.mock('../lib/api.js', () => ({
  getModel: vi.fn(),
  listModels: vi.fn(),
  compareModels: vi.fn(),
}))

vi.mock('../lib/stores.js', async (importOriginal) => {
  const actual = await importOriginal()
  return { ...actual, notify: vi.fn() }
})

import { getModel, listModels, compareModels } from '../lib/api.js'

const t = (id, name) => ({ id, name, target: 'API', dread_score: 5 })

beforeEach(() => {
  vi.clearAllMocks()
  getModel.mockResolvedValue({ id: 'head', title: 'Head model' })
  listModels.mockResolvedValue([
    { id: 'head', title: 'Head model', framework: 'STRIDE', status: 'completed' },
    { id: 'base', title: 'Base model', framework: 'STRIDE', status: 'completed' },
  ])
  compareModels.mockResolvedValue({
    summary: { added: 1, removed: 1, changed: 0, unchanged: 0 },
    threats: [
      { status: 'added', head: t('t1', 'New threat'), base: null },
      { status: 'removed', head: null, base: t('t2', 'Old threat') },
    ],
  })
})

async function runDiff() {
  render(ModelDiff, { props: { params: { id: 'head' } } })
  await waitFor(() => expect(screen.getByRole('option', { name: /Base model/ })).toBeInTheDocument())
  await fireEvent.change(screen.getByLabelText('Compare against'), { target: { value: 'base' } })
  await fireEvent.click(screen.getByRole('button', { name: 'Compare' }))
  await waitFor(() => expect(screen.getByText('New threat')).toBeInTheDocument())
}

describe('ModelDiff — filter tabs', () => {
  it('filters the threat list by change kind', async () => {
    await runDiff()
    await fireEvent.click(screen.getByRole('button', { name: /^Added/ }))
    expect(screen.getByText('New threat')).toBeInTheDocument()
    expect(screen.queryByText('Old threat')).toBeNull()
  })

  // BB-106: the active filter is announced and check-marked, not just filled.
  it('marks only the active filter with aria-pressed and a check', async () => {
    await runDiff()
    const all = screen.getByRole('button', { name: /^All/ })
    const removed = screen.getByRole('button', { name: /^Removed/ })
    expect(all).toHaveAttribute('aria-pressed', 'true')
    expect(all.querySelector('[data-selected-mark]')).not.toBeNull()
    expect(removed).toHaveAttribute('aria-pressed', 'false')
    expect(removed.querySelector('[data-selected-mark]')).toBeNull()

    await fireEvent.click(removed)
    expect(removed).toHaveAttribute('aria-pressed', 'true')
    expect(removed.querySelector('[data-selected-mark]')).not.toBeNull()
    expect(all).toHaveAttribute('aria-pressed', 'false')
    expect(all.querySelector('[data-selected-mark]')).toBeNull()
  })
})
