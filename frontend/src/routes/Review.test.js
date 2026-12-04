import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { render, screen, fireEvent, waitFor, within } from '@testing-library/svelte'
import { tick } from 'svelte'
import { get } from 'svelte/store'
import Review from './Review.svelte'
import { ANNOUNCE_DELAY_MS } from '../lib/announce.js'

vi.mock('svelte-spa-router', () => ({
  link: () => ({ destroy: () => {} }),
}))

vi.mock('../lib/api.js', () => ({
  getModel: vi.fn(),
  getModelThreats: vi.fn(),
  updateThreat: vi.fn(),
  bulkUpdateThreatStatus: vi.fn(),
  getCommentCounts: vi.fn(),
  exportUrl: vi.fn(() => '/api/export/x'),
  getActiveRun: vi.fn(),
  followRun: vi.fn(() => vi.fn()),
}))

vi.mock('../lib/stores.js', async (importOriginal) => {
  const actual = await importOriginal()
  return { ...actual, notify: vi.fn() }
})

import { getModel, getModelThreats, updateThreat, bulkUpdateThreatStatus, getCommentCounts, getActiveRun, followRun } from '../lib/api.js'
import { notify, threats, currentModel, currentProject, currentUser } from '../lib/stores.js'

function threat(overrides = {}) {
  return {
    id: 't1',
    name: 'SQL Injection',
    description: 'desc',
    stride_category: 'Tampering',
    status: 'pending',
    ...overrides,
  }
}

beforeEach(() => {
  vi.clearAllMocks()
  threats.set([])
  currentModel.set(null)
  currentProject.set(null)
  currentUser.set(null)
  getModel.mockResolvedValue({ id: 'm1', title: 'Fetched Model', scoring_method: 'dread' })
  getModelThreats.mockResolvedValue([])
  updateThreat.mockResolvedValue({})
  bulkUpdateThreatStatus.mockResolvedValue({ updated: 0 })
  getCommentCounts.mockResolvedValue([])
  getActiveRun.mockResolvedValue({ active_run: null })
  followRun.mockReturnValue(vi.fn())
})

describe('Review — loading', () => {
  it('loads threats on mount', async () => {
    render(Review, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(getModelThreats).toHaveBeenCalledWith('m1'))
  })

  it('notifies on load failure', async () => {
    getModelThreats.mockRejectedValue(new Error('boom'))
    render(Review, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(notify).toHaveBeenCalledWith('error', expect.stringContaining('boom')))
  })

  it('shows an empty state when there are no threats', async () => {
    render(Review, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByText('No threats.')).toBeInTheDocument())
  })

  it('shows the current model title when set', async () => {
    currentModel.set({ id: 'm1', title: 'Payments Service' })
    render(Review, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByText('Payments Service')).toBeInTheDocument())
  })

  it('fetches the model when currentModel is unset (e.g. a direct page load)', async () => {
    render(Review, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(getModel).toHaveBeenCalledWith('m1'))
    await waitFor(() => expect(screen.getByText('Fetched Model')).toBeInTheDocument())
  })

  it('fetches the model when currentModel is for a different model', async () => {
    currentModel.set({ id: 'other-model', title: 'Stale' })
    render(Review, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(getModel).toHaveBeenCalledWith('m1'))
  })

  it('does not re-fetch the model when currentModel already matches', async () => {
    currentModel.set({ id: 'm1', title: 'Payments Service' })
    render(Review, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(getModelThreats).toHaveBeenCalled())
    expect(getModel).not.toHaveBeenCalled()
  })

  it('still loads the threat list when the model fetch fails, falling back to dread gating', async () => {
    getModel.mockRejectedValue(new Error('model fetch boom'))
    getModelThreats.mockResolvedValue([
      threat({
        id: 't1', name: 'Scored',
        dread_damage: 8, dread_reproducibility: 6, dread_exploitability: 7,
        dread_affected_users: 5, dread_discoverability: 4,
        cvss_score: 9.8, cvss_severity: 'critical',
      }),
    ])
    render(Review, { props: { params: { id: 'm1' } } })

    // The threat list load must not be dragged down by the failed model fetch.
    await waitFor(() => expect(screen.getByText('Scored')).toBeInTheDocument())
    expect(notify).not.toHaveBeenCalledWith('error', expect.stringContaining('model fetch boom'))
    // No scoring_method known -> falls back to 'dread', not "show everything".
    expect(screen.getByRole('button', { name: /DREAD 6/ })).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /CVSS/ })).toBeNull()
  })
})

describe('Review — scoring method gating', () => {
  it('passes the model scoring_method through to ThreatCard (dread-only hides CVSS)', async () => {
    currentModel.set({ id: 'm1', title: 'X', scoring_method: 'dread' })
    getModelThreats.mockResolvedValue([
      threat({
        id: 't1', name: 'Scored',
        dread_damage: 8, dread_reproducibility: 6, dread_exploitability: 7,
        dread_affected_users: 5, dread_discoverability: 4,
        cvss_score: 9.8, cvss_severity: 'critical', cvss_vector: 'AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
      }),
    ])
    render(Review, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByText('Scored')).toBeInTheDocument())

    expect(screen.getByRole('button', { name: /DREAD 6/ })).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /CVSS/ })).toBeNull()
  })

  it('passes the model scoring_method through to ThreatCard (cvss-only hides DREAD)', async () => {
    currentModel.set({ id: 'm1', title: 'X', scoring_method: 'cvss' })
    getModelThreats.mockResolvedValue([
      threat({
        id: 't1', name: 'Scored',
        dread_damage: 8, dread_reproducibility: 6, dread_exploitability: 7,
        dread_affected_users: 5, dread_discoverability: 4,
        cvss_score: 9.8, cvss_severity: 'critical', cvss_vector: 'AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
      }),
    ])
    render(Review, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByText('Scored')).toBeInTheDocument())

    expect(screen.queryByRole('button', { name: /DREAD/ })).toBeNull()
    expect(screen.getByRole('button', { name: /CVSS 9.8/ })).toBeInTheDocument()
  })

  it('hides the CVSS range filter and sort option on a dread-only model', async () => {
    currentModel.set({ id: 'm1', title: 'X', scoring_method: 'dread' })
    render(Review, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(getModelThreats).toHaveBeenCalled())
    await openFilters()

    expect(screen.queryByText('CVSS range')).toBeNull()
    expect(screen.getByText('DREAD range')).toBeInTheDocument()
    expect(screen.queryByRole('option', { name: 'CVSS score' })).toBeNull()
    expect(screen.getByRole('option', { name: 'DREAD score' })).toBeInTheDocument()
  })

  it('hides the DREAD range filter and sort option on a cvss-only model', async () => {
    currentModel.set({ id: 'm1', title: 'X', scoring_method: 'cvss' })
    render(Review, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(getModelThreats).toHaveBeenCalled())
    await openFilters()

    expect(screen.queryByText('DREAD range')).toBeNull()
    expect(screen.getByText('CVSS range')).toBeInTheDocument()
    expect(screen.queryByRole('option', { name: 'DREAD score' })).toBeNull()
    expect(screen.getByRole('option', { name: 'CVSS score' })).toBeInTheDocument()
  })

  it('shows both range filters and sort options on a both model', async () => {
    currentModel.set({ id: 'm1', title: 'X', scoring_method: 'both' })
    render(Review, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(getModelThreats).toHaveBeenCalled())
    await openFilters()

    expect(screen.getByText('DREAD range')).toBeInTheDocument()
    expect(screen.getByText('CVSS range')).toBeInTheDocument()
  })
})

describe('Review — filtering', () => {
  beforeEach(() => {
    getModelThreats.mockResolvedValue([
      threat({ id: 't1', name: 'Pending one', status: 'pending' }),
      threat({ id: 't2', name: 'Approved one', status: 'approved' }),
      threat({ id: 't3', name: 'Rejected one', status: 'rejected' }),
    ])
  })

  it('shows filter counts', async () => {
    render(Review, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByText('Pending one')).toBeInTheDocument())
    expect(screen.getAllByText('(3)').length).toBeGreaterThanOrEqual(1)
  })

  it('filters to only pending threats', async () => {
    render(Review, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByText('Pending one')).toBeInTheDocument())

    await fireEvent.click(screen.getByRole('button', { name: /^pending/ }))

    expect(screen.getByText('Pending one')).toBeInTheDocument()
    expect(screen.queryByText('Approved one')).toBeNull()
    expect(screen.queryByText('Rejected one')).toBeNull()
  })

  it('filters to only approved threats', async () => {
    render(Review, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByText('Pending one')).toBeInTheDocument())

    await fireEvent.click(screen.getByRole('button', { name: /^approved/ }))

    expect(screen.getByText('Approved one')).toBeInTheDocument()
    expect(screen.queryByText('Pending one')).toBeNull()
  })
})

/** Open the collapsed "Filters" panel that holds category/source/sort/range controls. */
async function openFilters() {
  await fireEvent.click(screen.getByRole('button', { name: 'Filters' }))
}

/** Rendered threat names, in DOM order — used to assert sort results. */
function renderedNames(container) {
  return [...container.querySelectorAll('h3')].map(el => el.textContent.trim())
}

/** Per-card selection checkboxes, excluding the leading "Select all" checkbox. */
function cardCheckboxes() {
  return screen.getAllByRole('checkbox').slice(1)
}

describe('Review — category filter', () => {
  beforeEach(() => {
    getModelThreats.mockResolvedValue([
      threat({ id: 't1', name: 'Tamper one', stride_category: 'Tampering' }),
      threat({ id: 't2', name: 'Spoof one', stride_category: 'Spoofing' }),
      threat({ id: 't3', name: 'Dos one', stride_category: 'Denial of Service' }),
    ])
  })

  it('filters to a single STRIDE category', async () => {
    render(Review, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByText('Tamper one')).toBeInTheDocument())

    await openFilters()
    await fireEvent.click(screen.getByRole('button', { name: 'Tampering' }))

    expect(screen.getByText('Tamper one')).toBeInTheDocument()
    expect(screen.queryByText('Spoof one')).toBeNull()
    expect(screen.queryByText('Dos one')).toBeNull()
  })

  it('accumulates multiple categories', async () => {
    render(Review, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByText('Tamper one')).toBeInTheDocument())

    await openFilters()
    await fireEvent.click(screen.getByRole('button', { name: 'Tampering' }))
    await fireEvent.click(screen.getByRole('button', { name: 'Spoofing' }))

    expect(screen.getByText('Tamper one')).toBeInTheDocument()
    expect(screen.getByText('Spoof one')).toBeInTheDocument()
    expect(screen.queryByText('Dos one')).toBeNull()
  })

  it('deselecting the last category restores all threats', async () => {
    render(Review, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByText('Tamper one')).toBeInTheDocument())

    await openFilters()
    await fireEvent.click(screen.getByRole('button', { name: 'Tampering' }))
    expect(screen.queryByText('Spoof one')).toBeNull()

    await fireEvent.click(screen.getByRole('button', { name: 'Tampering' }))

    expect(screen.getByText('Tamper one')).toBeInTheDocument()
    expect(screen.getByText('Spoof one')).toBeInTheDocument()
    expect(screen.getByText('Dos one')).toBeInTheDocument()
  })
})

describe('Review — source filter', () => {
  beforeEach(() => {
    getModelThreats.mockResolvedValue([
      threat({ id: 't1', name: 'From model', source: 'llm' }),
      threat({ id: 't2', name: 'From rules', source: 'rule_engine' }),
    ])
  })

  it('filters to LLM-sourced threats', async () => {
    render(Review, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByText('From model')).toBeInTheDocument())

    await openFilters()
    await fireEvent.click(screen.getByRole('button', { name: 'LLM' }))

    expect(screen.getByText('From model')).toBeInTheDocument()
    expect(screen.queryByText('From rules')).toBeNull()
  })

  it('filters to rule-engine threats', async () => {
    render(Review, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByText('From model')).toBeInTheDocument())

    await openFilters()
    await fireEvent.click(screen.getByRole('button', { name: 'Rule Engine' }))

    expect(screen.getByText('From rules')).toBeInTheDocument()
    expect(screen.queryByText('From model')).toBeNull()
  })

  it('offers no Dependency option when the model has no dependency threats', async () => {
    render(Review, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByText('From model')).toBeInTheDocument())

    await openFilters()
    expect(screen.queryByRole('button', { name: 'Dependency' })).toBeNull()
  })

  it('filters to dependency threats when the model has some (BB-66)', async () => {
    getModelThreats.mockResolvedValue([
      threat({ id: 't1', name: 'From model', source: 'llm' }),
      threat({ id: 't2', name: 'From rules', source: 'rule_engine' }),
      threat({ id: 't3', name: 'From a package', source: 'dependency' }),
    ])
    render(Review, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByText('From model')).toBeInTheDocument())

    await openFilters()
    await fireEvent.click(screen.getByRole('button', { name: 'Dependency' }))

    expect(screen.getByText('From a package')).toBeInTheDocument()
    expect(screen.queryByText('From model')).toBeNull()
    expect(screen.queryByText('From rules')).toBeNull()
  })

  it('returns to all sources when "All" is chosen again', async () => {
    render(Review, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByText('From model')).toBeInTheDocument())

    await openFilters()
    await fireEvent.click(screen.getByRole('button', { name: 'LLM' }))
    await fireEvent.click(screen.getByRole('button', { name: 'All' }))

    expect(screen.getByText('From model')).toBeInTheDocument()
    expect(screen.getByText('From rules')).toBeInTheDocument()
  })
})

// BB-106: selected filters are announced (aria-pressed) and marked with a
// check, so the state doesn't rest on the chip colour alone.
function isMarked(button) {
  return button.querySelector('[data-selected-mark]') !== null
}

describe('Review — selected state is not colour-only (BB-106)', () => {
  beforeEach(() => {
    getModelThreats.mockResolvedValue([
      threat({ id: 't1', name: 'Tamper one', stride_category: 'Tampering', source: 'llm' }),
      threat({ id: 't2', name: 'Spoof one', stride_category: 'Spoofing', status: 'approved', source: 'rule_engine' }),
    ])
  })

  it('marks only the active status filter', async () => {
    render(Review, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByText('Tamper one')).toBeInTheDocument())
    const all = screen.getByRole('button', { name: /^all/ })
    const approved = screen.getByRole('button', { name: /^approved/ })
    expect(all).toHaveAttribute('aria-pressed', 'true')
    expect(isMarked(all)).toBe(true)
    expect(approved).toHaveAttribute('aria-pressed', 'false')
    expect(isMarked(approved)).toBe(false)

    await fireEvent.click(approved)
    expect(approved).toHaveAttribute('aria-pressed', 'true')
    expect(isMarked(approved)).toBe(true)
    expect(all).toHaveAttribute('aria-pressed', 'false')
    expect(isMarked(all)).toBe(false)
  })

  it('marks each selected category chip and clears the mark on deselect', async () => {
    render(Review, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByText('Tamper one')).toBeInTheDocument())
    await openFilters()
    const tampering = screen.getByRole('button', { name: 'Tampering' })
    const spoofing = screen.getByRole('button', { name: 'Spoofing' })
    expect(tampering).toHaveAttribute('aria-pressed', 'false')

    await fireEvent.click(tampering)
    await fireEvent.click(spoofing)
    expect(tampering).toHaveAttribute('aria-pressed', 'true')
    expect(isMarked(tampering)).toBe(true)
    expect(spoofing).toHaveAttribute('aria-pressed', 'true')
    expect(isMarked(spoofing)).toBe(true)

    await fireEvent.click(tampering)
    expect(tampering).toHaveAttribute('aria-pressed', 'false')
    expect(isMarked(tampering)).toBe(false)
  })

  it('marks only the chosen source', async () => {
    render(Review, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByText('Tamper one')).toBeInTheDocument())
    await openFilters()
    const llm = screen.getByRole('button', { name: 'LLM' })
    const allSources = screen.getByRole('button', { name: 'All' })
    expect(allSources).toHaveAttribute('aria-pressed', 'true')
    expect(isMarked(allSources)).toBe(true)

    await fireEvent.click(llm)
    expect(llm).toHaveAttribute('aria-pressed', 'true')
    expect(isMarked(llm)).toBe(true)
    expect(allSources).toHaveAttribute('aria-pressed', 'false')
    expect(isMarked(allSources)).toBe(false)
  })
})

describe('Review — DREAD and confidence ranges', () => {
  it('filters out threats whose DREAD score falls outside the range', async () => {
    getModelThreats.mockResolvedValue([
      threat({ id: 't1', name: 'High risk', dread_score: 9 }),
      threat({ id: 't2', name: 'Low risk', dread_score: 2 }),
    ])
    render(Review, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByText('High risk')).toBeInTheDocument())

    await openFilters()
    const [dreadMin] = screen.getAllByRole('spinbutton')
    await fireEvent.input(dreadMin, { target: { value: '8' } })

    expect(screen.getByText('High risk')).toBeInTheDocument()
    expect(screen.queryByText('Low risk')).toBeNull()
  })

  it('keeps threats that have no DREAD score at all', async () => {
    getModelThreats.mockResolvedValue([
      threat({ id: 't1', name: 'Scored', dread_score: 2 }),
      threat({ id: 't2', name: 'Unscored' }),
    ])
    render(Review, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByText('Unscored')).toBeInTheDocument())

    await openFilters()
    const [dreadMin] = screen.getAllByRole('spinbutton')
    await fireEvent.input(dreadMin, { target: { value: '8' } })

    // Null-score threats pass through rather than being silently hidden.
    expect(screen.getByText('Unscored')).toBeInTheDocument()
    expect(screen.queryByText('Scored')).toBeNull()
  })

  it('filters out threats whose confidence falls outside the range', async () => {
    getModelThreats.mockResolvedValue([
      threat({ id: 't1', name: 'Confident', confidence: 0.9 }),
      threat({ id: 't2', name: 'Unsure', confidence: 0.2 }),
    ])
    render(Review, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByText('Confident')).toBeInTheDocument())

    await openFilters()
    const confMin = screen.getAllByRole('spinbutton')[2]
    await fireEvent.input(confMin, { target: { value: '50' } })

    expect(screen.getByText('Confident')).toBeInTheDocument()
    expect(screen.queryByText('Unsure')).toBeNull()
  })

  it('keeps threats that have no confidence value at all', async () => {
    getModelThreats.mockResolvedValue([
      threat({ id: 't1', name: 'Unsure', confidence: 0.2 }),
      threat({ id: 't2', name: 'No confidence' }),
    ])
    render(Review, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByText('No confidence')).toBeInTheDocument())

    await openFilters()
    const confMin = screen.getAllByRole('spinbutton')[2]
    await fireEvent.input(confMin, { target: { value: '50' } })

    expect(screen.getByText('No confidence')).toBeInTheDocument()
    expect(screen.queryByText('Unsure')).toBeNull()
  })

  it('filters out threats whose CVSS score falls outside the range', async () => {
    currentModel.set({ id: 'm1', title: 'X', scoring_method: 'both' })
    getModelThreats.mockResolvedValue([
      threat({ id: 't1', name: 'Critical CVSS', cvss_score: 9.8 }),
      threat({ id: 't2', name: 'Low CVSS', cvss_score: 2.0 }),
    ])
    render(Review, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByText('Critical CVSS')).toBeInTheDocument())

    await openFilters()
    const cvssMin = screen.getAllByRole('spinbutton')[4]
    await fireEvent.input(cvssMin, { target: { value: '8' } })

    expect(screen.getByText('Critical CVSS')).toBeInTheDocument()
    expect(screen.queryByText('Low CVSS')).toBeNull()
  })

  it('keeps threats that have no CVSS score at all', async () => {
    currentModel.set({ id: 'm1', title: 'X', scoring_method: 'both' })
    getModelThreats.mockResolvedValue([
      threat({ id: 't1', name: 'Scored', cvss_score: 2.0 }),
      threat({ id: 't2', name: 'No CVSS' }),
    ])
    render(Review, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByText('No CVSS')).toBeInTheDocument())

    await openFilters()
    const cvssMin = screen.getAllByRole('spinbutton')[4]
    await fireEvent.input(cvssMin, { target: { value: '8' } })

    expect(screen.getByText('No CVSS')).toBeInTheDocument()
    expect(screen.queryByText('Scored')).toBeNull()
  })
})

describe('Review — sorting', () => {
  it('sorts by DREAD score, highest first', async () => {
    getModelThreats.mockResolvedValue([
      threat({ id: 't1', name: 'Middle', dread_score: 5 }),
      threat({ id: 't2', name: 'Highest', dread_score: 9 }),
      threat({ id: 't3', name: 'Lowest', dread_score: 1 }),
    ])
    const { container } = render(Review, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByText('Middle')).toBeInTheDocument())

    await openFilters()
    await fireEvent.change(screen.getByRole('combobox'), { target: { value: 'dread' } })

    expect(renderedNames(container)).toEqual(['Highest', 'Middle', 'Lowest'])
  })

  it('sorts by confidence, highest first', async () => {
    getModelThreats.mockResolvedValue([
      threat({ id: 't1', name: 'Middle', confidence: 0.5 }),
      threat({ id: 't2', name: 'Highest', confidence: 0.9 }),
      threat({ id: 't3', name: 'Lowest', confidence: 0.1 }),
    ])
    const { container } = render(Review, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByText('Middle')).toBeInTheDocument())

    await openFilters()
    await fireEvent.change(screen.getByRole('combobox'), { target: { value: 'confidence' } })

    expect(renderedNames(container)).toEqual(['Highest', 'Middle', 'Lowest'])
  })

  it('sorts by category alphabetically', async () => {
    getModelThreats.mockResolvedValue([
      threat({ id: 't1', name: 'Tamper one', stride_category: 'Tampering' }),
      threat({ id: 't2', name: 'Dos one', stride_category: 'Denial of Service' }),
      threat({ id: 't3', name: 'Spoof one', stride_category: 'Spoofing' }),
    ])
    const { container } = render(Review, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByText('Tamper one')).toBeInTheDocument())

    await openFilters()
    await fireEvent.change(screen.getByRole('combobox'), { target: { value: 'category' } })

    expect(renderedNames(container)).toEqual(['Dos one', 'Spoof one', 'Tamper one'])
  })

  it('preserves source order under the default sort', async () => {
    getModelThreats.mockResolvedValue([
      threat({ id: 't1', name: 'First', dread_score: 1 }),
      threat({ id: 't2', name: 'Second', dread_score: 9 }),
    ])
    const { container } = render(Review, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByText('First')).toBeInTheDocument())

    expect(renderedNames(container)).toEqual(['First', 'Second'])
  })
})

describe('Review — selection', () => {
  beforeEach(() => {
    getModelThreats.mockResolvedValue([
      threat({ id: 't1', name: 'Pending one', status: 'pending' }),
      threat({ id: 't2', name: 'Approved one', status: 'approved' }),
    ])
  })

  it('selects every filtered threat via "Select all"', async () => {
    render(Review, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByText('Pending one')).toBeInTheDocument())

    await fireEvent.click(screen.getByLabelText(/Select all/))

    expect(screen.getByText('2 of 2 selected')).toBeInTheDocument()
  })

  it('"Select all" only covers threats visible under the active filter', async () => {
    render(Review, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByText('Pending one')).toBeInTheDocument())

    await fireEvent.click(screen.getByRole('button', { name: /^pending/ }))
    await fireEvent.click(screen.getByLabelText(/Select all/))

    expect(screen.getByText('1 of 1 selected')).toBeInTheDocument()
  })

  it('clicking "Select all" again clears the selection', async () => {
    render(Review, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByText('Pending one')).toBeInTheDocument())

    await fireEvent.click(screen.getByLabelText(/Select all/))
    expect(screen.getByText('2 of 2 selected')).toBeInTheDocument()

    await fireEvent.click(screen.getByLabelText(/Select all/))

    expect(screen.queryByText(/selected/)).toBeNull()
  })

  it('"Clear selection" empties the selection bar', async () => {
    render(Review, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByText('Pending one')).toBeInTheDocument())

    await fireEvent.click(screen.getByLabelText(/Select all/))
    await fireEvent.click(screen.getByText('Clear selection'))

    expect(screen.queryByText(/selected/)).toBeNull()
  })

  it('toggles an individual threat on and off', async () => {
    render(Review, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByText('Pending one')).toBeInTheDocument())

    await fireEvent.click(cardCheckboxes()[0])
    expect(screen.getByText('1 of 2 selected')).toBeInTheDocument()

    await fireEvent.click(cardCheckboxes()[0])
    expect(screen.queryByText(/selected/)).toBeNull()
  })
})

describe('Review — selection pruning across filter changes', () => {
  beforeEach(() => {
    getModelThreats.mockResolvedValue([
      threat({ id: 't1', name: 'Pending one', status: 'pending' }),
      threat({ id: 't2', name: 'Approved one', status: 'approved' }),
      threat({ id: 't3', name: 'Rejected one', status: 'rejected' }),
    ])
  })

  it('drops now-hidden threats from the selection when a filter narrows', async () => {
    render(Review, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByText('Pending one')).toBeInTheDocument())

    await fireEvent.click(screen.getByLabelText(/Select all/))
    expect(screen.getByText('3 of 3 selected')).toBeInTheDocument()

    await fireEvent.click(screen.getByRole('button', { name: /^pending/ }))

    expect(screen.getByText('1 of 1 selected')).toBeInTheDocument()
  })

  it('never bulk-applies to a threat hidden by the active filter', async () => {
    bulkUpdateThreatStatus.mockResolvedValue({ updated: 1 })
    render(Review, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByText('Pending one')).toBeInTheDocument())

    await fireEvent.click(screen.getByLabelText(/Select all/))
    await fireEvent.click(screen.getByRole('button', { name: /^pending/ }))
    await fireEvent.click(screen.getByText('Approve selected (1)'))

    // t2/t3 were selected before the filter narrowed — they must not be touched.
    await waitFor(() => expect(bulkUpdateThreatStatus).toHaveBeenCalledWith(['t1'], 'approved'))
    expect(get(threats).find(t => t.id === 't2').status).toBe('approved')
    expect(get(threats).find(t => t.id === 't3').status).toBe('rejected')
  })

  it('restores a hidden selection when the filter widens again', async () => {
    render(Review, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByText('Pending one')).toBeInTheDocument())

    await fireEvent.click(screen.getByLabelText(/Select all/))
    await fireEvent.click(screen.getByRole('button', { name: /^pending/ }))
    expect(screen.getByText('1 of 1 selected')).toBeInTheDocument()

    await fireEvent.click(screen.getByRole('button', { name: /^all/ }))

    // Narrowing a filter hides a selection rather than destroying it — the
    // safety rule is enforced by deriving from what is visible, so there is
    // no need to discard the rest.
    expect(screen.getByText('3 of 3 selected')).toBeInTheDocument()
  })

  it('clears the selection bar when the filter hides every selected threat', async () => {
    render(Review, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByText('Pending one')).toBeInTheDocument())

    await fireEvent.click(cardCheckboxes()[0]) // 'Pending one'
    expect(screen.getByText('1 of 3 selected')).toBeInTheDocument()

    await fireEvent.click(screen.getByRole('button', { name: /^approved/ }))

    expect(screen.queryByText(/selected/)).toBeNull()
  })
})

describe('Review — individual approve/reject', () => {
  it('optimistically approves a threat and persists it', async () => {
    getModelThreats.mockResolvedValue([threat()])
    render(Review, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByText('SQL Injection')).toBeInTheDocument())

    await fireEvent.click(screen.getByText('Approve'))

    await waitFor(() => expect(updateThreat).toHaveBeenCalledWith('t1', { status: 'approved' }))
    expect(get(threats)[0].status).toBe('approved')
  })

  it('rolls back on approve failure and notifies', async () => {
    getModelThreats.mockResolvedValue([threat()])
    updateThreat.mockRejectedValue(new Error('rejected by server'))
    render(Review, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByText('SQL Injection')).toBeInTheDocument())

    await fireEvent.click(screen.getByText('Approve'))

    await waitFor(() => expect(notify).toHaveBeenCalledWith('error', expect.stringContaining('rejected by server')))
    expect(get(threats)[0].status).toBe('pending')
  })

  it('optimistically rejects a threat and persists it', async () => {
    getModelThreats.mockResolvedValue([threat()])
    render(Review, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByText('SQL Injection')).toBeInTheDocument())

    await fireEvent.click(screen.getByText('Reject'))

    await waitFor(() => expect(updateThreat).toHaveBeenCalledWith('t1', { status: 'rejected' }))
    expect(get(threats)[0].status).toBe('rejected')
  })
})

describe('Review — focus after a status change (BB-99)', () => {
  const three = () => [
    threat({ id: 't1', name: 'First' }),
    threat({ id: 't2', name: 'Second' }),
    threat({ id: 't3', name: 'Third' }),
  ]

  /** The card (data-threat-id root) that shows this threat name. */
  const cardOf = name => screen.getByText(name).closest('[data-threat-id]')

  async function openPendingTab() {
    await fireEvent.click(screen.getByRole('button', { name: /^pending/ }))
  }

  it('focuses the status chip when the card stays listed', async () => {
    getModelThreats.mockResolvedValue(three())
    render(Review, { props: { params: { id: 'm1' } } })
    await screen.findByText('Second')

    await fireEvent.click(within(cardOf('Second')).getByRole('button', { name: /^Approve threat:/ }))

    await waitFor(() => expect(document.activeElement).toHaveAttribute('data-status-chip'))
    expect(document.activeElement).toHaveTextContent('approved')
    expect(cardOf('Second').contains(document.activeElement)).toBe(true)
  })

  it('does the same for Mark mitigated', async () => {
    getModelThreats.mockResolvedValue(three())
    render(Review, { props: { params: { id: 'm1' } } })
    await screen.findByText('First')

    await fireEvent.click(within(cardOf('First')).getByRole('button', { name: /^Mark mitigated:/ }))

    await waitFor(() => expect(document.activeElement).toHaveTextContent('mitigated'))
    expect(cardOf('First').contains(document.activeElement)).toBe(true)
  })

  it('moves to the next card\'s first action when the tab filters the card out', async () => {
    getModelThreats.mockResolvedValue(three())
    render(Review, { props: { params: { id: 'm1' } } })
    await screen.findByText('Second')
    await openPendingTab()

    await fireEvent.click(within(cardOf('Second')).getByRole('button', { name: /^Reject threat:/ }))

    await waitFor(() => expect(screen.queryByText('Second')).toBeNull())
    await waitFor(() => expect(document.activeElement).toBe(
      within(cardOf('Third')).getByRole('button', { name: /^Approve threat:/ })))
  })

  it('moves to the card above when the last card is filtered out', async () => {
    getModelThreats.mockResolvedValue(three())
    render(Review, { props: { params: { id: 'm1' } } })
    await screen.findByText('Third')
    await openPendingTab()

    await fireEvent.click(within(cardOf('Third')).getByRole('button', { name: /^Approve threat:/ }))

    await waitFor(() => expect(document.activeElement).toBe(
      within(cardOf('Second')).getByRole('button', { name: /^Approve threat:/ })))
  })

  it('focuses the empty-list line when the last card on the tab goes', async () => {
    getModelThreats.mockResolvedValue([threat({ id: 't1', name: 'Only' })])
    render(Review, { props: { params: { id: 'm1' } } })
    await screen.findByText('Only')
    await openPendingTab()

    await fireEvent.click(screen.getByRole('button', { name: /^Approve threat:/ }))

    // Not just any ancestor containing the text (<body> would match too).
    await waitFor(() => expect(document.activeElement).toBe(screen.getByText('No pending threats.')))
  })
})

describe('Review — bulk actions', () => {
  it('approves all pending threats', async () => {
    bulkUpdateThreatStatus.mockResolvedValue({ updated: 2 })
    getModelThreats.mockResolvedValue([
      threat({ id: 't1', name: 'One' }),
      threat({ id: 't2', name: 'Two' }),
    ])
    render(Review, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByText(/Approve all/)).toBeInTheDocument())

    await fireEvent.click(screen.getByText('Approve all (2)'))

    await waitFor(() => expect(bulkUpdateThreatStatus).toHaveBeenCalledWith(['t1', 't2'], 'approved'))
    await waitFor(() => expect(notify).toHaveBeenCalledWith('success', 'Approved all: 2 threats'))
  })

  it('rejects all pending threats', async () => {
    vi.spyOn(window, 'confirm').mockReturnValue(true)
    bulkUpdateThreatStatus.mockResolvedValue({ updated: 2 })
    getModelThreats.mockResolvedValue([threat({ id: 't1' }), threat({ id: 't2' })])
    render(Review, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByText('Reject all (2)')).toBeInTheDocument())

    await fireEvent.click(screen.getByText('Reject all (2)'))

    await waitFor(() => expect(bulkUpdateThreatStatus).toHaveBeenCalledWith(['t1', 't2'], 'rejected'))
    await waitFor(() => expect(notify).toHaveBeenCalledWith('success', 'Rejected all: 2 threats'))
  })

  it('rolls back all optimistic updates on bulk failure', async () => {
    getModelThreats.mockResolvedValue([threat({ id: 't1' }), threat({ id: 't2' })])
    bulkUpdateThreatStatus.mockRejectedValue(new Error('network down'))
    render(Review, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByText('Approve all (2)')).toBeInTheDocument())

    await fireEvent.click(screen.getByText('Approve all (2)'))

    await waitFor(() =>
      expect(notify).toHaveBeenCalledWith('error', expect.stringContaining('network down'))
    )
    expect(get(threats).every(t => t.status === 'pending')).toBe(true)
  })

  it('shows and applies "Approve Critical+High" only for high-severity pending threats', async () => {
    bulkUpdateThreatStatus.mockResolvedValue({ updated: 1 })
    getModelThreats.mockResolvedValue([
      threat({ id: 't1', name: 'Critical one', dread_score: 9 }),
      threat({ id: 't2', name: 'Low one', dread_score: 2 }),
    ])
    render(Review, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByText(/Approve Critical\+High/)).toBeInTheDocument())

    await fireEvent.click(screen.getByText('Approve Critical+High (1)'))

    await waitFor(() => expect(bulkUpdateThreatStatus).toHaveBeenCalledWith(['t1'], 'approved'))
    expect(get(threats).find(t => t.id === 't2').status).toBe('pending')
  })

  it('shows and applies "Reject Low" only for low-severity pending threats', async () => {
    vi.spyOn(window, 'confirm').mockReturnValue(true)
    bulkUpdateThreatStatus.mockResolvedValue({ updated: 1 })
    getModelThreats.mockResolvedValue([
      threat({ id: 't1', name: 'Critical one', dread_score: 9 }),
      threat({ id: 't2', name: 'Low one', dread_score: 2 }),
    ])
    render(Review, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByText(/Reject Low/)).toBeInTheDocument())

    await fireEvent.click(screen.getByText('Reject Low (1)'))

    await waitFor(() => expect(bulkUpdateThreatStatus).toHaveBeenCalledWith(['t2'], 'rejected'))
    expect(get(threats).find(t => t.id === 't1').status).toBe('pending')
  })

  it('on a cvss model, "Approve Critical+High" includes a CVSS-critical threat with no DREAD score', async () => {
    currentModel.set({ id: 'm1', title: 'X', scoring_method: 'cvss' })
    bulkUpdateThreatStatus.mockResolvedValue({ updated: 1 })
    getModelThreats.mockResolvedValue([
      threat({ id: 't1', name: 'CVSS critical', cvss_score: 9.1, cvss_severity: 'critical' }),
      threat({ id: 't2', name: 'Low one', cvss_score: 2.0, cvss_severity: 'low' }),
    ])
    render(Review, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByText(/Approve Critical\+High/)).toBeInTheDocument())

    await fireEvent.click(screen.getByText('Approve Critical+High (1)'))

    await waitFor(() => expect(bulkUpdateThreatStatus).toHaveBeenCalledWith(['t1'], 'approved'))
    expect(get(threats).find(t => t.id === 't2').status).toBe('pending')
  })

  it('on a both model, "Approve Critical+High" uses the higher-ranked of DREAD and CVSS', async () => {
    currentModel.set({ id: 'm1', title: 'X', scoring_method: 'both' })
    bulkUpdateThreatStatus.mockResolvedValue({ updated: 1 })
    getModelThreats.mockResolvedValue([
      // DREAD says medium, CVSS says critical -> must count as critical.
      threat({ id: 't1', name: 'Mixed severity', dread_score: 5.5, cvss_score: 9.1, cvss_severity: 'critical' }),
      threat({ id: 't2', name: 'Low one', dread_score: 2, cvss_score: 2.0, cvss_severity: 'low' }),
    ])
    render(Review, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByText(/Approve Critical\+High/)).toBeInTheDocument())

    await fireEvent.click(screen.getByText('Approve Critical+High (1)'))

    await waitFor(() => expect(bulkUpdateThreatStatus).toHaveBeenCalledWith(['t1'], 'approved'))
    expect(get(threats).find(t => t.id === 't2').status).toBe('pending')
  })

  it('counts a DREAD 6.0 threat in "Approve Critical+High", as its High badge says (BB-128)', async () => {
    bulkUpdateThreatStatus.mockResolvedValue({ updated: 1 })
    getModelThreats.mockResolvedValue([
      threat({ id: 't1', name: 'Exactly six', dread_score: 6.0 }),
      threat({ id: 't2', name: 'Medium one', dread_score: 5.9 }),
    ])
    render(Review, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByText('Approve Critical+High (1)')).toBeInTheDocument())

    await fireEvent.click(screen.getByText('Approve Critical+High (1)'))

    await waitFor(() => expect(bulkUpdateThreatStatus).toHaveBeenCalledWith(['t1'], 'approved'))
  })

  it('asks before a bulk reject and does nothing when dismissed', async () => {
    const confirmSpy = vi.spyOn(window, 'confirm').mockReturnValue(false)
    getModelThreats.mockResolvedValue([threat({ id: 't1' }), threat({ id: 't2' })])
    render(Review, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByText('Reject all (2)')).toBeInTheDocument())

    await fireEvent.click(screen.getByText('Reject all (2)'))

    expect(confirmSpy).toHaveBeenCalledWith('Reject 2 threats?')
    expect(bulkUpdateThreatStatus).not.toHaveBeenCalled()
    expect(get(threats).every(t => t.status === 'pending')).toBe(true)
  })

  it('does not ask before a bulk approve', async () => {
    const confirmSpy = vi.spyOn(window, 'confirm')
    bulkUpdateThreatStatus.mockResolvedValue({ updated: 1 })
    getModelThreats.mockResolvedValue([threat({ id: 't1' })])
    render(Review, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByText('Approve all (1)')).toBeInTheDocument())

    await fireEvent.click(screen.getByText('Approve all (1)'))

    await waitFor(() => expect(bulkUpdateThreatStatus).toHaveBeenCalledWith(['t1'], 'approved'))
    expect(confirmSpy).not.toHaveBeenCalled()
  })

  it('hides bulk-action buttons when there are no pending threats', async () => {
    getModelThreats.mockResolvedValue([threat({ id: 't1', status: 'approved' })])
    render(Review, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByText('SQL Injection')).toBeInTheDocument())
    expect(screen.queryByText(/Approve all/)).toBeNull()
    expect(screen.queryByText(/Reject all/)).toBeNull()
  })
})

describe('Review — role gating (BB-62)', () => {
  const pending = [
    threat({ id: 't1', name: 'Critical one', dread_score: 9 }),
    threat({ id: 't2', name: 'Low one', dread_score: 2 }),
  ]

  beforeEach(() => {
    getModelThreats.mockResolvedValue(pending)
    currentUser.set({ id: 'u1', is_admin: false })
  })

  function asRole(role, projectId = 'p1') {
    currentProject.set({ id: 'p1', name: 'P', member_role: role })
    currentModel.set({ id: 'm1', title: 'X', scoring_method: 'dread', project_id: projectId })
  }

  it('hides bulk buttons, checkboxes and per-card approve/reject from a viewer', async () => {
    asRole('viewer')
    render(Review, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByText('Critical one')).toBeInTheDocument())

    expect(screen.queryByText(/Approve Critical\+High/)).toBeNull()
    expect(screen.queryByText(/Reject Low/)).toBeNull()
    expect(screen.queryByText(/Approve all/)).toBeNull()
    expect(screen.queryByText(/Reject all/)).toBeNull()
    expect(screen.queryByText(/Select all/)).toBeNull()
    expect(screen.queryAllByRole('checkbox')).toHaveLength(0)
    expect(screen.queryByText('Approve')).toBeNull()
    expect(screen.queryByText('Reject')).toBeNull()
  })

  it.each(['owner', 'editor'])('shows the controls to an %s', async role => {
    asRole(role)
    render(Review, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByText('Approve all (2)')).toBeInTheDocument())

    expect(screen.getByText('Reject all (2)')).toBeInTheDocument()
    expect(screen.getByText(/Select all/)).toBeInTheDocument()
    expect(screen.getAllByText('Approve')).toHaveLength(2)
  })

  it("shows the controls when the model is in another project (the viewer role isn't its role)", async () => {
    asRole('viewer', 'p2')
    render(Review, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByText('Approve all (2)')).toBeInTheDocument())
  })
})

describe('Review — bulk actions follow the filters (BB-127)', () => {
  const mixed = [
    threat({ id: 't1', name: 'LLM one', source: 'llm', dread_score: 2 }),
    threat({ id: 't2', name: 'LLM two', source: 'llm', dread_score: 9 }),
    threat({ id: 't3', name: 'Rule one', source: 'rule_engine', dread_score: 2 }),
  ]

  async function filterToSource(label) {
    await fireEvent.click(screen.getByText('Filters'))
    await fireEvent.click(screen.getByRole('button', { name: label }))
  }

  it('acts only on the shown threats, and says so', async () => {
    vi.spyOn(window, 'confirm').mockReturnValue(true)
    bulkUpdateThreatStatus.mockResolvedValue({ updated: 1 })
    getModelThreats.mockResolvedValue(mixed)
    render(Review, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByText('Reject all (3)')).toBeInTheDocument())

    await filterToSource('Rule Engine')

    expect(screen.queryByText('Reject all (3)')).toBeNull()
    expect(screen.getByText('Reject all shown (1)')).toBeInTheDocument()
    expect(screen.getByText('Reject Low (1)')).toBeInTheDocument()
    expect(screen.queryByText(/Approve Critical\+High/)).toBeNull()

    await fireEvent.click(screen.getByText('Reject all shown (1)'))

    await waitFor(() => expect(bulkUpdateThreatStatus).toHaveBeenCalledWith(['t3'], 'rejected'))
    expect(get(threats).filter(t => t.source === 'llm').every(t => t.status === 'pending')).toBe(true)
  })

  it('offers no bulk button when the filter shows no pending threat', async () => {
    getModelThreats.mockResolvedValue(mixed.filter(t => t.source === 'llm'))
    render(Review, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByText('Reject all (2)')).toBeInTheDocument())

    await filterToSource('Rule Engine')

    expect(screen.queryByText(/Reject all/)).toBeNull()
    expect(screen.queryByText(/Approve all/)).toBeNull()
    expect(bulkUpdateThreatStatus).not.toHaveBeenCalled()
  })
})

describe('Review — model switch (BB-88)', () => {
  it('loads the new model when only params.id changes, and drops the old threats', async () => {
    getModelThreats.mockImplementation(async (id) => (id === 'm2'
      ? [threat({ id: 'b1', name: 'Model B threat' })]
      : [threat({ id: 'a1', name: 'Model A threat' })]))
    getModel.mockImplementation(async (id) => ({ id, title: `Model ${id}`, scoring_method: 'dread' }))
    const { rerender } = render(Review, { props: { params: { id: 'm1' } } })
    await screen.findByText('Model A threat')

    await rerender({ params: { id: 'm2' } })

    await screen.findByText('Model B threat')
    expect(screen.queryByText('Model A threat')).toBeNull()
    expect(getModelThreats).toHaveBeenCalledWith('m2')
    expect(getCommentCounts).toHaveBeenCalledWith('m2')
    expect(get(currentModel).id).toBe('m2')
  })

  it('resets the filters for the new model', async () => {
    getModelThreats.mockImplementation(async (id) => (id === 'm2'
      ? [threat({ id: 'b1', name: 'B approved', status: 'approved' })]
      : [threat({ id: 'a1', name: 'A pending' })]))
    const { rerender } = render(Review, { props: { params: { id: 'm1' } } })
    await screen.findByText('A pending')
    await fireEvent.click(screen.getByRole('button', { name: /^pending/i }))

    await rerender({ params: { id: 'm2' } })

    await screen.findByText('B approved')
  })

  it('keeps the "← Results" link a hash link for the new model (BB-139)', async () => {
    const { rerender } = render(Review, { props: { params: { id: 'm1' } } })
    expect(screen.getByRole('link', { name: '← Results' }).getAttribute('href')).toBe('#/models/m1')

    await rerender({ params: { id: 'm2' } })

    expect(screen.getByRole('link', { name: '← Results' }).getAttribute('href')).toBe('#/models/m2')
  })
})

describe('Review — mitigated (BB-130)', () => {
  beforeEach(() => {
    getModelThreats.mockResolvedValue([
      threat({ id: 't1', name: 'Pending one', status: 'pending' }),
      threat({ id: 't2', name: 'Approved one', status: 'approved' }),
      threat({ id: 't3', name: 'Rejected one', status: 'rejected' }),
      threat({ id: 't4', name: 'Mitigated one', status: 'mitigated' }),
    ])
  })

  /** The count shown on a status tab, e.g. "approved (1)" -> 1. */
  function tabCount(status) {
    const tab = screen.getByRole('button', { name: new RegExp(`^${status}\\b`, 'i') })
    return Number(tab.textContent.match(/\((\d+)\)/)[1])
  }

  it('has a mitigated tab, and the status tabs add up to all', async () => {
    render(Review, { props: { params: { id: 'm1' } } })
    await screen.findByText('Mitigated one')

    const parts = ['pending', 'approved', 'rejected', 'mitigated'].map(tabCount)
    expect(parts).toEqual([1, 1, 1, 1])
    expect(parts.reduce((a, b) => a + b, 0)).toBe(tabCount('all'))

    await fireEvent.click(screen.getByRole('button', { name: /^mitigated/i }))
    expect(screen.getByText('Mitigated one')).toBeInTheDocument()
    expect(screen.queryByText('Approved one')).toBeNull()
    expect(screen.queryByText('Pending one')).toBeNull()
  })

  it('"Mark mitigated" persists the status and moves the count', async () => {
    render(Review, { props: { params: { id: 'm1' } } })
    await screen.findByText('Approved one')
    await fireEvent.click(screen.getByRole('button', { name: /^approved/i }))

    await fireEvent.click(screen.getByRole('button', { name: /^Mark mitigated:/ }))

    await waitFor(() => expect(updateThreat).toHaveBeenCalledWith('t2', { status: 'mitigated' }))
    expect(get(threats).find(t => t.id === 't2').status).toBe('mitigated')
    expect(tabCount('mitigated')).toBe(2)
    expect(tabCount('approved')).toBe(0)
  })

  it('rolls back a refused "Mark mitigated"', async () => {
    updateThreat.mockRejectedValue(new Error('nope'))
    render(Review, { props: { params: { id: 'm1' } } })
    await screen.findByText('Approved one')
    await fireEvent.click(screen.getByRole('button', { name: /^approved/i }))

    await fireEvent.click(screen.getByRole('button', { name: /^Mark mitigated:/ }))

    await waitFor(() => expect(notify).toHaveBeenCalledWith('error', 'Failed to mark mitigated: nope'))
    expect(get(threats).find(t => t.id === 't2').status).toBe('approved')
  })

  it('offers no "Mark mitigated" to a viewer', async () => {
    currentProject.set({ id: 'p1', member_role: 'viewer' })
    currentUser.set({ id: 'u1', is_admin: false })
    currentModel.set({ id: 'm1', title: 'X', project_id: 'p1', scoring_method: 'dread' })
    render(Review, { props: { params: { id: 'm1' } } })
    await screen.findByText('Approved one')
    expect(screen.queryByText('Mark mitigated')).toBeNull()
  })
})

describe('Review — plural counts (BB-65)', () => {
  it('says "1 threat", not "1 threats"', async () => {
    getModelThreats.mockResolvedValue([threat()])
    bulkUpdateThreatStatus.mockResolvedValue({ updated: 1 })
    render(Review, { props: { params: { id: 'm1' } } })
    await screen.findByText('SQL Injection')
    expect(screen.getByText('1 threat')).toBeInTheDocument()

    await fireEvent.click(screen.getByText('Approve all (1)'))

    await waitFor(() => expect(notify).toHaveBeenCalledWith('success', 'Approved all: 1 threat'))
  })
})

describe('Review — accessible names (BB-101)', () => {
  it('names the sort select and every range input', async () => {
    currentModel.set({ id: 'm1', title: 'X', scoring_method: 'both' })
    getModelThreats.mockResolvedValue([threat()])
    render(Review, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByText('SQL Injection')).toBeInTheDocument())
    await fireEvent.click(screen.getByText('Filters'))

    expect(screen.getByRole('combobox', { name: 'Sort by' })).toBeInTheDocument()
    for (const name of [
      'DREAD minimum', 'DREAD maximum', 'CVSS minimum', 'CVSS maximum',
      'Confidence minimum (%)', 'Confidence maximum (%)',
    ]) {
      expect(screen.getByRole('spinbutton', { name })).toBeInTheDocument()
    }
  })
})

describe('Review — a run in progress (BB-129)', () => {
  /** Resolve getActiveRun with a run and capture followRun's onDone. */
  function runInProgress(kind = 'run') {
    const follow = {}
    getActiveRun.mockResolvedValue({ active_run: { kind, started_at: '2026-11-19T10:00:00Z' } })
    followRun.mockImplementation((id, onEvent, onError, onDone) => {
      follow.modelId = id
      follow.done = onDone
      return vi.fn()
    })
    return follow
  }

  it('shows the banner and hides every edit while a run is going', async () => {
    getModelThreats.mockResolvedValue([threat()])
    runInProgress()
    render(Review, { props: { params: { id: 'm1' } } })

    await waitFor(() => expect(screen.getByText(/A re-run is in progress/)).toBeInTheDocument())
    expect(followRun).toHaveBeenCalledWith('m1', expect.any(Function), expect.any(Function), expect.any(Function))
    expect(screen.queryByText('Approve')).toBeNull()
    expect(screen.queryByText('Reject')).toBeNull()
    expect(screen.queryByText(/Approve all/)).toBeNull()
    expect(screen.queryByText(/Select all/)).toBeNull()
  })

  it('reloads the threats when the run ends and lets edits back', async () => {
    getModelThreats.mockResolvedValue([threat()])
    const follow = runInProgress()
    render(Review, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(follow.done).toBeTypeOf('function'))
    getActiveRun.mockResolvedValue({ active_run: null })
    getModelThreats.mockResolvedValue([threat({ id: 't2', name: 'Replayed session token' })])

    follow.done()

    await waitFor(() => expect(screen.getByText('Replayed session token')).toBeInTheDocument())
    expect(screen.queryByText(/A re-run is in progress/)).toBeNull()
    expect(screen.getByText('Approve')).toBeInTheDocument()
    expect(getModelThreats).toHaveBeenCalledTimes(2)
  })

  it('names an extraction in the banner', async () => {
    runInProgress('extract')
    render(Review, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByText(/A context extraction is in progress/)).toBeInTheDocument())
  })

  it('checks at once when an edit is refused with 409', async () => {
    getModelThreats.mockResolvedValue([threat()])
    const refused = Object.assign(new Error('A re-run of this model is in progress'), { status: 409 })
    updateThreat.mockRejectedValue(refused)
    render(Review, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByText('SQL Injection')).toBeInTheDocument())
    await waitFor(() => expect(getActiveRun).toHaveBeenCalledTimes(1))
    runInProgress()

    await fireEvent.click(screen.getByText('Approve'))

    await waitFor(() => expect(screen.getByText(/A re-run is in progress/)).toBeInTheDocument())
    expect(get(threats)[0].status).toBe('pending')
  })

  it('hides "Mark mitigated" while a run is going (BB-130)', async () => {
    getModelThreats.mockResolvedValue([threat({ status: 'approved' })])
    runInProgress()
    render(Review, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByText(/A re-run is in progress/)).toBeInTheDocument())
    expect(screen.queryByText('Mark mitigated')).toBeNull()
  })

  it('does not check again for a refusal that is not a 409', async () => {
    getModelThreats.mockResolvedValue([threat()])
    updateThreat.mockRejectedValue(Object.assign(new Error('nope'), { status: 403 }))
    render(Review, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByText('SQL Injection')).toBeInTheDocument())
    await waitFor(() => expect(getActiveRun).toHaveBeenCalledTimes(1))

    await fireEvent.click(screen.getByText('Approve'))

    await waitFor(() => expect(notify).toHaveBeenCalledWith('error', expect.stringContaining('nope')))
    expect(getActiveRun).toHaveBeenCalledTimes(1)
  })
})

describe('Review — result count announcement (BB-102)', () => {
  beforeEach(() => {
    getModelThreats.mockResolvedValue([
      threat({ id: 't1', name: 'Pending one', status: 'pending', dread_score: 9 }),
      threat({ id: 't2', name: 'Approved one', status: 'approved', dread_score: 2 }),
      threat({ id: 't3', name: 'Rejected one', status: 'rejected', dread_score: 5 }),
    ])
  })

  afterEach(() => {
    vi.useRealTimers()
  })

  const region = () => screen.getByTestId('count-announcer')

  /** Load with real timers (waitFor needs them), then fake the debounce. */
  async function renderLoaded() {
    render(Review, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByText('Pending one')).toBeInTheDocument())
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] })
  }

  it('is a polite status region that is in the page, empty, before anything changes', async () => {
    await renderLoaded()
    expect(region()).toHaveAttribute('role', 'status')
    expect(region()).toHaveAttribute('aria-live', 'polite')
    expect(region()).toHaveClass('sr-only')
    expect(region()).toHaveTextContent(/^$/)
  })

  it('says nothing on the initial load', async () => {
    // Real timers throughout: a timer the load itself started must get to fire.
    render(Review, { props: { params: { id: 'm1' } } })
    await waitFor(() => expect(screen.getByText('Pending one')).toBeInTheDocument())
    await new Promise(resolve => setTimeout(resolve, ANNOUNCE_DELAY_MS + 100))
    expect(region()).toHaveTextContent(/^$/)
  })

  it('announces the count once a status tab is chosen and the delay has passed', async () => {
    await renderLoaded()
    await fireEvent.click(screen.getByRole('button', { name: /^pending/ }))
    expect(region()).toHaveTextContent(/^$/)

    vi.advanceTimersByTime(ANNOUNCE_DELAY_MS)
    await tick()
    expect(region()).toHaveTextContent('Showing 1 of 3 threats')
  })

  it('announces only the last of several quick changes (debounce)', async () => {
    await renderLoaded()
    await openFilters()
    const [dreadMin] = screen.getAllByRole('spinbutton')

    await fireEvent.input(dreadMin, { target: { value: '1' } })
    vi.advanceTimersByTime(ANNOUNCE_DELAY_MS - 100)
    await fireEvent.input(dreadMin, { target: { value: '4' } })
    vi.advanceTimersByTime(ANNOUNCE_DELAY_MS - 100)
    await tick()
    expect(region()).toHaveTextContent(/^$/)

    vi.advanceTimersByTime(100)
    await tick()
    expect(region()).toHaveTextContent('Showing 2 of 3 threats')
  })

  it('announces the same count again after another filter change', async () => {
    await renderLoaded()
    await fireEvent.click(screen.getByRole('button', { name: /^pending/ }))
    vi.advanceTimersByTime(ANNOUNCE_DELAY_MS)
    await tick()
    const first = region().firstChild

    await fireEvent.click(screen.getByRole('button', { name: /^approved/ }))
    vi.advanceTimersByTime(ANNOUNCE_DELAY_MS)
    await tick()
    expect(region()).toHaveTextContent('Showing 1 of 3 threats')
    // A new text node, so a screen reader reads it again.
    expect(region().firstChild).not.toBe(first)
  })

  it('does not announce an approve, which changes the list but not the filters', async () => {
    await renderLoaded()
    await fireEvent.click(screen.getByRole('button', { name: /^pending/ }))
    vi.advanceTimersByTime(ANNOUNCE_DELAY_MS)
    await tick()
    const before = region().firstChild

    await fireEvent.click(screen.getByText('Approve'))
    vi.advanceTimersByTime(5000)
    await tick()
    expect(region()).toHaveTextContent('Showing 1 of 3 threats')
    expect(region().firstChild).toBe(before)
  })
})

describe('Review — heading outline (BB-109)', () => {
  it('has H1 > H2 > H3 > H4 with no skipped level', async () => {
    getModelThreats.mockResolvedValue([threat()])
    render(Review, { props: { params: { id: 'm1' } } })
    await screen.findByRole('heading', { level: 3, name: 'SQL Injection' })

    expect(screen.getByRole('heading', { level: 1, name: 'Review Threats' })).toBeInTheDocument()
    expect(screen.getByRole('heading', { level: 2, name: 'Threats' })).toBeInTheDocument()
    expect(screen.getByRole('heading', { level: 4, name: /Comments/ })).toBeInTheDocument()

    const levels = screen.getAllByRole('heading').map(h => Number(h.tagName[1]))
    expect(levels[0]).toBe(1)
    levels.slice(1).forEach((lvl, i) => expect(lvl - levels[i]).toBeLessThanOrEqual(1))
  })

  it('keeps the Threats heading screen-reader-only', async () => {
    render(Review, { props: { params: { id: 'm1' } } })
    expect(screen.getByRole('heading', { level: 2, name: 'Threats' })).toHaveClass('sr-only')
    await waitFor(() => expect(getModelThreats).toHaveBeenCalled())
  })
})
