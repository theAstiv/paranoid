import { describe, it, expect } from 'vitest'
import { render, screen, fireEvent } from '@testing-library/svelte'
import PreFlightPanel from './PreFlightPanel.svelte'

const errorGap = { field: 'description', severity: 'error', message: 'Too short.' }
const warnGap = { field: 'target_users', severity: 'warning', message: 'Not specified.' }
const infoGap = { field: 'tech_stack', severity: 'info', message: 'Consider adding.' }

describe('PreFlightPanel', () => {
  it('shows spinner and loading text while loading', () => {
    render(PreFlightPanel, { props: { title: 'Description coverage', loading: true, gaps: [] } })
    expect(screen.getByText(/Checking description coverage/i)).toBeInTheDocument()
  })

  it('shows "looks good" when no gaps and not loading', () => {
    render(PreFlightPanel, { props: { title: 'Assumptions coverage', loading: false, gaps: [] } })
    expect(screen.getByText(/Assumptions coverage looks good/i)).toBeInTheDocument()
  })

  it('shows gap count in header when gaps exist', () => {
    render(PreFlightPanel, { props: { title: 'Description coverage', loading: false, gaps: [errorGap, warnGap] } })
    expect(screen.getByText(/2 gaps detected/i)).toBeInTheDocument()
  })

  it('lists two gaps on the same field and severity (the AI check can report both)', () => {
    const second = { ...warnGap, message: 'Also missing the admin users.' }
    render(PreFlightPanel, { props: { title: 'Assumptions', loading: false, gaps: [warnGap, second] } })
    expect(screen.getByText('Not specified.')).toBeInTheDocument()
    expect(screen.getByText('Also missing the admin users.')).toBeInTheDocument()
  })

  it('shows singular "gap" for exactly one gap', () => {
    render(PreFlightPanel, { props: { title: 'Coverage', loading: false, gaps: [errorGap] } })
    expect(screen.getByText(/1 gap detected/i)).toBeInTheDocument()
  })

  it('renders gap messages when open', () => {
    render(PreFlightPanel, {
      props: { title: 'Coverage', loading: false, gaps: [errorGap, warnGap], collapsed: false }
    })
    expect(screen.getByText('Too short.')).toBeInTheDocument()
    expect(screen.getByText('Not specified.')).toBeInTheDocument()
  })

  it('renders severity badges for each gap', () => {
    render(PreFlightPanel, {
      props: { title: 'Coverage', loading: false, gaps: [errorGap, warnGap, infoGap], collapsed: false }
    })
    expect(screen.getByText('error')).toBeInTheDocument()
    expect(screen.getByText('warning')).toBeInTheDocument()
    expect(screen.getByText('info')).toBeInTheDocument()
  })

  it('replaces underscores with spaces in field name', () => {
    render(PreFlightPanel, {
      props: { title: 'Coverage', loading: false, gaps: [warnGap], collapsed: false }
    })
    expect(screen.getByText(/target users:/i)).toBeInTheDocument()
  })

  it('starts collapsed when collapsed prop is true', () => {
    render(PreFlightPanel, {
      props: { title: 'Coverage', loading: false, gaps: [errorGap], collapsed: true }
    })
    // Gap message should not be visible when collapsed
    expect(screen.queryByText('Too short.')).toBeNull()
  })

  it('expands when header button is clicked', async () => {
    render(PreFlightPanel, {
      props: { title: 'Coverage', loading: false, gaps: [errorGap], collapsed: true }
    })
    expect(screen.queryByText('Too short.')).toBeNull()
    // Click the header button to expand
    const header = screen.getByRole('button')
    await fireEvent.click(header)
    expect(screen.getByText('Too short.')).toBeInTheDocument()
  })

  it('hides chevron SVG while loading', () => {
    // The template renders the chevron only when !loading (`{#if !loading}`).
    // The spinner is present instead. We verify by counting SVG elements:
    // loading=true → 1 SVG (spinner); loading=false, no gaps → 2 SVGs (tick + chevron).
    const { container: loadingContainer } = render(PreFlightPanel, {
      props: { title: 'Coverage', loading: true, gaps: [] },
    })
    const svgsWhileLoading = loadingContainer.querySelectorAll('svg')

    const { container: doneContainer } = render(PreFlightPanel, {
      props: { title: 'Coverage', loading: false, gaps: [] },
    })
    const svgsWhenDone = doneContainer.querySelectorAll('svg')

    // Fewer SVGs while loading (no chevron), more when done (tick + chevron).
    expect(svgsWhileLoading.length).toBeLessThan(svgsWhenDone.length)
  })

  it('applies critical border for errors', () => {
    const { container } = render(PreFlightPanel, {
      props: { title: 'Coverage', loading: false, gaps: [errorGap] }
    })
    const wrapper = container.firstChild
    expect(wrapper.className).toContain('border-c-critical')
  })

  it('applies high border for warnings only', () => {
    const { container } = render(PreFlightPanel, {
      props: { title: 'Coverage', loading: false, gaps: [warnGap] }
    })
    const wrapper = container.firstChild
    expect(wrapper.className).toContain('border-c-high')
  })

  it('applies green border when no gaps', () => {
    const { container } = render(PreFlightPanel, {
      props: { title: 'Coverage', loading: false, gaps: [] }
    })
    const wrapper = container.firstChild
    expect(wrapper.className).toContain('border-c-green')
  })
})

describe('PreFlightPanel — contradictions card', () => {
  const hashClash = {
    kind: 'hash_algorithm',
    severity: 'warning',
    message: 'The description says “bcrypt” but the assumptions say “MD5”.',
    left: { source: 'description', excerpt: 'Passwords are hashed with bcrypt.' },
    right: { source: 'assumptions', excerpt: 'Legacy passwords use MD5.' },
  }
  const missingNode = {
    kind: 'diagram_node',
    severity: 'info',
    message: 'Diagram node “Payment Gateway” is not mentioned in the description.',
    left: { source: 'diagram', excerpt: 'Payment Gateway' },
    right: { source: 'description', excerpt: '' },
  }

  it('counts contradictions in the header and shows both sides of each', () => {
    render(PreFlightPanel, {
      props: { title: 'Consistency', loading: false, gaps: [], contradictions: [hashClash, missingNode] },
    })
    expect(screen.getByText('Consistency: 2 contradictions')).toBeInTheDocument()
    const card = screen.getByRole('region', { name: 'Contradictions' })
    expect(card).toHaveTextContent('hash algorithm:')
    expect(card).toHaveTextContent('Passwords are hashed with bcrypt.')
    expect(card).toHaveTextContent('Legacy passwords use MD5.')
    expect(card).toHaveTextContent('Assumptions')
    // An empty excerpt is an absence, shown as such rather than as a blank.
    expect(screen.getByText('not mentioned')).toBeInTheDocument()
  })

  it('lists warnings before infos and tints the panel like a warning', () => {
    const { container } = render(PreFlightPanel, {
      props: { title: 'Consistency', loading: false, gaps: [], contradictions: [missingNode, hashClash] },
    })
    const chips = Array.from(screen.getByRole('region', { name: 'Contradictions' }).querySelectorAll('li > div > span:first-child'))
    expect(chips.map(c => c.textContent.trim())).toEqual(['warning', 'info'])
    expect(container.firstChild.className).toContain('border-c-high')
  })

  it('joins the gap and contradiction counts', () => {
    render(PreFlightPanel, {
      props: { title: 'Coverage', loading: false, gaps: [warnGap], contradictions: [hashClash] },
    })
    expect(screen.getByText('Coverage: 1 gap detected · 1 contradiction')).toBeInTheDocument()
  })

  it('treats an error-severity contradiction as an error', () => {
    const { container } = render(PreFlightPanel, {
      props: { title: 'Consistency', loading: false, gaps: [], contradictions: [{ ...hashClash, severity: 'error' }] },
    })
    expect(container.firstChild.className).toContain('border-c-critical')
  })

  it('hides the card while loading and when collapsed', async () => {
    const { rerender } = render(PreFlightPanel, {
      props: { title: 'Consistency', loading: true, gaps: [], contradictions: [hashClash] },
    })
    expect(screen.queryByRole('region', { name: 'Contradictions' })).toBeNull()
    await rerender({ title: 'Consistency', loading: false, gaps: [], contradictions: [hashClash] })
    expect(screen.getByRole('region', { name: 'Contradictions' })).toBeInTheDocument()
    await fireEvent.click(screen.getByRole('button'))
    expect(screen.queryByRole('region', { name: 'Contradictions' })).toBeNull()
  })

  it('says when the AI check timed out', () => {
    render(PreFlightPanel, {
      props: { title: 'Consistency', loading: false, gaps: [], contradictions: [], llmSkipped: 'timeout' },
    })
    expect(screen.getByText(/AI check took too long/)).toBeInTheDocument()
  })

  it('says nothing about a timeout otherwise', () => {
    render(PreFlightPanel, { props: { title: 'Consistency', loading: false, gaps: [] } })
    expect(screen.queryByText(/AI check took too long/)).toBeNull()
  })
})
