import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { render, screen } from '@testing-library/svelte'
import { tick } from 'svelte'
import PipelineProgress from './PipelineProgress.svelte'
import { ANNOUNCE_DELAY_MS } from '../lib/announce.js'

// Helper: build a minimal SSE event object
function evt(step, status, extras = {}) {
  return { step, status, message: `${step} ${status}`, timestamp: Date.now(), ...extras }
}

describe('PipelineProgress', () => {
  it('shows "No events yet." when events is empty and not running', () => {
    render(PipelineProgress, { props: { events: [], running: false } })
    expect(screen.getByText('No events yet.')).toBeInTheDocument()
  })

  it('shows "Starting pipeline…" when events is empty and running', () => {
    render(PipelineProgress, { props: { events: [], running: true } })
    expect(screen.getByText('Starting pipeline…')).toBeInTheDocument()
  })

  it('shows 0% progress when no events', () => {
    render(PipelineProgress, { props: { events: [], running: false } })
    expect(screen.getByText('0%')).toBeInTheDocument()
  })

  it('shows 10% after summarize completes', () => {
    const events = [evt('summarize', 'completed')]
    render(PipelineProgress, { props: { events, running: true } })
    expect(screen.getByText('10%')).toBeInTheDocument()
  })

  // A7: a Re-run reused the previous version's summary.
  it('counts a reused summarize as done and marks it', () => {
    const events = [evt('summarize', 'reused', { message: 'Summary reused from v3' })]
    render(PipelineProgress, { props: { events, running: true } })
    expect(screen.getByText('10%')).toBeInTheDocument()
    expect(screen.getByText('Summary reused from v3')).toBeInTheDocument()
    expect(screen.getByText('↺')).toBeInTheDocument()
  })

  it('shows 25% after extract_assets completes', () => {
    const events = [
      evt('summarize', 'completed'),
      evt('extract_assets', 'completed'),
    ]
    render(PipelineProgress, { props: { events, running: true } })
    expect(screen.getByText('25%')).toBeInTheDocument()
  })

  it('shows 40% after extract_flows completes', () => {
    const events = [
      evt('extract_flows', 'completed'),
    ]
    render(PipelineProgress, { props: { events, running: true } })
    expect(screen.getByText('40%')).toBeInTheDocument()
  })

  it('shows 100% when complete event arrives', () => {
    const events = [evt('complete', 'completed')]
    render(PipelineProgress, { props: { events, running: false } })
    expect(screen.getByText('100%')).toBeInTheDocument()
  })

  it('shows 90% after rule_engine completes', () => {
    const events = [evt('rule_engine', 'completed')]
    render(PipelineProgress, { props: { events, running: true } })
    expect(screen.getByText('90%')).toBeInTheDocument()
  })

  it('displays cumulative threat count', () => {
    const events = [
      evt('generate_threats', 'completed', {
        iteration: 1,
        data: { cumulative_threat_count: 12 },
      }),
    ]
    render(PipelineProgress, { props: { events, running: true, totalIterations: 3 } })
    expect(screen.getByText(/12 threats found/)).toBeInTheDocument()
  })

  it('says "1 threat found" for a single threat (BB-65)', () => {
    const events = [
      evt('generate_threats', 'completed', { iteration: 1, data: { cumulative_threat_count: 1 } }),
    ]
    render(PipelineProgress, { props: { events, running: true, totalIterations: 3 } })
    expect(screen.getByText('1 threat found')).toBeInTheDocument()
  })

  it('shows iteration label while running', () => {
    const events = [evt('generate_threats', 'started', { iteration: 2 })]
    render(PipelineProgress, { props: { events, running: true, totalIterations: 3 } })
    expect(screen.getByText('Iteration 2 / 3')).toBeInTheDocument()
  })

  it('shows Complete label when not running and the run completed', () => {
    render(PipelineProgress, { props: { events: [evt('complete', 'completed')], running: false } })
    expect(screen.getByText('100%').previousElementSibling).toHaveTextContent(/^Complete$/)
  })

  it('renders event log entries with step labels', () => {
    const events = [evt('extract_assets', 'completed')]
    render(PipelineProgress, { props: { events, running: false } })
    expect(screen.getByText('Extract Assets')).toBeInTheDocument()
  })

  it('shows gap_satisfied stopped reason banner', () => {
    render(PipelineProgress, { props: { events: [], stoppedReason: 'gap_satisfied' } })
    expect(screen.getByText('Thorough coverage achieved')).toBeInTheDocument()
  })

  it('shows timeout stopped reason banner', () => {
    render(PipelineProgress, { props: { events: [], stoppedReason: 'timeout' } })
    expect(screen.getByText('Pipeline timed out')).toBeInTheDocument()
  })

  it('shows provider_offline stopped reason banner', () => {
    render(PipelineProgress, { props: { events: [], stoppedReason: 'provider_offline' } })
    expect(screen.getByText('Provider offline — rule engine only results')).toBeInTheDocument()
  })

  it('shows max_iterations stopped reason banner', () => {
    render(PipelineProgress, { props: { events: [], stoppedReason: 'max_iterations' } })
    expect(screen.getByText('Max iterations reached')).toBeInTheDocument()
  })

  it('detects dual-framework and computes progress proportionally', () => {
    // 2 completed generate_threats on iteration 1 = dual-framework detected.
    // Use distinct timestamps so the keyed {#each} in the template doesn't
    // throw a duplicate-key error (key = timestamp + step + status).
    // With totalIterations=2, expectedTotal=4, done=2 → 40 + (2/4)*40 = 60%
    const events = [
      evt('generate_threats', 'completed', { iteration: 1, timestamp: 1000 }),
      evt('generate_threats', 'completed', { iteration: 1, timestamp: 1001 }),
    ]
    render(PipelineProgress, { props: { events, running: true, totalIterations: 2 } })
    expect(screen.getByText('60%')).toBeInTheDocument()
  })

  it('renders unknown step names verbatim', () => {
    const events = [evt('custom_step', 'info')]
    render(PipelineProgress, { props: { events, running: false } })
    expect(screen.getByText('custom_step')).toBeInTheDocument()
  })

  it('renders stored_diagram_skipped and vision_unsupported info events via the generic message path', () => {
    const events = [
      evt('summarize', 'info', {
        message: '1 stored diagram skipped (over the current size limit): arch.png',
        timestamp: 1000,
        data: { warning: 'stored_diagram_skipped', skipped: [{ name: 'arch.png', reason: 'too large' }] },
      }),
      evt('summarize', 'info', {
        message: "The Ollama provider doesn't send images; 1 image diagram(s) skipped.",
        timestamp: 1001,
        data: { warning: 'vision_unsupported', ignored: ['arch.png'] },
      }),
    ]
    render(PipelineProgress, { props: { events, running: true } })
    expect(screen.getByText(/1 stored diagram skipped/)).toBeInTheDocument()
    expect(screen.getByText(/Ollama provider doesn't send images/)).toBeInTheDocument()
  })

  // A run the server lost stops "running" without ever completing.
  it('says "Did not finish" when the stream ended without a completed event', () => {
    const events = [evt('summarize', 'started')]
    render(PipelineProgress, { props: { events, running: false } })
    expect(screen.getByText('Did not finish')).toBeInTheDocument()
    expect(screen.queryByText('Complete')).not.toBeInTheDocument()
  })

  it('says "Did not finish" after a failed complete event', () => {
    const events = [evt('summarize', 'started'), evt('complete', 'failed')]
    render(PipelineProgress, { props: { events, running: false } })
    expect(screen.getByText('Did not finish')).toBeInTheDocument()
  })

  it('says "Complete" after a completed complete event', () => {
    const events = [evt('complete', 'completed')]
    render(PipelineProgress, { props: { events, running: false } })
    // The event log has a "Complete" row too, so read the header beside the percentage.
    expect(screen.getByText('100%').previousElementSibling).toHaveTextContent(/^Complete$/)
    expect(screen.queryByText('Did not finish')).not.toBeInTheDocument()
  })
})

describe('PipelineProgress — screen-reader announcements (BB-102)', () => {
  let rerender
  let events

  beforeEach(() => {
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] })
  })

  afterEach(() => {
    vi.useRealTimers()
  })

  const region = () => screen.getByTestId('progress-announcer')

  function start(initial = [], props = {}) {
    events = initial
    ;({ rerender } = render(PipelineProgress, {
      props: { events, running: true, totalIterations: 3, ...props },
    }))
  }

  /** Append events as the SSE stream would, then let the delay pass. */
  async function push(...more) {
    events = [...events, ...more]
    await rerender({ events })
    vi.advanceTimersByTime(ANNOUNCE_DELAY_MS)
    await tick()
  }

  it('renders one empty polite status region before any event', () => {
    start()
    expect(screen.getAllByRole('status')).toHaveLength(1)
    expect(region()).toHaveAttribute('aria-live', 'polite')
    expect(region()).toHaveClass('sr-only')
    expect(region()).toHaveTextContent(/^$/)
  })

  it('does not read out the events already on screen when it mounts', async () => {
    start([evt('summarize', 'completed'), evt('extract_assets', 'started')])
    vi.advanceTimersByTime(5000)
    await tick()
    expect(region()).toHaveTextContent(/^$/)
  })

  it('announces a step starting, with its iteration', async () => {
    start()
    await push(evt('generate_threats', 'started', { iteration: 2 }))
    expect(region()).toHaveTextContent('Generate Threats started, iteration 2 of 3')
  })

  it('announces a step finishing', async () => {
    start()
    await push(evt('extract_assets', 'completed', { message: 'Identified 12 assets/entities' }))
    expect(region()).toHaveTextContent('Extract Assets done')
  })

  it('announces a reused step with the version it came from', async () => {
    start()
    await push(evt('summarize', 'reused', { data: { from_version: 3 } }))
    expect(region()).toHaveTextContent('Summarize reused from version 3')
  })

  it('stays silent for info events', async () => {
    start()
    await push(evt('rule_engine', 'info', { message: 'Matched 4 patterns' }))
    expect(region()).toHaveTextContent(/^$/)
  })

  it('waits for the delay, and announces a burst once, ending on the newest step', async () => {
    start()
    events = [evt('summarize', 'reused', { data: { from_version: 2 } })]
    await rerender({ events })
    vi.advanceTimersByTime(ANNOUNCE_DELAY_MS - 1)
    await tick()
    expect(region()).toHaveTextContent(/^$/)

    await push(evt('extract_assets', 'started'))
    expect(region()).toHaveTextContent(/^Extract Assets started$/)
  })

  it('keeps a warning that a later step arrives right behind', async () => {
    start()
    events = [evt('extract_assets', 'warning', { message: 'The context is stale.' })]
    await rerender({ events })
    await push(evt('summarize', 'started'))
    expect(region()).toHaveTextContent('Warning, Extract Assets: The context is stale. Summarize started')
  })

  it('does not repeat an identical message', async () => {
    start()
    await push(evt('generate_threats', 'started', { iteration: 1 }))
    const node = region().firstChild
    await push(evt('rule_engine', 'info'), evt('generate_threats', 'started', { iteration: 1, timestamp: 2 }))
    expect(region()).toHaveTextContent('Generate Threats started, iteration 1 of 3')
    // Same text node, not re-created: nothing new for a screen reader to read.
    expect(region().firstChild).toBe(node)
  })

  it('announces the run completing, with why it stopped when that matters', async () => {
    start()
    await push(evt('complete', 'completed', {
      message: 'Pipeline complete: 1 iterations, 20 threats',
      data: { stopped_reason: 'provider_offline' },
    }))
    expect(region()).toHaveTextContent(
      'Pipeline complete: 1 iterations, 20 threats. Provider offline — rule engine only results',
    )
  })

  it('announces the run failing', async () => {
    start()
    await push(evt('complete', 'failed', { message: 'Pipeline failed: provider error' }))
    expect(region()).toHaveTextContent('Pipeline failed: provider error')
  })

  it('announces a step failing', async () => {
    start()
    await push(evt('summarize_code', 'failed', { message: 'Code context unavailable — continuing without' }))
    expect(region()).toHaveTextContent('Analyze Code failed: Code context unavailable — continuing without')
  })

  it('says the run did not finish when it stops without a complete event', async () => {
    start()
    await push(evt('summarize', 'started'))
    await rerender({ events, running: false })
    vi.advanceTimersByTime(ANNOUNCE_DELAY_MS)
    await tick()
    expect(region()).toHaveTextContent('The pipeline did not finish')
  })

  it('announces a re-run from its first step after the log is cleared', async () => {
    start()
    await push(evt('summarize', 'started'))
    events = []
    await rerender({ events })
    await push(evt('summarize', 'started', { timestamp: 99 }))
    expect(region()).toHaveTextContent('Summarize started')
  })
})
