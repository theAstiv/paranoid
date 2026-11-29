import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { render, screen, fireEvent, waitFor } from '@testing-library/svelte'
import { get } from 'svelte/store'
import NewModel from './NewModel.svelte'

vi.mock('svelte-spa-router', async () => {
  const { writable } = await import('svelte/store')
  return {
    link: () => ({ destroy: () => {} }),
    push: vi.fn(),
    querystring: writable(''),
  }
})

vi.mock('../lib/api.js', () => ({
  createModel: vi.fn(),
  // Accepts the run by default (onOpen, the 6th argument); a test can reject it.
  subscribeToRun: vi.fn((id, fd, onEvent, onError, onDone, onOpen) => { onOpen?.(); return vi.fn() }),
  listCodeSources: vi.fn(),
  analyzeBundle: vi.fn(),
  getModel: vi.fn(),
}))

vi.mock('../lib/mermaid_check.js', () => ({ checkMermaidSource: vi.fn() }))

vi.mock('../lib/stores.js', async (importOriginal) => {
  const actual = await importOriginal()
  return { ...actual, notify: vi.fn() }
})

import { push, querystring } from 'svelte-spa-router'
import { createModel, subscribeToRun, listCodeSources, analyzeBundle } from '../lib/api.js'
import { checkMermaidSource } from '../lib/mermaid_check.js'
import { notify, config, currentProject, currentUser, pipelineRunning } from '../lib/stores.js'

async function goToStep(n) {
  for (let i = 0; i < n; i++) {
    await fireEvent.click(screen.getByText('Next'))
  }
}

beforeEach(() => {
  vi.clearAllMocks()
  sessionStorage.clear()
  querystring.set('')
  config.set(null)
  currentProject.set(null)
  pipelineRunning.set(false)
  listCodeSources.mockResolvedValue([])
  checkMermaidSource.mockResolvedValue(null)
  analyzeBundle.mockReset()
})

// An image upload starts a FileReader.readAsDataURL that no test waits for, and
// jsdom finishes it in a setImmediate. Under CI load that callback could run after
// the environment was torn down and throw "Expected an Uint8Array" as an unhandled
// error, failing the run although every test passed. Let it finish here instead.
afterEach(async () => {
  await new Promise((resolve) => setImmediate(resolve))
  await new Promise((resolve) => setImmediate(resolve))
})

describe('NewModel — step 0 (title & framework)', () => {
  it('disables Next until a title is entered', async () => {
    render(NewModel)
    expect(screen.getByText('Next')).toBeDisabled()
    await fireEvent.input(screen.getByLabelText('Model title'), { target: { value: 'My System' } })
    expect(screen.getByText('Next')).not.toBeDisabled()
  })

  it('defaults to STRIDE and shows its category description', () => {
    render(NewModel)
    expect(screen.getByText(/Spoofing, Tampering, Repudiation/)).toBeInTheDocument()
  })

  it('switches the framework description when MAESTRO is selected', async () => {
    render(NewModel)
    await fireEvent.click(screen.getByRole('radio', { name: 'MAESTRO' }))
    expect(screen.getByText(/AI\/ML-specific: Model Security/)).toBeInTheDocument()
  })

  it('groups the framework radios under one name and legend (BB-107)', () => {
    render(NewModel)
    const radios = ['STRIDE', 'MAESTRO', 'HYBRID'].map(name => screen.getByRole('radio', { name }))
    expect(new Set(radios.map(r => r.name))).toEqual(new Set(['framework']))
    expect(screen.getByRole('group', { name: 'Threat framework' })).toBeInTheDocument()
  })

  it('has a page heading (BB-109)', () => {
    render(NewModel)
    expect(screen.getByRole('heading', { level: 1, name: 'New Threat Model' })).toBeInTheDocument()
  })
})

describe('NewModel — step 1 (description)', () => {
  it('does not animate the description textarea', async () => {
    render(NewModel)
    await fireEvent.input(screen.getByLabelText('Model title'), { target: { value: 'Sys' } })
    await fireEvent.click(screen.getByText('Next'))
    expect(screen.getByLabelText('System description').className).not.toMatch(/animate-/)
  })

  it('disables Next until at least 10 characters are entered', async () => {
    render(NewModel)
    await fireEvent.input(screen.getByLabelText('Model title'), { target: { value: 'Sys' } })
    await fireEvent.click(screen.getByText('Next'))
    expect(screen.getByText('Next')).toBeDisabled()

    await fireEvent.input(screen.getByLabelText('System description'), { target: { value: 'short' } })
    expect(screen.getByText('Next')).toBeDisabled()

    await fireEvent.input(screen.getByLabelText('System description'), { target: { value: 'a valid description here' } })
    expect(screen.getByText('Next')).not.toBeDisabled()
  })

  it('flags coverage gaps for a long description missing key topics', async () => {
    render(NewModel)
    await fireEvent.click(screen.getByText('Next'))
    const longButVague = 'x'.repeat(85)
    await fireEvent.input(screen.getByLabelText('System description'), { target: { value: longButVague } })
    expect(screen.getByText('Coverage gaps detected — consider adding:')).toBeInTheDocument()
    expect(screen.getByText(/No auth mechanism mentioned/)).toBeInTheDocument()
  })

  it('shows "looks complete" when the description covers auth, boundaries, flows, and external systems', async () => {
    render(NewModel)
    await fireEvent.click(screen.getByText('Next'))
    const good = 'The internet-facing API gateway sends requests to an internal auth service using OAuth tokens, then stores data in an external database.'
    await fireEvent.input(screen.getByLabelText('System description'), { target: { value: good } })
    expect(screen.getByText('Description looks complete')).toBeInTheDocument()
  })
})

describe('NewModel — step 2 (diagram)', () => {
  function mkFile(name, sizeBytes) {
    return new File([new Uint8Array(sizeBytes)], name)
  }

  async function toStep2() {
    render(NewModel)
    await fireEvent.input(screen.getByLabelText('Model title'), { target: { value: 'Sys' } })
    await goToStep(2)
  }

  it('adds multiple files and shows a named row for each', async () => {
    await toStep2()
    const a = mkFile('a.png', 1024)
    const b = mkFile('b.mmd', 256)
    await fireEvent.change(screen.getByLabelText(/Architecture diagrams/), { target: { files: [a, b] } })

    expect(screen.getByLabelText('Diagram name: a')).toBeInTheDocument()
    expect(screen.getByLabelText('Diagram name: b')).toBeInTheDocument()
  })

  // BB-125: a Mermaid file that doesn't parse is flagged in its row at upload.
  it('flags a Mermaid file that does not parse, and not one that does', async () => {
    await toStep2()
    checkMermaidSource.mockImplementation(async (text) => (text.startsWith('graph') ? null : 'No diagram type detected'))
    const good = new File(['graph TD\nA --> B'], 'good.mmd')
    const bad = new File(['just some prose'], 'bad.txt')
    await fireEvent.change(screen.getByLabelText(/Architecture diagrams/), { target: { files: [good, bad] } })

    await waitFor(() => expect(screen.getByRole('alert')).toHaveTextContent("Mermaid can't parse this file: No diagram type detected"))
    expect(screen.getAllByRole('alert')).toHaveLength(1)
    expect(screen.getByLabelText('Diagram name: good')).toBeInTheDocument()
    expect(screen.getByLabelText('Diagram name: bad')).toBeInTheDocument()
  })

  it('sends the Mermaid source to the pre-flight check and shows its contradictions', async () => {
    analyzeBundle.mockResolvedValue({
      description: { gaps: [], is_sufficient: true },
      assumptions: { gaps: [], is_sufficient: true },
      contradictions: [{
        kind: 'diagram_node',
        severity: 'info',
        message: 'Diagram node “Billing” is not mentioned in the description.',
        left: { source: 'diagram', excerpt: 'Billing' },
        right: { source: 'description', excerpt: '' },
      }],
      llm_skipped: null,
    })
    render(NewModel)
    await fireEvent.input(screen.getByLabelText('Model title'), { target: { value: 'Sys' } })
    await fireEvent.click(screen.getByText('Next'))
    await fireEvent.input(screen.getByLabelText('System description'), { target: { value: 'An internet-facing API gateway. '.repeat(8) } })
    await fireEvent.click(screen.getByText('Next'))
    const src = 'graph TD\n  a[Gateway] --> b[Billing]'
    await fireEvent.change(screen.getByLabelText(/Architecture diagrams/), { target: { files: [new File([src], 'arch.mmd')] } })

    await waitFor(
      () => expect(analyzeBundle).toHaveBeenLastCalledWith(expect.objectContaining({ mermaidDiagrams: [src] })),
      { timeout: 3000 },
    )
    await goToStep(6) // step 2 → Review & Run (8)
    await waitFor(() => expect(screen.getByText('Consistency: 1 contradiction')).toBeInTheDocument())
  })

  it('does not check images', async () => {
    await toStep2()
    await fireEvent.change(screen.getByLabelText(/Architecture diagrams/), { target: { files: [mkFile('a.png', 64)] } })
    expect(checkMermaidSource).not.toHaveBeenCalled()
  })

  it('rejects an oversize file without dropping an already-accepted one', async () => {
    await toStep2()
    const good = mkFile('a.png', 1024)
    await fireEvent.change(screen.getByLabelText(/Architecture diagrams/), { target: { files: [good] } })
    expect(screen.getByLabelText('Diagram name: a')).toBeInTheDocument()

    const big = mkFile('too-big.png', 4 * 1024 * 1024)
    await fireEvent.change(screen.getByLabelText(/Architecture diagrams/), { target: { files: [big] } })

    expect(notify).toHaveBeenCalledWith('error', expect.stringContaining('too large'))
    expect(screen.getByLabelText('Diagram name: a')).toBeInTheDocument()
    expect(screen.queryByLabelText('Diagram name: too-big')).toBeNull()
  })

  it('blocks a 6th file once 5 are already accepted', async () => {
    await toStep2()
    const five = ['a', 'b', 'c', 'd', 'e'].map(n => mkFile(`${n}.mmd`, 64))
    await fireEvent.change(screen.getByLabelText(/Architecture diagrams/), { target: { files: five } })
    for (const n of ['a', 'b', 'c', 'd', 'e']) {
      expect(screen.getByLabelText(`Diagram name: ${n}`)).toBeInTheDocument()
    }

    const sixth = mkFile('f.mmd', 64)
    await fireEvent.change(screen.getByLabelText(/Architecture diagrams/), { target: { files: [sixth] } })

    expect(notify).toHaveBeenCalledWith('error', expect.stringContaining('maximum 5 diagrams'))
    expect(screen.queryByLabelText('Diagram name: f')).toBeNull()
  })

  it('removes only the targeted row', async () => {
    await toStep2()
    const a = mkFile('a.mmd', 64)
    const b = mkFile('b.mmd', 64)
    await fireEvent.change(screen.getByLabelText(/Architecture diagrams/), { target: { files: [a, b] } })

    await fireEvent.click(screen.getByLabelText('Remove diagram: a'))

    expect(screen.queryByLabelText('Diagram name: a')).toBeNull()
    expect(screen.getByLabelText('Diagram name: b')).toBeInTheDocument()
  })

  it('renames a row and reflects the new label', async () => {
    await toStep2()
    const a = mkFile('a.mmd', 64)
    await fireEvent.change(screen.getByLabelText(/Architecture diagrams/), { target: { files: [a] } })

    await fireEvent.change(screen.getByLabelText('Diagram name: a'), { target: { value: 'Custom Name' } })

    expect(screen.getByLabelText('Diagram name: Custom Name')).toBeInTheDocument()
  })

  it('submits accepted files under diagrams/diagram_names in FormData', async () => {
    createModel.mockResolvedValue({ id: 'model-diag' })
    render(NewModel)
    await fireEvent.input(screen.getByLabelText('Model title'), { target: { value: 'Sys' } })
    await goToStep(2)
    const a = mkFile('a.mmd', 64)
    const b = mkFile('b.png', 1024)
    await fireEvent.change(screen.getByLabelText(/Architecture diagrams/), { target: { files: [a, b] } })
    await goToStep(6)

    await fireEvent.click(screen.getByText('Create & Run'))

    await waitFor(() => expect(subscribeToRun).toHaveBeenCalled())
    const fd = subscribeToRun.mock.calls[0][1]
    expect(fd.getAll('diagrams')).toEqual([a, b])
    expect(JSON.parse(fd.get('diagram_names'))).toEqual(['a', 'b'])
  })
})

describe('NewModel — step 3 (code source)', () => {
  it('loads and lists ready code sources when the step is reached', async () => {
    listCodeSources.mockResolvedValue([
      { id: 'src-1', name: 'backend-repo', git_url: 'https://github.com/x/y', last_index_status: 'ready' },
      { id: 'src-2', name: 'not-ready-repo', git_url: 'https://github.com/x/z', last_index_status: 'indexing' },
    ])
    render(NewModel)
    await fireEvent.input(screen.getByLabelText('Model title'), { target: { value: 'Sys' } })
    await goToStep(3)

    await waitFor(() => expect(listCodeSources).toHaveBeenCalled())
    expect(screen.getByText('backend-repo')).toBeInTheDocument()
    expect(screen.queryByText('not-ready-repo')).toBeNull()
  })

  it('asks only for the current project’s sources', async () => {
    currentProject.set({ id: 'p1', name: 'Alpha' })
    render(NewModel)
    await fireEvent.input(screen.getByLabelText('Model title'), { target: { value: 'Sys' } })
    await goToStep(3)

    await waitFor(() => expect(listCodeSources).toHaveBeenCalledWith({ project_id: 'p1' }))
  })

  it('ignores a source list that arrives after the project changed', async () => {
    let resolveOld
    listCodeSources.mockImplementationOnce(() => new Promise((r) => { resolveOld = r }))
    currentProject.set({ id: 'p1', name: 'Alpha' })
    render(NewModel)
    await fireEvent.input(screen.getByLabelText('Model title'), { target: { value: 'Sys' } })
    await goToStep(3)
    await waitFor(() => expect(listCodeSources).toHaveBeenCalledTimes(1))

    listCodeSources.mockResolvedValueOnce([
      { id: 'n', name: 'new-repo', git_url: 'https://github.com/x/n', last_index_status: 'ready' },
    ])
    currentProject.set({ id: 'p2', name: 'Beta' })
    await waitFor(() => expect(screen.getByText('new-repo')).toBeInTheDocument())

    resolveOld([
      { id: 'o', name: 'old-repo', git_url: 'https://github.com/x/o', last_index_status: 'ready' },
    ])
    await new Promise((r) => setTimeout(r, 0))
    expect(screen.queryByText('old-repo')).toBeNull()
    expect(screen.getByText('new-repo')).toBeInTheDocument()
  })

  it('shows an empty state when there are no ready sources', async () => {
    render(NewModel)
    await fireEvent.input(screen.getByLabelText('Model title'), { target: { value: 'Sys' } })
    await goToStep(3)
    await waitFor(() => expect(screen.getByText('No indexed sources available.')).toBeInTheDocument())
  })
})

describe('NewModel — step 4 (dependencies)', () => {
  async function toStep4() {
    render(NewModel)
    await fireEvent.input(screen.getByLabelText('Model title'), { target: { value: 'Sys' } })
    await goToStep(4)
  }

  it('shows the manifest upload field and no lockfile field until a manifest is chosen', async () => {
    await toStep4()
    expect(screen.getByLabelText('package.json')).toBeInTheDocument()
    expect(screen.queryByLabelText(/package-lock.json/)).toBeNull()
  })

  it('reveals the lockfile field and analysis depth choice once a manifest is uploaded', async () => {
    await toStep4()
    const file = new File(['{"name":"x","dependencies":{}}'], 'my-manifest.json', { type: 'application/json' })
    await fireEvent.change(screen.getByLabelText('package.json'), { target: { files: [file] } })
    expect(screen.getByText('my-manifest.json')).toBeInTheDocument()
    expect(screen.getByLabelText(/package-lock.json/)).toBeInTheDocument()
    expect(screen.getByRole('radio', { name: 'Fast (npm)' })).toBeInTheDocument()
    expect(screen.getByRole('radio', { name: 'Deep (npm + GitHub drift)' })).toBeInTheDocument()
  })

  it('groups the analysis depth radios under one name and legend (BB-107)', async () => {
    await toStep4()
    const file = new File(['{"name":"x","dependencies":{}}'], 'm.json', { type: 'application/json' })
    await fireEvent.change(screen.getByLabelText('package.json'), { target: { files: [file] } })
    const fast = screen.getByRole('radio', { name: 'Fast (npm)' })
    const deep = screen.getByRole('radio', { name: 'Deep (npm + GitHub drift)' })
    expect(fast.name).toBe('deps-source')
    expect(deep.name).toBe('deps-source')
    expect(screen.getByRole('group', { name: 'Analysis depth' })).toBeInTheDocument()
  })

  it('rejects a manifest file over 1 MB and does not keep a previously accepted one', async () => {
    await toStep4()
    const good = new File(['{"name":"x","dependencies":{}}'], 'my-manifest.json', { type: 'application/json' })
    await fireEvent.change(screen.getByLabelText('package.json'), { target: { files: [good] } })
    expect(screen.getByText('my-manifest.json')).toBeInTheDocument()

    const big = new File([new Uint8Array(1024 * 1024 + 1)], 'too-big.json', { type: 'application/json' })
    await fireEvent.change(screen.getByLabelText('package.json'), { target: { files: [big] } })
    expect(notify).toHaveBeenCalledWith('error', expect.stringContaining('1 MB'))
    // The stale accepted manifest must not linger — the field reverts to empty.
    expect(screen.queryByText('my-manifest.json')).toBeNull()
    expect(screen.queryByLabelText(/package-lock.json/)).toBeNull()
  })

  it('clears a previously chosen lockfile when the manifest is replaced', async () => {
    await toStep4()
    const manifest1 = new File(['{"name":"x"}'], 'manifest1.json', { type: 'application/json' })
    await fireEvent.change(screen.getByLabelText('package.json'), { target: { files: [manifest1] } })
    const lockfile = new File(['{}'], 'my-lockfile.json', { type: 'application/json' })
    await fireEvent.change(screen.getByLabelText(/package-lock.json/), { target: { files: [lockfile] } })
    expect(screen.getByText('my-lockfile.json')).toBeInTheDocument()

    // Clear the manifest input, then choose a new manifest.
    await fireEvent.change(screen.getByLabelText('package.json'), { target: { files: [] } })
    const manifest2 = new File(['{"name":"y"}'], 'manifest2.json', { type: 'application/json' })
    await fireEvent.change(screen.getByLabelText('package.json'), { target: { files: [manifest2] } })

    // The lockfile field is back to unset — the stale File object was cleared.
    expect(screen.queryByText('my-lockfile.json')).toBeNull()
    // The {#key manifestFile} block recreates the lockfile <input>, so its
    // native file list is reset too, not just the displayed filename text.
    expect(screen.getByLabelText(/package-lock.json/).files.length).toBe(0)
  })

  it('shows a disabled message instead of the upload UI when DEPS_ANALYSIS_ENABLED is false', async () => {
    config.set({ deps_analysis_enabled: false })
    await toStep4()
    expect(screen.getByText('Dependency analysis is disabled on this instance.')).toBeInTheDocument()
    expect(screen.queryByLabelText('package.json')).toBeNull()
  })
})

describe('NewModel — step 5 (assumptions)', () => {
  async function toStep5() {
    render(NewModel)
    await fireEvent.input(screen.getByLabelText('Model title'), { target: { value: 'Sys' } })
    await goToStep(5)
  }

  it('adds an assumption to the list', async () => {
    await toStep5()
    await fireEvent.input(screen.getByPlaceholderText(/TLS 1.3 enforced/), { target: { value: 'MFA required for admins' } })
    await fireEvent.click(screen.getByText('Add'))
    expect(screen.getByText('MFA required for admins')).toBeInTheDocument()
  })

  it('adds an assumption on Enter key', async () => {
    await toStep5()
    const input = screen.getByPlaceholderText(/TLS 1.3 enforced/)
    await fireEvent.input(input, { target: { value: 'Rate limiting enabled' } })
    await fireEvent.keyDown(input, { key: 'Enter' })
    expect(screen.getByText('Rate limiting enabled')).toBeInTheDocument()
  })

  it('removes an assumption', async () => {
    await toStep5()
    await fireEvent.input(screen.getByPlaceholderText(/TLS 1.3 enforced/), { target: { value: 'Temp assumption' } })
    await fireEvent.click(screen.getByText('Add'))
    expect(screen.getByText('Temp assumption')).toBeInTheDocument()

    const [removeBtn] = screen.getAllByRole('button').filter(b => b.closest('li'))
    await fireEvent.click(removeBtn)
    expect(screen.queryByText('Temp assumption')).toBeNull()
  })

  it('keeps an assumption that was typed but not added when moving on (BB-123)', async () => {
    await toStep5()
    await fireEvent.input(screen.getByPlaceholderText(/TLS 1.3 enforced/), { target: { value: 'Never added' } })
    await fireEvent.click(screen.getByText('Next'))
    await fireEvent.click(screen.getByText('Back'))
    expect(screen.getByText('Never added')).toBeInTheDocument()
  })

  it('sends an assumption typed but not added on Create & Run (BB-123)', async () => {
    createModel.mockResolvedValue({ id: 'model-a' })
    render(NewModel)
    await fireEvent.input(screen.getByLabelText('Model title'), { target: { value: 'Sys' } })
    await goToStep(5)
    await fireEvent.input(screen.getByPlaceholderText(/TLS 1.3 enforced/), { target: { value: 'Pending one' } })
    await goToStep(3)

    await fireEvent.click(screen.getByText('Create & Run'))

    await waitFor(() => expect(subscribeToRun).toHaveBeenCalled())
    expect(JSON.parse(subscribeToRun.mock.calls[0][1].get('assumptions'))).toEqual(['Pending one'])
  })

  it('names the assumption input (BB-101)', async () => {
    await toStep5()
    expect(screen.getByRole('textbox', { name: 'New assumption' })).toBeInTheDocument()
  })
})

describe('NewModel — step 6 (iterations)', () => {
  it('defaults to 3 iterations and updates the label when changed', async () => {
    render(NewModel)
    await fireEvent.input(screen.getByLabelText('Model title'), { target: { value: 'Sys' } })
    await goToStep(6)
    expect(screen.getByText('3', { selector: 'span' })).toBeInTheDocument()

    const slider = screen.getByLabelText(/Iteration count/)
    await fireEvent.input(slider, { target: { value: '10' } })
    expect(screen.getByText('10', { selector: 'span' })).toBeInTheDocument()
  })
})

describe('NewModel — step 7 (AI components)', () => {
  it('shows a checkbox for STRIDE and toggles hasAiComponents', async () => {
    render(NewModel)
    await fireEvent.input(screen.getByLabelText('Model title'), { target: { value: 'Sys' } })
    await goToStep(7)
    expect(screen.getByText('System includes AI/ML components')).toBeInTheDocument()
  })

  it('shows an informational note instead of a checkbox for MAESTRO', async () => {
    render(NewModel)
    await fireEvent.input(screen.getByLabelText('Model title'), { target: { value: 'Sys' } })
    await fireEvent.click(screen.getByRole('radio', { name: 'MAESTRO' }))
    await goToStep(7)
    expect(screen.getByText(/MAESTRO framework already generates/)).toBeInTheDocument()
    expect(screen.queryByText('System includes AI/ML components')).toBeNull()
  })

  it('defaults scoring method to DREAD only', async () => {
    render(NewModel)
    await fireEvent.input(screen.getByLabelText('Model title'), { target: { value: 'Sys' } })
    await goToStep(7)
    const btn = screen.getByRole('button', { name: 'DREAD only' })
    expect(btn.className).toContain('chip-accent')
  })

  it('switches the selected scoring method chip on click', async () => {
    render(NewModel)
    await fireEvent.input(screen.getByLabelText('Model title'), { target: { value: 'Sys' } })
    await goToStep(7)
    await fireEvent.click(screen.getByRole('button', { name: 'Both' }))
    expect(screen.getByRole('button', { name: 'Both' }).className).toContain('chip-accent')
    expect(screen.getByRole('button', { name: 'DREAD only' }).className).not.toContain('chip-accent')
  })

  // BB-106: the chosen scoring method is announced and check-marked.
  it('marks the chosen scoring method with aria-pressed and a check', async () => {
    render(NewModel)
    await fireEvent.input(screen.getByLabelText('Model title'), { target: { value: 'Sys' } })
    await goToStep(7)
    const dread = screen.getByRole('button', { name: 'DREAD only' })
    const cvss = screen.getByRole('button', { name: 'CVSS only' })
    expect(dread).toHaveAttribute('aria-pressed', 'true')
    expect(dread.querySelector('[data-selected-mark]')).not.toBeNull()
    expect(cvss).toHaveAttribute('aria-pressed', 'false')
    expect(cvss.querySelector('[data-selected-mark]')).toBeNull()

    await fireEvent.click(cvss)
    expect(cvss).toHaveAttribute('aria-pressed', 'true')
    expect(cvss.querySelector('[data-selected-mark]')).not.toBeNull()
    expect(dread).toHaveAttribute('aria-pressed', 'false')
    expect(dread.querySelector('[data-selected-mark]')).toBeNull()
  })
})

describe('NewModel — step 8 (review & submit)', () => {
  async function toReview({ title = 'My System' } = {}) {
    render(NewModel)
    await fireEvent.input(screen.getByLabelText('Model title'), { target: { value: title } })
    await goToStep(8)
  }

  it('shows a summary of the entered values', async () => {
    await toReview()
    expect(screen.getByText('My System')).toBeInTheDocument()
    expect(screen.getByText('STRIDE', { selector: 'dd' })).toBeInTheDocument()
  })

  it('warns when the configured provider has no API key set', async () => {
    config.set({ default_provider: 'anthropic', anthropic_api_key_set: false })
    await toReview()
    expect(screen.getByText(/No API key configured for anthropic/)).toBeInTheDocument()
    expect(screen.getByText('Create & Run')).toBeDisabled()
  })

  it('disables Create & Run for a signed-in user with no project, and enables it once one is set', async () => {
    currentUser.set({ id: 'u1', username: 'member' })
    await toReview()
    expect(screen.getByText('Create & Run')).toBeDisabled()
    currentProject.set({ id: 'p1', name: 'Demo' })
    await waitFor(() => expect(screen.getByText('Create & Run')).not.toBeDisabled())
    currentUser.set(null)
  })

  it('creates the model, subscribes to the run, and navigates to it', async () => {
    createModel.mockResolvedValue({ id: 'model-123' })
    await toReview()

    await fireEvent.click(screen.getByText('Create & Run'))

    await waitFor(() => expect(createModel).toHaveBeenCalledWith(
      expect.objectContaining({ title: 'My System', framework: 'STRIDE', iteration_count: 3 })
    ))
    await waitFor(() => expect(subscribeToRun).toHaveBeenCalled())
    expect(subscribeToRun.mock.calls[0][0]).toBe('model-123')
    await waitFor(() => expect(push).toHaveBeenCalledWith('/models/model-123'))
  })

  it('asks the server to discard the new model if it rejects the run (BB-122)', async () => {
    createModel.mockResolvedValue({ id: 'model-123' })
    await toReview()

    await fireEvent.click(screen.getByText('Create & Run'))

    await waitFor(() => expect(subscribeToRun).toHaveBeenCalled())
    expect(subscribeToRun.mock.calls[0][1].get('discard_model_on_reject')).toBe('true')
  })

  it('stays on the wizard with its input when the run is rejected (BB-122)', async () => {
    createModel.mockResolvedValue({ id: 'model-123' })
    subscribeToRun.mockImplementationOnce((id, fd, onEvent, onError, onDone) => {
      const err = new Error('diagrams.0: file is not a valid PNG')
      err.status = 422
      onError(err)
      onDone()
      return vi.fn()
    })
    await toReview()

    await fireEvent.click(screen.getByText('Create & Run'))

    await waitFor(() => expect(notify).toHaveBeenCalledWith(
      'error', 'Run not started: diagrams.0: file is not a valid PNG'
    ))
    expect(push).not.toHaveBeenCalledWith(expect.stringMatching(/^\/models\/(?!new)/))
    expect(screen.getByText('My System')).toBeInTheDocument()
    expect(screen.getByText('Create & Run')).not.toBeDisabled()
    expect(get(pipelineRunning)).toBe(false)
  })

  it('does not hang when the run request is cancelled before an answer', async () => {
    createModel.mockResolvedValue({ id: 'model-123' })
    subscribeToRun.mockImplementationOnce((id, fd, onEvent, onError, onDone) => {
      onDone()
      return vi.fn()
    })
    await toReview()

    await fireEvent.click(screen.getByText('Create & Run'))

    await waitFor(() => expect(screen.getByText('Create & Run')).not.toBeDisabled())
    expect(push).not.toHaveBeenCalledWith(expect.stringMatching(/^\/models\/(?!new)/))
  })

  it('defaults scoring_method to dread when creating the model', async () => {
    createModel.mockResolvedValue({ id: 'model-123' })
    await toReview()

    await fireEvent.click(screen.getByText('Create & Run'))

    await waitFor(() => expect(createModel).toHaveBeenCalledWith(
      expect.objectContaining({ scoring_method: 'dread' })
    ))
  })

  it('passes the chosen scoring_method when creating the model', async () => {
    createModel.mockResolvedValue({ id: 'model-123' })
    render(NewModel)
    await fireEvent.input(screen.getByLabelText('Model title'), { target: { value: 'My System' } })
    await goToStep(7)
    await fireEvent.click(screen.getByRole('button', { name: 'Both' }))
    await goToStep(1)

    await fireEvent.click(screen.getByText('Create & Run'))

    await waitFor(() => expect(createModel).toHaveBeenCalledWith(
      expect.objectContaining({ scoring_method: 'both' })
    ))
  })

  it('notifies and stops submitting when model creation fails', async () => {
    createModel.mockRejectedValue(new Error('validation failed'))
    await toReview()

    await fireEvent.click(screen.getByText('Create & Run'))

    await waitFor(() =>
      expect(notify).toHaveBeenCalledWith('error', expect.stringContaining('validation failed'))
    )
    expect(get(pipelineRunning)).toBe(false)
    expect(subscribeToRun).not.toHaveBeenCalled()
  })

  it('includes project_id from the current project when creating the model', async () => {
    currentProject.set({ id: 'proj-9' })
    createModel.mockResolvedValue({ id: 'model-456' })
    await toReview()

    await fireEvent.click(screen.getByText('Create & Run'))

    await waitFor(() =>
      expect(createModel).toHaveBeenCalledWith(expect.objectContaining({ project_id: 'proj-9' }))
    )
  })

  it('includes an uploaded dependency manifest and depsSourceMode in the run FormData', async () => {
    createModel.mockResolvedValue({ id: 'model-789' })
    render(NewModel)
    await fireEvent.input(screen.getByLabelText('Model title'), { target: { value: 'My System' } })
    await goToStep(4)
    const file = new File(['{"name":"x","dependencies":{}}'], 'package.json', { type: 'application/json' })
    await fireEvent.change(screen.getByLabelText('package.json'), { target: { files: [file] } })
    await fireEvent.click(screen.getByRole('radio', { name: 'Deep (npm + GitHub drift)' }))
    await goToStep(4)

    await fireEvent.click(screen.getByText('Create & Run'))

    await waitFor(() => expect(subscribeToRun).toHaveBeenCalled())
    const fd = subscribeToRun.mock.calls[0][1]
    expect(fd.get('dependency_manifest')).toBe(file)
    expect(fd.get('deps_source_mode')).toBe('both')
    expect(fd.get('dependency_lockfile')).toBeNull()
  })
})

// ---------------------------------------------------------------------------
// BB-124: a refresh, or Back out of the wizard and in again, kept nothing
// ---------------------------------------------------------------------------

describe('NewModel — draft, history and leaving (BB-124)', () => {
  const DRAFT_KEY = 'paranoid:new-model-draft:v1'
  const LONG_ENOUGH = 'A web app with an API and a Postgres database.'

  function storedDraft() {
    return JSON.parse(sessionStorage.getItem(DRAFT_KEY) ?? 'null')
  }

  function seedDraft(draft) {
    sessionStorage.setItem(DRAFT_KEY, JSON.stringify(draft))
  }

  it('saves what is typed in this tab', async () => {
    render(NewModel)
    await fireEvent.input(screen.getByLabelText('Model title'), { target: { value: 'Payments' } })

    await waitFor(() => expect(storedDraft()?.title).toBe('Payments'))
    expect(storedDraft().framework).toBe('STRIDE')
  })

  it('keeps no draft while nothing has been entered', async () => {
    render(NewModel)
    await fireEvent.input(screen.getByLabelText('Model title'), { target: { value: 'x' } })
    await waitFor(() => expect(storedDraft()).not.toBeNull())

    await fireEvent.input(screen.getByLabelText('Model title'), { target: { value: '' } })

    await waitFor(() => expect(storedDraft()).toBeNull())
  })

  it('restores a draft on mount, on the step it was left at, and says so', async () => {
    seedDraft({ title: 'Payments', description: LONG_ENOUGH, framework: 'MAESTRO', assumptions: ['TLS everywhere'], step: 5 })
    render(NewModel)

    expect(screen.getByText('Restored your unsaved draft from this tab.')).toBeInTheDocument()
    expect(screen.getByText('TLS everywhere')).toBeInTheDocument() // step 5: assumptions
    for (let i = 0; i < 4; i++) await fireEvent.click(screen.getByText('Back'))
    expect(screen.getByLabelText('System description')).toHaveValue(LONG_ENOUGH)
  })

  it('asks for the files it could not keep', async () => {
    seedDraft({ title: 'P', description: LONG_ENOUGH, step: 2, files: { diagrams: ['arch', 'flow'], manifest: 'package.json' } })
    render(NewModel)

    expect(screen.getByText(/Re-attach your diagrams/)).toHaveTextContent('arch, flow')
    await fireEvent.change(screen.getByLabelText(/Architecture diagrams/), {
      target: { files: [new File([new Uint8Array(10)], 'new.png')] },
    })
    expect(screen.queryByText(/Re-attach your diagrams/)).toBeNull()

    await fireEvent.click(screen.getByText('Next')) // 3
    await fireEvent.click(screen.getByText('Next')) // 4: dependencies
    expect(screen.getByText(/Re-attach your package.json/)).toHaveTextContent('package.json')
  })

  it('records each step in the URL so the browser can go back to it', async () => {
    render(NewModel)
    await fireEvent.input(screen.getByLabelText('Model title'), { target: { value: 'Sys' } })

    await fireEvent.click(screen.getByText('Next'))

    expect(push).toHaveBeenCalledWith('/models/new?step=1')
    expect(screen.getByLabelText('System description')).toBeInTheDocument()
  })

  it('follows the browser Back and Forward through ?step=', async () => {
    seedDraft({ title: 'Sys', description: LONG_ENOUGH })
    querystring.set('step=3')
    render(NewModel)
    expect(screen.getByText(/Code context/)).toBeInTheDocument()

    querystring.set('step=1')

    await waitFor(() => expect(screen.getByLabelText('System description')).toBeInTheDocument())
  })

  it('does not jump past a step the input does not allow yet', () => {
    querystring.set('step=6') // typed by hand, with no title
    render(NewModel)
    expect(screen.getByLabelText('Model title')).toBeInTheDocument()
  })

  it('clamps a hand-typed step to the furthest one the draft allows', () => {
    seedDraft({ title: 'Sys' }) // a title but no description: step 1 at most
    querystring.set('step=6')
    render(NewModel)
    expect(screen.getByLabelText('System description')).toBeInTheDocument()
  })

  it('warns before the page unloads while there is unsaved input, and not otherwise', async () => {
    render(NewModel)
    const clean = new Event('beforeunload', { cancelable: true })
    window.dispatchEvent(clean)
    expect(clean.defaultPrevented).toBe(false)

    await fireEvent.input(screen.getByLabelText('Model title'), { target: { value: 'Sys' } })
    const dirty = new Event('beforeunload', { cancelable: true })
    window.dispatchEvent(dirty)
    expect(dirty.defaultPrevented).toBe(true)
  })

  it('discards the draft and starts over', async () => {
    seedDraft({ title: 'Payments', description: LONG_ENOUGH, step: 1 })
    render(NewModel)

    await fireEvent.click(screen.getByText('Discard draft'))

    expect(screen.getByLabelText('Model title')).toHaveValue('')
    expect(screen.queryByText(/Restored your unsaved draft/)).toBeNull()
    expect(storedDraft()).toBeNull()
  })

  it('forgets the draft once the run starts, and keeps it when the run is refused', async () => {
    createModel.mockResolvedValue({ id: 'model-9' })
    seedDraft({ title: 'Payments', description: LONG_ENOUGH, step: 8 })
    subscribeToRun.mockImplementationOnce((id, fd, onEvent, onError, onDone) => {
      onError(new Error('bad diagram')); onDone(); return vi.fn()
    })
    render(NewModel)

    await fireEvent.click(screen.getByText('Create & Run'))
    await waitFor(() => expect(notify).toHaveBeenCalledWith('error', expect.stringContaining('bad diagram')))
    expect(storedDraft()?.title).toBe('Payments')

    await fireEvent.click(screen.getByText('Create & Run'))
    await waitFor(() => expect(push).toHaveBeenCalledWith('/models/model-9'))
    expect(storedDraft()).toBeNull()
    const leaving = new Event('beforeunload', { cancelable: true })
    window.dispatchEvent(leaving)
    expect(leaving.defaultPrevented).toBe(false)
  })

  it('restores a code source only in the project it belongs to', async () => {
    currentProject.set({ id: 'p2', name: 'Other' })
    seedDraft({ title: 'Sys', description: LONG_ENOUGH, selectedCodeSourceId: 'src-1', projectId: 'p1', step: 8 })
    render(NewModel)
    await waitFor(() => expect(storedDraft()?.projectId).toBe('p2'))
    expect(storedDraft().selectedCodeSourceId).toBeNull()
  })

  it('ignores a damaged draft', () => {
    sessionStorage.setItem(DRAFT_KEY, '{not json')
    render(NewModel)
    expect(screen.getByLabelText('Model title')).toHaveValue('')
    expect(screen.queryByText(/Restored your unsaved draft/)).toBeNull()
  })
})

// ---------------------------------------------------------------------------
// BB-126: no cap on the description (2 MB accepted)
// ---------------------------------------------------------------------------

describe('NewModel — description length (BB-126)', () => {
  async function toDescription() {
    render(NewModel)
    await fireEvent.input(screen.getByLabelText('Model title'), { target: { value: 'Sys' } })
    await fireEvent.click(screen.getByText('Next'))
  }

  it('caps the textarea at 50,000 characters and counts them', async () => {
    await toDescription()
    const textarea = screen.getByLabelText('System description')
    expect(textarea).toHaveAttribute('maxlength', '50000')

    await fireEvent.input(textarea, { target: { value: 'x'.repeat(1234) } })

    expect(screen.getByText('1,234 / 50,000 chars (min 10)')).toBeInTheDocument()
  })

  it('disables Next for a description over the limit', async () => {
    await toDescription()
    // maxlength stops typing, not a value set by script (or a restored draft).
    await fireEvent.input(screen.getByLabelText('System description'), { target: { value: 'x'.repeat(50_001) } })
    expect(screen.getByText('Next')).toBeDisabled()

    await fireEvent.input(screen.getByLabelText('System description'), { target: { value: 'x'.repeat(50_000) } })
    expect(screen.getByText('Next')).not.toBeDisabled()
  })
})
