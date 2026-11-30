import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, fireEvent, waitFor } from '@testing-library/svelte'
import { tick } from 'svelte'
import ExportMenu from './ExportMenu.svelte'
import { downloadExport } from '../lib/api.js'
import { notify } from '../lib/stores.js'

vi.mock('../lib/api.js', () => ({
  downloadExport: vi.fn(() => Promise.resolve()),
}))

vi.mock('../lib/stores.js', () => ({
  notify: vi.fn(),
}))

describe('ExportMenu', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    vi.spyOn(window, 'open').mockImplementation(() => null)
  })

  it('renders the Export button', () => {
    render(ExportMenu, { props: { modelId: 'model-1' } })
    expect(screen.getByText('Export')).toBeInTheDocument()
  })

  it('dropdown is closed by default', () => {
    render(ExportMenu, { props: { modelId: 'model-1' } })
    expect(screen.queryByText('Markdown')).toBeNull()
    expect(screen.queryByText('PDF')).toBeNull()
  })

  it('opens dropdown when Export button is clicked', async () => {
    render(ExportMenu, { props: { modelId: 'model-1' } })
    await fireEvent.click(screen.getByText('Export'))
    expect(screen.getByText('Markdown')).toBeInTheDocument()
    expect(screen.getByText('PDF')).toBeInTheDocument()
    expect(screen.getByText('JSON')).toBeInTheDocument()
    expect(screen.getByText('SARIF')).toBeInTheDocument()
  })

  it('shows all four format buttons', async () => {
    render(ExportMenu, { props: { modelId: 'model-1' } })
    await fireEvent.click(screen.getByText('Export'))
    const formats = ['Markdown', 'PDF', 'JSON', 'SARIF']
    for (const fmt of formats) {
      expect(screen.getByText(fmt)).toBeInTheDocument()
    }
  })

  it('shows SARIF note about MAESTRO-only exclusion', async () => {
    render(ExportMenu, { props: { modelId: 'model-1' } })
    await fireEvent.click(screen.getByText('Export'))
    expect(screen.getByText(/MAESTRO-only excluded/)).toBeInTheDocument()
  })

  it('downloads through downloadExport with the status filter, not window.open', async () => {
    render(ExportMenu, { props: { modelId: 'model-42', statusFilter: 'approved' } })
    await fireEvent.click(screen.getByText('Export'))
    await fireEvent.click(screen.getByText('PDF'))
    expect(downloadExport).toHaveBeenCalledOnce()
    // statusFilter must be forwarded or filtered exports silently break.
    expect(downloadExport).toHaveBeenCalledWith('model-42', 'pdf', 'approved')
    expect(window.open).not.toHaveBeenCalled()
  })

  it('shows an error toast when the download fails', async () => {
    downloadExport.mockRejectedValueOnce(new Error('Model not found'))
    render(ExportMenu, { props: { modelId: 'model-1' } })
    await fireEvent.click(screen.getByText('Export'))
    await fireEvent.click(screen.getByText('PDF'))
    await waitFor(() => expect(notify).toHaveBeenCalledWith('error', 'Export failed: Model not found'))
  })

  it('disables the Export button while a download is pending', async () => {
    let finish
    downloadExport.mockReturnValueOnce(new Promise((resolve) => { finish = resolve }))
    render(ExportMenu, { props: { modelId: 'model-1' } })
    await fireEvent.click(screen.getByText('Export'))
    await fireEvent.click(screen.getByText('PDF'))
    const button = screen.getByText('Export').closest('button')
    expect(button).toBeDisabled()
    finish()
    await waitFor(() => expect(button).not.toBeDisabled())
  })

  it('closes dropdown after a format is selected', async () => {
    render(ExportMenu, { props: { modelId: 'model-1' } })
    await fireEvent.click(screen.getByText('Export'))
    await fireEvent.click(screen.getByText('Markdown'))
    expect(screen.queryByText('PDF')).toBeNull()
  })

  it('toggles dropdown closed when Export is clicked again', async () => {
    render(ExportMenu, { props: { modelId: 'model-1' } })
    await fireEvent.click(screen.getByText('Export'))
    expect(screen.getByText('Markdown')).toBeInTheDocument()
    await fireEvent.click(screen.getByText('Export'))
    expect(screen.queryByText('Markdown')).toBeNull()
  })
})

describe('ExportMenu — keyboard (BB-100)', () => {
  it('reports its state with aria-expanded and closes on Escape, refocusing the button', async () => {
    render(ExportMenu, { props: { modelId: 'model-1' } })
    const button = screen.getByRole('button', { name: /Export/ })
    expect(button.getAttribute('aria-haspopup')).toBe('menu')
    expect(button.getAttribute('aria-expanded')).toBe('false')

    await fireEvent.click(button)
    expect(button.getAttribute('aria-expanded')).toBe('true')
    expect(screen.getByText('Markdown')).toBeInTheDocument()

    await fireEvent.keyDown(window, { key: 'Escape' })

    expect(screen.queryByText('Markdown')).toBeNull()
    expect(button.getAttribute('aria-expanded')).toBe('false')
    expect(document.activeElement).toBe(button)
  })

  it('closes when focus leaves the menu, and stays open while it moves inside (BB-100)', async () => {
    const outside = document.createElement('button')
    document.body.appendChild(outside)
    try {
      render(ExportMenu, { props: { modelId: 'model-1' } })
      const button = screen.getByRole('button', { name: /Export/ })
      await fireEvent.click(button)
      const pdf = screen.getByRole('button', { name: /PDF/ })

      await fireEvent.focusOut(button, { relatedTarget: pdf })
      expect(button.getAttribute('aria-expanded')).toBe('true')

      // A click on something that can't take focus: the backdrop handles it.
      await fireEvent.focusOut(pdf, { relatedTarget: null })
      expect(button.getAttribute('aria-expanded')).toBe('true')

      await fireEvent.focusOut(pdf, { relatedTarget: outside })
      expect(button.getAttribute('aria-expanded')).toBe('false')
      expect(screen.queryByText('Markdown')).toBeNull()
    } finally {
      outside.remove()
    }
  })

  it('returns focus to the Export button once the download is done (BB-99)', async () => {
    let finish
    downloadExport.mockReturnValueOnce(new Promise((resolve) => { finish = resolve }))
    render(ExportMenu, { props: { modelId: 'model-1' } })
    const button = screen.getByRole('button', { name: /Export/ })
    await fireEvent.click(button)
    const pdf = screen.getByRole('button', { name: /PDF/ })
    pdf.focus()
    await fireEvent.click(pdf)
    // The item is gone and the button is disabled while the file downloads.
    expect(button).toBeDisabled()

    finish()

    await waitFor(() => expect(document.activeElement).toBe(button))
  })

  it('leaves focus alone if the user moved it during the download', async () => {
    const elsewhere = document.createElement('input')
    document.body.appendChild(elsewhere)
    try {
      let finish
      downloadExport.mockReturnValueOnce(new Promise((resolve) => { finish = resolve }))
      render(ExportMenu, { props: { modelId: 'model-1' } })
      const button = screen.getByRole('button', { name: /Export/ })
      await fireEvent.click(button)
      await fireEvent.click(screen.getByRole('button', { name: /PDF/ }))
      elsewhere.focus()

      finish()

      await waitFor(() => expect(button).not.toBeDisabled())
      await tick()
      expect(document.activeElement).toBe(elsewhere)
    } finally {
      elsewhere.remove()
    }
  })
})
