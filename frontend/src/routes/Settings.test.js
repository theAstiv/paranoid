import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, screen, fireEvent, waitFor } from '@testing-library/svelte'
import Settings from './Settings.svelte'

vi.mock('../lib/api.js', () => ({
  getConfig: vi.fn(),
  updateConfig: vi.fn(),
  getHealth: vi.fn(),
  testProvider: vi.fn(),
}))

vi.mock('../lib/stores.js', async (importOriginal) => {
  const actual = await importOriginal()
  return { ...actual, notify: vi.fn() }
})

import { getConfig, updateConfig, getHealth, testProvider } from '../lib/api.js'
import { notify, config, currentUser } from '../lib/stores.js'

const baseConfig = {
  default_provider: 'anthropic',
  model: 'claude-sonnet-4-20250514',
  fast_model: 'claude-haiku-4-5',
  default_iterations: 3,
  similarity_threshold: 0.85,
  ollama_base_url: '',
  anthropic_api_key_set: false,
  anthropic_api_key_source: null,
  openai_api_key_set: false,
  openai_api_key_source: null,
  config_secret_required: false,
  first_run: false,
}

beforeEach(() => {
  vi.clearAllMocks()
  config.set(null)
  currentUser.set(null)
  getConfig.mockResolvedValue({ ...baseConfig })
  getHealth.mockResolvedValue({ status: 'healthy', version: '1.0.0', provider: 'anthropic', model: 'claude-sonnet-4' })
})

describe('Settings — loading', () => {
  it('loads config and health on mount', async () => {
    render(Settings)
    await waitFor(() => expect(getConfig).toHaveBeenCalled())
    expect(getHealth).toHaveBeenCalled()
    await waitFor(() => expect(screen.getByText('healthy')).toBeInTheDocument())
  })

  it('notifies on config load failure', async () => {
    getConfig.mockRejectedValue(new Error('unreachable'))
    render(Settings)
    await waitFor(() => expect(notify).toHaveBeenCalledWith('error', expect.stringContaining('unreachable')))
  })

  it('disables Save when the config failed to load, so a save cannot overwrite it with defaults', async () => {
    getConfig.mockRejectedValue(new Error('unreachable'))
    render(Settings)
    await waitFor(() => expect(notify).toHaveBeenCalled())
    expect(screen.getByText('Save').closest('button')).toBeDisabled()
    expect(updateConfig).not.toHaveBeenCalled()
  })

  it('keeps Save enabled once the config has loaded', async () => {
    render(Settings)
    await waitFor(() => expect(screen.getByText('healthy')).toBeInTheDocument())
    expect(screen.getByText('Save').closest('button')).not.toBeDisabled()
  })

  it('shows "Backend unreachable" when health check fails', async () => {
    getHealth.mockRejectedValue(new Error('down'))
    render(Settings)
    await waitFor(() => expect(screen.getByText('Backend unreachable')).toBeInTheDocument())
  })

  it('shows the first-run welcome banner when config.first_run is true', async () => {
    getConfig.mockResolvedValue({ ...baseConfig, first_run: true })
    render(Settings)
    await waitFor(() => expect(screen.getByText(/let's get you connected/)).toBeInTheDocument())
  })

  it('does not show the welcome banner when first_run is false', async () => {
    render(Settings)
    await waitFor(() => expect(screen.getByText('healthy')).toBeInTheDocument())
    expect(screen.queryByText(/let's get you connected/)).toBeNull()
  })
})

describe('Settings — form fields', () => {
  it('populates the draft from the loaded config', async () => {
    render(Settings)
    await waitFor(() => expect(screen.getByDisplayValue('claude-sonnet-4-20250514')).toBeInTheDocument())
    expect(screen.getByDisplayValue('claude-haiku-4-5')).toBeInTheDocument()
    expect(screen.getByDisplayValue('3')).toBeInTheDocument()
    expect(screen.getByDisplayValue('0.85')).toBeInTheDocument()
  })

  it('shows the fast model of the selected provider', async () => {
    getConfig.mockResolvedValue({ ...baseConfig, fast_model_openai: 'gpt-4.1-mini', fast_model_ollama: '' })
    render(Settings)
    await waitFor(() => expect(screen.getByLabelText(/Fast model/)).toHaveValue('claude-haiku-4-5'))

    await fireEvent.change(screen.getByLabelText('Provider'), { target: { value: 'openai' } })
    expect(screen.getByLabelText(/Fast model/)).toHaveValue('gpt-4.1-mini')

    await fireEvent.change(screen.getByLabelText('Provider'), { target: { value: 'ollama' } })
    expect(screen.getByLabelText(/Fast model/)).toHaveValue('')
  })

  it('shows the config secret field only when required', async () => {
    getConfig.mockResolvedValue({ ...baseConfig, config_secret_required: true })
    render(Settings)
    await waitFor(() => expect(screen.getByLabelText(/Config secret/)).toBeInTheDocument())
  })

  it('hides the config secret field when not required', async () => {
    render(Settings)
    await waitFor(() => expect(screen.getByText('healthy')).toBeInTheDocument())
    expect(screen.queryByLabelText(/Config secret/)).toBeNull()
  })
})

describe('Settings — API keys', () => {
  it('shows an env-managed key as locked and non-editable', async () => {
    getConfig.mockResolvedValue({ ...baseConfig, anthropic_api_key_set: true, anthropic_api_key_source: 'env' })
    render(Settings)
    await waitFor(() => expect(screen.getByText('managed via env')).toBeInTheDocument())
    const input = screen.getByDisplayValue('••••••••')
    expect(input).toBeDisabled()
  })

  it('shows Replace/Clear for a stored (non-env) key', async () => {
    getConfig.mockResolvedValue({ ...baseConfig, anthropic_api_key_set: true, anthropic_api_key_source: 'db' })
    render(Settings)
    await waitFor(() => expect(screen.getByText('stored (encrypted)')).toBeInTheDocument())
    expect(screen.getByText('Replace')).toBeInTheDocument()
    expect(screen.getByText('Clear')).toBeInTheDocument()
  })

  it('marks a key for clearing and allows undo', async () => {
    getConfig.mockResolvedValue({ ...baseConfig, anthropic_api_key_set: true, anthropic_api_key_source: 'db' })
    render(Settings)
    await waitFor(() => expect(screen.getByText('Clear')).toBeInTheDocument())

    await fireEvent.click(screen.getByText('Clear'))
    expect(screen.getByText('will be cleared on save')).toBeInTheDocument()

    await fireEvent.click(screen.getByText('Undo'))
    expect(screen.getByText('stored (encrypted)')).toBeInTheDocument()
  })

  it('shows a paste-to-save input when no key is set', async () => {
    render(Settings)
    await waitFor(() => expect(screen.getAllByText('paste to save').length).toBeGreaterThan(0))
  })

  it('tests a provider connection and shows the result', async () => {
    testProvider.mockResolvedValue({ ok: true, latency_ms: 42 })
    render(Settings)
    await waitFor(() => expect(screen.getByPlaceholderText('sk-ant-…')).toBeInTheDocument())

    await fireEvent.input(screen.getByPlaceholderText('sk-ant-…'), { target: { value: 'sk-ant-test' } })
    await fireEvent.click(screen.getByText('Test'))

    await waitFor(() => expect(testProvider).toHaveBeenCalledWith(
      expect.objectContaining({ provider: 'anthropic', api_key: 'sk-ant-test' }),
      undefined
    ))
    await waitFor(() => expect(screen.getByText('✓ Connected (42 ms)')).toBeInTheDocument())
  })

  it('sends the config secret with the connection test', async () => {
    getConfig.mockResolvedValue({ ...baseConfig, config_secret_required: true })
    testProvider.mockResolvedValue({ ok: true, latency_ms: 7 })
    render(Settings)
    await waitFor(() => expect(screen.getByPlaceholderText('sk-ant-…')).toBeInTheDocument())

    await fireEvent.input(screen.getByPlaceholderText('sk-ant-…'), { target: { value: 'sk-ant-test' } })
    await fireEvent.input(document.getElementById('cfg-secret'), { target: { value: 's3cret' } })
    await fireEvent.click(screen.getByText('Test'))

    await waitFor(() => expect(testProvider).toHaveBeenCalledWith(
      expect.objectContaining({ provider: 'anthropic' }),
      's3cret'
    ))
  })

  it('shows the server message when the test is refused with a 403', async () => {
    testProvider.mockRejectedValue(new Error('X-Config-Secret header is missing or incorrect.'))
    render(Settings)
    await waitFor(() => expect(screen.getByPlaceholderText('sk-ant-…')).toBeInTheDocument())

    await fireEvent.input(screen.getByPlaceholderText('sk-ant-…'), { target: { value: 'sk-ant-test' } })
    await fireEvent.click(screen.getByText('Test'))

    await waitFor(() => expect(
      screen.getByText('✗ X-Config-Secret header is missing or incorrect.')
    ).toBeInTheDocument())
  })

  it('tests the Ollama URL from its own Test button (BB-22)', async () => {
    getConfig.mockResolvedValue({ ...baseConfig, ollama_base_url: 'http://localhost:11434' })
    testProvider.mockResolvedValue({ ok: true, latency_ms: 9 })
    render(Settings)
    await waitFor(() => expect(document.getElementById('cfg-ollama')).toBeInTheDocument())

    await fireEvent.click(screen.getByRole('button', { name: 'Test Ollama connection' }))

    await waitFor(() => expect(testProvider).toHaveBeenCalledWith(
      { provider: 'ollama', ollama_base_url: 'http://localhost:11434' },
      undefined
    ))
    await waitFor(() => expect(screen.getByText('✓ Connected (9 ms)')).toBeInTheDocument())
  })

  it('shows the 403 message when the Ollama test is refused', async () => {
    getConfig.mockResolvedValue({ ...baseConfig, ollama_base_url: 'http://localhost:11434' })
    testProvider.mockRejectedValue(new Error('X-Config-Secret header is missing or incorrect.'))
    render(Settings)
    await waitFor(() => expect(document.getElementById('cfg-ollama')).toBeInTheDocument())

    await fireEvent.click(screen.getByRole('button', { name: 'Test Ollama connection' }))

    await waitFor(() => expect(
      screen.getByText('✗ X-Config-Secret header is missing or incorrect.')
    ).toBeInTheDocument())
  })

  it('clears the Ollama test result when the URL is edited', async () => {
    getConfig.mockResolvedValue({ ...baseConfig, ollama_base_url: 'http://localhost:11434' })
    testProvider.mockResolvedValue({ ok: true, latency_ms: 9 })
    render(Settings)
    await waitFor(() => expect(document.getElementById('cfg-ollama')).toBeInTheDocument())
    await fireEvent.click(screen.getByRole('button', { name: 'Test Ollama connection' }))
    await waitFor(() => expect(screen.getByText('✓ Connected (9 ms)')).toBeInTheDocument())

    await fireEvent.input(document.getElementById('cfg-ollama'), { target: { value: '' } })

    expect(screen.queryByText('✓ Connected (9 ms)')).toBeNull()
  })

  it('has no Ollama Test button while the URL is empty', async () => {
    render(Settings)
    await waitFor(() => expect(document.getElementById('cfg-ollama')).toBeInTheDocument())
    expect(screen.queryByRole('button', { name: 'Test Ollama connection' })).toBeNull()
  })

  it('shows a failure message when the connection test fails', async () => {
    testProvider.mockResolvedValue({ ok: false, message: 'invalid key' })
    render(Settings)
    await waitFor(() => expect(screen.getByPlaceholderText('sk-ant-…')).toBeInTheDocument())

    await fireEvent.input(screen.getByPlaceholderText('sk-ant-…'), { target: { value: 'bad-key' } })
    await fireEvent.click(screen.getByText('Test'))

    await waitFor(() => expect(screen.getByText('✗ invalid key')).toBeInTheDocument())
  })
})

describe('Settings — stale test results (BB-43)', () => {
  async function failAnthropicTest() {
    testProvider.mockResolvedValue({ ok: false, message: 'invalid key' })
    await fireEvent.click(screen.getByText('Test'))
    await waitFor(() => expect(screen.getByText('✗ invalid key')).toBeInTheDocument())
  }

  it('clears the Anthropic result when the key is edited', async () => {
    render(Settings)
    await waitFor(() => expect(screen.getByPlaceholderText('sk-ant-…')).toBeInTheDocument())
    const key = screen.getByPlaceholderText('sk-ant-…')
    await fireEvent.input(key, { target: { value: 'bad-key' } })
    await failAnthropicTest()

    await fireEvent.input(key, { target: { value: 'bad-key2' } })

    expect(screen.queryByText('✗ invalid key')).toBeNull()
  })

  it('clears the Anthropic result when the key is emptied', async () => {
    render(Settings)
    await waitFor(() => expect(screen.getByPlaceholderText('sk-ant-…')).toBeInTheDocument())
    const key = screen.getByPlaceholderText('sk-ant-…')
    await fireEvent.input(key, { target: { value: 'bad-key' } })
    await failAnthropicTest()

    await fireEvent.input(key, { target: { value: '' } })

    expect(screen.queryByText('✗ invalid key')).toBeNull()
  })

  it.each(['Replace', 'Clear'])('clears a stored key\'s result when %s is clicked', async button => {
    getConfig.mockResolvedValue({ ...baseConfig, anthropic_api_key_set: true, anthropic_api_key_source: 'db' })
    render(Settings)
    await waitFor(() => expect(screen.getByText(button)).toBeInTheDocument())
    await failAnthropicTest()

    await fireEvent.click(screen.getByText(button))

    expect(screen.queryByText('✗ invalid key')).toBeNull()
  })

  it.each(['cfg-aws-profile', 'cfg-aws-region'])('clears the Bedrock result when %s is edited', async field => {
    getConfig.mockResolvedValue({ ...baseConfig, default_provider: 'bedrock', aws_profile: 'nope', aws_region: 'us-east-1' })
    testProvider.mockResolvedValue({ ok: false, message: 'profile not found' })
    render(Settings)
    await waitFor(() => expect(document.getElementById(field)).toBeInTheDocument())
    // Anthropic and OpenAI rows have no Test button while they have no key,
    // so the only one on screen is Bedrock's.
    await fireEvent.click(screen.getByText('Test'))
    await waitFor(() => expect(screen.getByText('✗ profile not found')).toBeInTheDocument())

    await fireEvent.input(document.getElementById(field), { target: { value: 'other' } })

    expect(screen.queryByText('✗ profile not found')).toBeNull()
  })
})

describe('Settings — save', () => {
  it('saves the draft and updates the config store', async () => {
    const updated = { ...baseConfig, default_iterations: 5 }
    updateConfig.mockResolvedValue(updated)
    render(Settings)
    await waitFor(() => expect(screen.getByDisplayValue('3')).toBeInTheDocument())

    await fireEvent.input(screen.getByLabelText('Default iterations'), { target: { value: '5' } })
    await fireEvent.click(screen.getByText('Save'))

    await waitFor(() => expect(updateConfig).toHaveBeenCalledWith(
      expect.objectContaining({ default_iterations: 5 }),
      undefined,
    ))
    await waitFor(() => expect(notify).toHaveBeenCalledWith('success', 'Settings saved'))
  })

  it('sends an empty fast model when cleared, so routing can be turned off', async () => {
    updateConfig.mockResolvedValue({ ...baseConfig, fast_model: '' })
    render(Settings)
    await waitFor(() => expect(screen.getByLabelText(/Fast model/)).toHaveValue('claude-haiku-4-5'))

    await fireEvent.input(screen.getByLabelText(/Fast model/), { target: { value: '' } })
    await fireEvent.click(screen.getByText('Save'))

    await waitFor(() => expect(updateConfig).toHaveBeenCalledWith(
      expect.objectContaining({ fast_model: '' }),
      undefined,
    ))
  })

  it('saves the fast model under the selected provider only', async () => {
    getConfig.mockResolvedValue({ ...baseConfig, fast_model_openai: 'gpt-4.1-mini' })
    updateConfig.mockResolvedValue(baseConfig)
    render(Settings)
    await waitFor(() => expect(screen.getByLabelText(/Fast model/)).toHaveValue('claude-haiku-4-5'))

    await fireEvent.change(screen.getByLabelText('Provider'), { target: { value: 'openai' } })
    await fireEvent.input(screen.getByLabelText(/Fast model/), { target: { value: 'gpt-4.1-nano' } })
    await fireEvent.click(screen.getByText('Save'))

    await waitFor(() => expect(updateConfig).toHaveBeenCalledWith(
      expect.objectContaining({ fast_model: 'claude-haiku-4-5', fast_model_openai: 'gpt-4.1-nano' }),
      undefined,
    ))
  })

  it('includes the config secret header value when provided', async () => {
    getConfig.mockResolvedValue({ ...baseConfig, config_secret_required: true })
    updateConfig.mockResolvedValue(baseConfig)
    render(Settings)
    await waitFor(() => expect(screen.getByLabelText(/Config secret/)).toBeInTheDocument())

    await fireEvent.input(screen.getByLabelText(/Config secret/), { target: { value: 'shh' } })
    await fireEvent.click(screen.getByText('Save'))

    await waitFor(() => expect(updateConfig).toHaveBeenCalledWith(expect.any(Object), 'shh'))
  })

  it('notifies on save failure', async () => {
    updateConfig.mockRejectedValue(new Error('forbidden'))
    render(Settings)
    await waitFor(() => expect(screen.getByText('healthy')).toBeInTheDocument())

    await fireEvent.click(screen.getByText('Save'))

    await waitFor(() => expect(notify).toHaveBeenCalledWith('error', expect.stringContaining('forbidden')))
  })

  it('resets the draft back to the last-loaded config', async () => {
    render(Settings)
    await waitFor(() => expect(screen.getByDisplayValue('3')).toBeInTheDocument())

    await fireEvent.input(screen.getByLabelText('Default iterations'), { target: { value: '9' } })
    expect(screen.getByDisplayValue('9')).toBeInTheDocument()

    await fireEvent.click(screen.getByText('Reset'))
    expect(screen.getByDisplayValue('3')).toBeInTheDocument()
  })
})

describe('Settings — env var reference and McpConfig', () => {
  it('renders the env var reference table', async () => {
    render(Settings)
    await waitFor(() => expect(screen.getByText('ANTHROPIC_API_KEY')).toBeInTheDocument())
    expect(screen.getByText('DEFAULT_ITERATIONS')).toBeInTheDocument()
  })

  it('renders the McpConfig panel', async () => {
    render(Settings)
    await waitFor(() => expect(screen.getByText('Code Context via context-link')).toBeInTheDocument())
  })
})

describe('Settings — read-only for a non-admin (BB-136)', () => {
  it('shows the configuration disabled, with no Save, Reset or Test', async () => {
    currentUser.set({ id: 'u-2', username: 'ed', is_admin: false })
    getConfig.mockResolvedValue({ ...baseConfig, ollama_base_url: 'http://localhost:11434', anthropic_api_key_set: true, anthropic_api_key_source: 'db' })
    render(Settings)
    await waitFor(() => expect(screen.getByText('Managed by your instance admin')).toBeInTheDocument())

    expect(screen.getByLabelText('Provider')).toBeDisabled()
    expect(screen.getByLabelText('Default iterations')).toBeDisabled()
    expect(screen.getByDisplayValue('claude-sonnet-4-20250514')).toBeDisabled()
    expect(screen.queryByText('Save')).toBeNull()
    expect(screen.queryByText('Reset')).toBeNull()
    expect(screen.getByRole('button', { name: 'Test Ollama connection' })).toBeDisabled()
    expect(screen.getByText('Replace').closest('button')).toBeDisabled()
  })

  it('hides the config secret field and the first-run setup prompt', async () => {
    currentUser.set({ id: 'u-2', username: 'ed', is_admin: false })
    getConfig.mockResolvedValue({ ...baseConfig, first_run: true, config_secret_required: true })
    render(Settings)
    await waitFor(() => expect(screen.getByText(/Ask an instance admin/)).toBeInTheDocument())
    expect(screen.queryByText(/let's get you connected/)).toBeNull()
    expect(screen.queryByLabelText(/Config secret/)).toBeNull()
  })

  it('stays editable for an admin', async () => {
    currentUser.set({ id: 'u-1', username: 'root', is_admin: true })
    render(Settings)
    await waitFor(() => expect(screen.getByText('healthy')).toBeInTheDocument())
    expect(screen.queryByText('Managed by your instance admin')).toBeNull()
    expect(screen.getByLabelText('Provider')).not.toBeDisabled()
    expect(screen.getByText('Save').closest('button')).not.toBeDisabled()
  })
})

describe('Settings — status card after Save (BB-134)', () => {
  it('re-reads /health after a successful Save so the card shows the new provider', async () => {
    updateConfig.mockResolvedValue({ ...baseConfig, default_provider: 'openai', default_model: 'gpt-4.1' })
    render(Settings)
    await waitFor(() => expect(screen.getByText('claude-sonnet-4')).toBeInTheDocument())
    getHealth.mockResolvedValue({ status: 'healthy', version: '1.0.0', provider: 'openai', model: 'gpt-4.1' })

    await fireEvent.click(screen.getByText('Save'))

    await waitFor(() => expect(getHealth).toHaveBeenCalledTimes(2))
    // The Status card's values are <dd>s; the provider name also appears in the select.
    await waitFor(() => expect(screen.getByText('openai', { selector: 'dd' })).toBeInTheDocument())
    expect(screen.getByText('gpt-4.1', { selector: 'dd' })).toBeInTheDocument()
    expect(screen.queryByText('claude-sonnet-4', { selector: 'dd' })).toBeNull()
  })
})

describe('Settings — Test button names (BB-110)', () => {
  it('names the Anthropic test button after its provider', async () => {
    render(Settings)
    await waitFor(() => expect(screen.getByPlaceholderText('sk-ant-…')).toBeInTheDocument())
    await fireEvent.input(screen.getByPlaceholderText('sk-ant-…'), { target: { value: 'sk-ant-test' } })
    expect(screen.getByRole('button', { name: 'Test Anthropic connection' })).toHaveTextContent('Test')
  })

  it('names the Bedrock test button', async () => {
    getConfig.mockResolvedValue({ ...baseConfig, default_provider: 'bedrock' })
    render(Settings)
    await waitFor(() => expect(document.getElementById('cfg-aws-profile')).toBeInTheDocument())
    expect(screen.getByRole('button', { name: 'Test AWS Bedrock connection' })).toBeInTheDocument()
  })
})
