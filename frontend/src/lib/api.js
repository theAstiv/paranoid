const BASE = '/api'

// Track in-flight refresh to prevent parallel refresh races
let _refreshPromise = null

// A 401 from these means wrong credentials (or a dead refresh token), not an
// expired access token, so it goes back to the caller with the server's detail.
const _NO_REFRESH_PATHS = new Set(['/auth/login', '/auth/register', '/auth/refresh'])

/**
 * Authenticated fetch that returns the raw Response.
 * - Attaches Authorization: Bearer header from localStorage token (if present).
 * - On 401: attempts one silent token refresh, then retries (not for the
 *   login/register/refresh endpoints themselves).
 * - On second 401 after refresh: clears token + redirects to /app/login.
 */
async function authedFetch(method, path, { body, extraHeaders = {}, signal } = {}, _retrying = false) {
  const { getStoredToken, setStoredToken, clearStoredToken, clearAuthState } = await import('./stores.js')

  const token = getStoredToken()
  const headers = { ...extraHeaders }
  if (token) headers['Authorization'] = `Bearer ${token}`
  if (body !== undefined) headers['Content-Type'] = 'application/json'

  const opts = { method, headers }
  if (body !== undefined) opts.body = JSON.stringify(body)
  if (signal !== undefined) opts.signal = signal

  const res = await fetch(BASE + path, opts)

  if (_NO_REFRESH_PATHS.has(path)) return res

  // Retry 401 after refresh still failed: full auth clear
  if (res.status === 401 && _retrying) {
    clearStoredToken()
    clearAuthState()
    window.location.hash = '#/login'
    throw new Error('Session expired — please log in again')
  }

  // First 401: attempt refresh once, then retry
  if (res.status === 401 && !_retrying) {
    try {
      if (!_refreshPromise) {
        _refreshPromise = _doRefresh()
      }
      const newToken = await _refreshPromise
      if (newToken) {
        setStoredToken(newToken)
        return authedFetch(method, path, { body, extraHeaders, signal }, true)
      }
    } catch {
      // refresh failed — fall through to clear below
    } finally {
      _refreshPromise = null
    }
    // Refresh failed or returned no token: clear auth and redirect to login
    clearStoredToken()
    clearAuthState()
    window.location.hash = '#/login'
    throw new Error('Session expired — please log in again')
  }

  return res
}

/**
 * A FastAPI error `detail` as one readable string. A 422 sends a list of
 * `{loc, msg}` objects, which `new Error(list)` turned into "[object Object]".
 * @param {unknown} detail
 * @param {string} fallback
 * @returns {string}
 */
export function formatErrorDetail(detail, fallback) {
  if (typeof detail === 'string' && detail) return detail
  if (Array.isArray(detail) && detail.length) {
    return detail.map(d => {
      const field = Array.isArray(d?.loc) ? d.loc.filter(p => p !== 'body').join('.') : ''
      const msg = d?.msg ?? String(d)
      return field ? `${field}: ${msg}` : msg
    }).join('; ')
  }
  return fallback
}

/** JSON request on top of authedFetch: throws on non-2xx (the error carries `status`), null on 204. */
async function request(method, path, body, extraHeaders = {}, signal = undefined) {
  const res = await authedFetch(method, path, { body, extraHeaders, signal })
  if (!res.ok) {
    const detail = await res.json().catch(() => ({ detail: res.statusText }))
    const err = new Error(formatErrorDetail(detail.detail, res.statusText))
    err.status = res.status
    throw err
  }
  if (res.status === 204) return null
  return res.json()
}

/** Attempt a silent token refresh using the HttpOnly cookie. */
async function _doRefresh() {
  const res = await fetch(`${BASE}/auth/refresh`, { method: 'POST' })
  if (!res.ok) return null
  const data = await res.json()
  return data.access_token || null
}

// ── Auth API ──────────────────────────────────────────────────────────────────

/**
 * @param {{ username: string, email: string, password: string, display_name?: string }} body
 */
export function register(body) {
  return request('POST', '/auth/register', body)
}

/**
 * Whether self-registration is open, readable before anyone signs in.
 * @returns {Promise<{ require_auth: boolean, registration: 'open' | 'admin_only' }>}
 */
export function getAuthOptions() {
  return request('GET', '/auth/options')
}

/**
 * @param {{ username: string, password: string }} body
 * @returns {Promise<{ access_token: string, user: object }>}
 */
export async function login(body) {
  const { setStoredToken, currentUser, clearAuthState } = await import('./stores.js')
  const data = await request('POST', '/auth/login', body)
  if (data?.access_token) {
    // Signing in over another session: drop that user's project, menus and
    // toast first, or the next page loads with their project and 403s (BB-42).
    // Only on success, so a wrong password leaves the signed-in user as is.
    clearAuthState()
    setStoredToken(data.access_token)
    currentUser.set(data.user)
  }
  return data
}

/** Log out and clear local auth state. */
export async function logout() {
  const { clearStoredToken, clearAuthState } = await import('./stores.js')
  try {
    await request('POST', '/auth/logout', {})
  } finally {
    clearStoredToken()
    clearAuthState()
  }
}

/** Fetch current user profile and update the currentUser store. */
export async function fetchMe() {
  const { currentUser, authLoading } = await import('./stores.js')
  try {
    const user = await request('GET', '/auth/me')
    currentUser.set(user)
    return user
  } catch {
    currentUser.set(null)
    return null
  } finally {
    authLoading.set(false)
  }
}

/** @param {{ name: string, expires_in_days?: number }} body */
export function createPAT(body) {
  return request('POST', '/auth/tokens', body)
}

export function listPATs() {
  return request('GET', '/auth/tokens')
}

/** @param {string} tokenId */
export function deletePAT(tokenId) {
  return request('DELETE', `/auth/tokens/${tokenId}`)
}

/** @param {{ display_name?: string, password?: string, current_password?: string }} body */
export function updateMe(body) {
  return request('PATCH', '/auth/me', body)
}

// ── Models ────────────────────────────────────────────────────────────────────

/**
 * @param {{ limit?: number, framework?: string, status?: string, project_id?: string }} [params]
 */
export function listModels(params = {}) {
  const qs = new URLSearchParams(
    Object.fromEntries(Object.entries(params).filter(([, v]) => v != null))
  ).toString()
  return request('GET', `/models${qs ? '?' + qs : ''}`)
}

/**
 * @param {{ title: string, description: string, framework: string, iteration_count?: number, project_id?: string }} body
 */
export function createModel(body) {
  return request('POST', '/models', body)
}

/** @param {string} id */
export function getModel(id) {
  return request('GET', `/models/${id}`)
}

/** @param {string} id @param {object} body */
export function updateModel(id, body) {
  return request('PATCH', `/models/${id}`, body)
}

/** @param {string} id */
export function deleteModel(id) {
  return request('DELETE', `/models/${id}`)
}

/** @param {string} id @param {{ status?: string }} [params] */
export function getModelThreats(id, params = {}) {
  const qs = new URLSearchParams(
    Object.fromEntries(Object.entries(params).filter(([, v]) => v != null))
  ).toString()
  return request('GET', `/models/${id}/threats${qs ? '?' + qs : ''}`)
}

/** @param {string} id */
export function getModelAssets(id) {
  return request('GET', `/models/${id}/assets`)
}

/** @param {string} id */
export function getModelFlows(id) {
  return request('GET', `/models/${id}/flows`)
}

/** @param {string} id */
export function getModelTrustBoundaries(id) {
  return request('GET', `/models/${id}/trust-boundaries`)
}

/**
 * MAESTRO coverage per category (covered / not_covered / na / not_assessed).
 * @param {string} id
 */
export function getMaestroCoverage(id) {
  return request('GET', `/models/${id}/maestro-coverage`)
}

/** @param {string} id */
export function getModelStats(id) {
  return request('GET', `/models/${id}/stats`)
}

/**
 * List persisted dependency capability scans for a model, most recent first.
 * @param {string} id
 */
export function getModelDependencies(id) {
  return request('GET', `/models/${id}/dependencies`)
}

/**
 * Compare two models: show what threats were added, removed, or changed.
 * @param {string} headId  The newer / re-run model
 * @param {string} baseId  The older / reference model
 * @param {number} [threshold=0.75]  Cosine similarity threshold for matching
 */
export function compareModels(headId, baseId, threshold = 0.75) {
  return request('GET', `/models/${headId}/diff?base_id=${encodeURIComponent(baseId)}&threshold=${threshold}`)
}

// ── Model versions (read-only snapshots, Phase 2 A4/A5) ───────────────────────

/**
 * The model's versions, newest first: `{ id, number, kind, run_id, threat_count, created_by, created_at }`.
 * @param {string} id
 */
export function listModelVersions(id) {
  return request('GET', `/models/${id}/versions`)
}

/**
 * One version's metadata plus its `snapshot` (threats, assets, flows,
 * trust_boundaries, gap_summaries, code_summary, usage_summary, run_config, …).
 * @param {string} id
 * @param {number} number
 */
export function getModelVersion(id, number) {
  return request('GET', `/models/${id}/versions/${encodeURIComponent(number)}`)
}

/**
 * Diff two versions of one model: `{ summary, threats, context }`. `headVersion`
 * is a number or 'current' (the live tables; 409 while a run is in progress).
 * @param {string} id
 * @param {number} baseVersion
 * @param {number|'current'} [headVersion='current']
 * @param {number} [threshold=0.75]
 */
export function compareVersions(id, baseVersion, headVersion = 'current', threshold = 0.75) {
  const query = new URLSearchParams({
    base_version: String(baseVersion),
    head_version: String(headVersion),
    threshold: String(threshold),
  })
  return request('GET', `/models/${id}/diff?${query}`)
}

// ── Pipeline SSE ──────────────────────────────────────────────────────────────

/**
 * POSTs to `path` and streams the SSE response through the callbacks.
 * Used by both /run and /extract — both emit the same event format.
 * `onDone` fires exactly once, regardless of whether the stream ended via a
 * 'complete' event, reader EOF, or an error.
 *
 * @param {string} path  – relative to BASE, e.g. `/models/abc/run`
 * @param {RequestInit} init  – fetch init (method, body, headers)
 * @param {(event: object) => void} onEvent
 * @param {(err: Error) => void} onError
 * @param {() => void} onDone
 * @param {() => void} [onOpen]  – the server accepted the request (2xx) and the
 *   stream is about to be read; not called when it is rejected
 * @returns {() => void} abort function
 */
function subscribeSSE(path, init, onEvent, onError, onDone, onOpen = undefined) {
  const controller = new AbortController()
  let doneFired = false
  const fireDone = () => { if (!doneFired) { doneFired = true; onDone() } }

  // Follow URL for a run/extract stream: after a dropped connection the same
  // run is re-attached from the last event id instead of being lost.
  const followMatch = path.match(/^(\/models\/[^/?]+)\/(?:run|extract)(?:\/events)?(?:\?|$)/)
  const followPath = followMatch ? `${followMatch[1]}/run/events` : null
  let lastId = 0

  /** @returns {Promise<'complete' | 'dropped' | 'error'>} */
  async function _readStream(res) {
    const reader = res.body.getReader()
    const decoder = new TextDecoder()
    let buf = ''
    try {
      while (true) {
        const { done, value } = await reader.read()
        if (done) break
        buf += decoder.decode(value, { stream: true })
        const parts = buf.split('\n\n')
        buf = parts.pop()
        for (const part of parts) {
          const lines = part.split('\n')
          const idLine = lines.find(l => l.startsWith('id:'))
          if (idLine) lastId = Number(idLine.slice(3).trim()) || lastId
          const dataLine = lines.find(l => l.startsWith('data:'))
          if (!dataLine) continue
          try {
            const parsed = JSON.parse(dataLine.slice(5).trim())
            onEvent(parsed)
            if (parsed.step === 'complete') return 'complete'
          } catch (parseErr) {
            console.warn('subscribeSSE: malformed SSE JSON', parseErr)
          }
        }
      }
    } catch (err) {
      if (err.name === 'AbortError') return 'error'
      if (!followPath) {
        onError(err)
        return 'error'
      }
      return 'dropped'
    }
    return followPath ? 'dropped' : 'complete'
  }

  /**
   * fetch with the stored token; on a 401, refresh it once and retry. Used for
   * the first connection and for the re-attach (a long run outlives the token).
   * Rejects on a network error.
   */
  async function _fetchWithAuth(url, opts) {
    const { getStoredToken, setStoredToken } = await import('./stores.js')
    const withToken = tok => ({
      ...opts,
      headers: { ...(opts.headers || {}), ...(tok ? { 'Authorization': `Bearer ${tok}` } : {}) },
      signal: controller.signal,
    })
    let res = await fetch(url, withToken(getStoredToken()))
    if (res.status === 401) {
      try {
        if (!_refreshPromise) _refreshPromise = _doRefresh()
        const newToken = await _refreshPromise
        _refreshPromise = null
        if (newToken) {
          setStoredToken(newToken)
          res = await fetch(url, withToken(newToken))
        }
      } catch (err) {
        _refreshPromise = null
        if (err.name === 'AbortError') throw err
      }
    }
    return res
  }

  async function _readWithReattach(res) {
    let outcome = await _readStream(res)
    if (outcome === 'dropped' && !controller.signal.aborted) {
      // One re-attach, resuming after the last event seen. Exactly one error
      // is reported if it fails.
      let failure = null
      try {
        const again = await _fetchWithAuth(`${BASE}${followPath}?after=${lastId}`, {})
        if (again.ok) outcome = await _readStream(again)
        else failure = new Error('Lost connection to the run. Reload to follow it.')
      } catch (err) {
        if (err.name !== 'AbortError') failure = err
      }
      if (!failure && outcome === 'dropped') {
        failure = new Error('Lost connection to the run. Reload to follow it.')
      }
      if (failure && !controller.signal.aborted) onError(failure)
    }
    fireDone()
  }

  ;(async () => {
    let res
    try {
      res = await _fetchWithAuth(`${BASE}${path}`, init)
    } catch (err) {
      if (err.name !== 'AbortError') onError(err)
      fireDone()
      return
    }

    if (!res.ok) {
      const detail = await res.json().catch(() => ({ detail: res.statusText }))
      const err = new Error(formatErrorDetail(detail.detail, res.statusText))
      err.status = res.status
      onError(err)
      fireDone()
      return
    }

    onOpen?.()
    await _readWithReattach(res)
  })()

  return () => controller.abort()
}

/**
 * Stream pipeline SSE events.
 * Uses fetch + ReadableStream because EventSource does not support POST.
 *
 * @param {string} modelId
 * @param {FormData} formData  – assumptions (JSON str), has_ai_components, diagram (optional)
 * @param {(event: object) => void} onEvent
 * @param {(err: Error) => void} onError
 * @param {() => void} onDone
 * @param {() => void} [onOpen]  – the run was accepted (see subscribeSSE)
 * @returns {() => void}  abort function
 */
export function subscribeToRun(modelId, formData, onEvent, onError, onDone, onOpen = undefined) {
  return subscribeSSE(
    `/models/${modelId}/run`,
    { method: 'POST', body: formData },
    onEvent, onError, onDone, onOpen,
  )
}

/**
 * Follow a model's in-progress run, replaying its events from the start.
 * The run is a server-side background task, so this works after a reload or
 * after leaving and reopening the page. Fails with `err.status === 404` when
 * the model has no run in progress (finished, or the server restarted under it).
 *
 * @param {string} modelId
 * @param {(event: object) => void} onEvent
 * @param {(err: Error & { status?: number }) => void} onError
 * @param {() => void} onDone
 * @returns {() => void}  abort function — stops following, not the run
 */
export function followRun(modelId, onEvent, onError, onDone) {
  return subscribeSSE(
    `/models/${modelId}/run/events`,
    { method: 'GET' },
    onEvent, onError, onDone,
  )
}

/**
 * The model's run or extraction in progress, without its threat list (BB-129).
 * @param {string} modelId
 * @returns {Promise<{ active_run: { kind: 'run' | 'extract', started_at: string } | null }>}
 */
export function getActiveRun(modelId) {
  return request('GET', `/models/${modelId}/active-run`)
}

// ── Threats ───────────────────────────────────────────────────────────────────

/** @param {string} id */
export function getThreat(id) {
  return request('GET', `/threats/${id}`)
}

/** @param {string} id @param {object} body flat PATCH fields */
export function updateThreat(id, body) {
  return request('PATCH', `/threats/${id}`, body)
}

export function bulkUpdateThreatStatus(threatIds, status) {
  return request('POST', '/threats/bulk-status', { threat_ids: threatIds, status })
}

/** Recompute CVSS v3.1 score+severity from a draft vector string — the
 * live-preview call ThreatCard makes as a reviewer edits the 8 dropdowns,
 * so the formula never needs porting to JS.
 * @param {string} vector
 * @returns {Promise<{score: number, severity: string}>}
 */
export function scoreCvss(vector) {
  return request('POST', '/cvss/score', { vector })
}

/** @param {string} id */
export function deleteThreat(id) {
  return request('DELETE', `/threats/${id}`)
}

/** @param {string} id */
export function generateAttackTree(id) {
  return request('POST', `/threats/${id}/attack-tree`)
}

/** @param {string} id */
export function listAttackTrees(id) {
  return request('GET', `/threats/${id}/attack-trees`)
}

/** @param {string} id */
export function generateTestCases(id) {
  return request('POST', `/threats/${id}/test-cases`)
}

/** @param {string} id */
export function listTestCases(id) {
  return request('GET', `/threats/${id}/test-cases`)
}

/** @param {string} modelId */
export function listModelDiagrams(modelId) {
  return request('GET', `/models/${modelId}/diagrams`)
}

/** @param {string} modelId @param {string} diagramId */
export function getModelDiagram(modelId, diagramId) {
  return request('GET', `/models/${modelId}/diagrams/${diagramId}`)
}

/**
 * The Mermaid diagram generated from the model's context, plus the saved edit if any.
 * @param {string} modelId
 * @returns {Promise<{ source: string, route_count: number, routes_shown: number,
 *   edited: { id: string, content: string, updated_at: string } | null }>}
 */
export function getContextDiagram(modelId) {
  return request('GET', `/models/${modelId}/context-diagram`)
}

/**
 * Save an edited context diagram as the model's `generated` input diagram (D9).
 * @param {string} modelId @param {string} content Mermaid source
 */
export function saveGeneratedDiagram(modelId, content) {
  return request('PUT', `/models/${modelId}/diagrams/generated`, { content })
}

// ── Assets CRUD ───────────────────────────────────────────────────────────────

/** @param {string} modelId @param {{ name: string, type?: string, description?: string }} body */
export function createAsset(modelId, body) {
  return request('POST', `/models/${modelId}/assets`, body)
}

/** @param {string} modelId @param {string} assetId @param {object} body */
export function updateAsset(modelId, assetId, body) {
  return request('PATCH', `/models/${modelId}/assets/${assetId}`, body)
}

/** @param {string} modelId @param {string} assetId */
export function deleteAsset(modelId, assetId) {
  return request('DELETE', `/models/${modelId}/assets/${assetId}`)
}

// ── Flows CRUD ────────────────────────────────────────────────────────────────

/** @param {string} modelId @param {{ source_entity: string, target_entity: string, flow_description?: string }} body */
export function createFlow(modelId, body) {
  return request('POST', `/models/${modelId}/flows`, body)
}

/** @param {string} modelId @param {string} flowId @param {object} body */
export function updateFlow(modelId, flowId, body) {
  return request('PATCH', `/models/${modelId}/flows/${flowId}`, body)
}

/** @param {string} modelId @param {string} flowId */
export function deleteFlow(modelId, flowId) {
  return request('DELETE', `/models/${modelId}/flows/${flowId}`)
}

// ── Trust Boundaries CRUD ─────────────────────────────────────────────────────

/** @param {string} modelId @param {{ source_entity: string, target_entity: string, purpose?: string }} body */
export function createTrustBoundary(modelId, body) {
  return request('POST', `/models/${modelId}/trust-boundaries`, body)
}

/** @param {string} modelId @param {string} boundaryId @param {object} body */
export function updateTrustBoundary(modelId, boundaryId, body) {
  return request('PATCH', `/models/${modelId}/trust-boundaries/${boundaryId}`, body)
}

/** @param {string} modelId @param {string} boundaryId */
export function deleteTrustBoundary(modelId, boundaryId) {
  return request('DELETE', `/models/${modelId}/trust-boundaries/${boundaryId}`)
}

// ── Pre-flight & context extraction ──────────────────────────────────────────

/**
 * Analyze the model description for completeness gaps.
 * Returns { gaps: [{ field, severity, message }], is_sufficient: bool }
 * @param {string} id
 */
export function analyzeDescription(id) {
  return request('POST', `/models/${id}/analyze`)
}

/**
 * Run description + assumptions gap analysis without a saved model.
 * Designed for the wizard — call before the user commits to a full run.
 *
 * Returns {
 *   description: { gaps, is_sufficient },
 *   assumptions: { gaps, is_sufficient },
 *   contradictions: [{ kind, severity, message, left: { source, excerpt }, right: { source, excerpt } }],
 *   llm_skipped: 'timeout' | null
 * }
 *
 * @param {{ description: string, assumptions: string[], mermaidDiagrams?: string[], framework: string, hasAi: boolean, signal?: AbortSignal }} opts
 */
export function analyzeBundle({ description, assumptions = [], mermaidDiagrams = [], framework = 'STRIDE', hasAi = false, signal }) {
  return request(
    'POST',
    '/analyze/',
    {
      description,
      assumptions,
      mermaid_diagrams: mermaidDiagrams,
      framework: framework.toUpperCase() === 'HYBRID' ? 'STRIDE' : framework,
      has_ai_components: hasAi,
    },
    {},
    signal,
  )
}

/**
 * Run extraction-only pipeline (summarize + assets + flows), streaming SSE.
 *
 * @param {string} modelId
 * @param {(event: object) => void} onEvent
 * @param {(err: Error) => void} onError
 * @param {() => void} onDone
 * @returns {() => void} abort function
 */
export function subscribeToExtract(modelId, onEvent, onError, onDone) {
  return subscribeSSE(
    `/models/${modelId}/extract`,
    { method: 'POST' },
    onEvent, onError, onDone,
  )
}

// ── Export ────────────────────────────────────────────────────────────────────

/**
 * Returns the download URL for an export. For links to auth-off servers and
 * for the API; a plain navigation sends no Bearer token, so the UI uses
 * downloadExport() instead.
 *
 * @param {string} modelId
 * @param {'markdown'|'pdf'|'json'|'sarif'} format
 * @param {string} [statusFilter]
 * @returns {string}
 */
export function exportUrl(modelId, format, statusFilter) {
  const params = new URLSearchParams({ format })
  if (statusFilter) params.set('status_filter', statusFilter)
  return `${BASE}/export/${modelId}?${params.toString()}`
}

/**
 * Download an export with the caller's credentials and save it under the
 * server's filename. window.open() can't send the Bearer token (BB-61).
 *
 * @param {string} modelId
 * @param {'markdown'|'pdf'|'json'|'sarif'} format
 * @param {string} [statusFilter]
 */
export async function downloadExport(modelId, format, statusFilter) {
  const params = new URLSearchParams({ format })
  if (statusFilter) params.set('status_filter', statusFilter)
  const res = await authedFetch('GET', `/export/${modelId}?${params.toString()}`)
  if (!res.ok) {
    const err = await res.json().catch(() => ({ detail: res.statusText }))
    throw new Error(err.detail || res.statusText)
  }
  const blob = await res.blob()
  const disposition = res.headers.get('Content-Disposition') || ''
  const match = /filename="([^"]+)"/.exec(disposition)
  const filename = match ? match[1] : `threat-model-${modelId}.${format === 'markdown' ? 'md' : format}`
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = filename
  document.body.appendChild(a)
  a.click()
  a.remove()
  setTimeout(() => URL.revokeObjectURL(url), 0)
}

// ── Code Sources ─────────────────────────────────────────────────────────────

/** @param {{ project_id?: string }} [params] */
export function listCodeSources(params = {}) {
  const qs = new URLSearchParams(
    Object.fromEntries(Object.entries(params).filter(([, v]) => v != null))
  ).toString()
  return request('GET', `/sources${qs ? '?' + qs : ''}`)
}

/** @param {{ name: string, git_url: string, ref?: string|null, pat?: string|null, project_id?: string }} body */
export function createCodeSource(body) {
  return request('POST', '/sources', body)
}

/** @param {string} id */
export function deleteCodeSource(id) {
  return request('DELETE', `/sources/${id}`)
}

/** @param {string} id */
export function reindexSource(id) {
  return request('POST', `/sources/${id}/reindex`)
}

/**
 * Stream SSE progress events for a code source (GET endpoint).
 * The stream closes naturally when the source reaches a terminal state.
 * Keepalive pings (arrive as `{}` with no `status` field) are filtered
 * before reaching `onEvent`.
 *
 * Delegates to subscribeSSE so BASE, error handling, and abort logic
 * are defined in exactly one place.
 *
 * @param {string} sourceId
 * @param {(event: object) => void} onEvent
 * @param {(err: Error) => void} onError
 * @param {() => void} onDone  fired once when the stream ends
 * @returns {() => void} abort function
 */
export function subscribeToSourceEvents(sourceId, onEvent, onError, onDone) {
  return subscribeSSE(
    `/sources/${sourceId}/events`,
    { method: 'GET' },
    (evt) => { if (evt && evt.status) onEvent(evt) },
    onError,
    onDone,
  )
}

// ── Projects (Phase 2) ───────────────────────────────────────────────────────

/** Includes the caller's archived projects (flagged `is_archived`), so an owner can restore one. */
export function listProjects() {
  return request('GET', '/projects?include_archived=true')
}

/** @param {{ name: string, description?: string }} body */
export function createProject(body) {
  return request('POST', '/projects', body)
}

/** @param {string} id */
export function getProject(id) {
  return request('GET', `/projects/${id}`)
}

/**
 * @param {string} id
 * @param {{ name?: string, description?: string, default_provider?: string, default_model?: string, default_iterations?: number, default_temperature?: number }} body
 */
export function updateProject(id, body) {
  return request('PATCH', `/projects/${id}`, body)
}

/** @param {string} id */
export function archiveProject(id) {
  return request('DELETE', `/projects/${id}`)
}

/** @param {string} id */
export function unarchiveProject(id) {
  return request('POST', `/projects/${id}/unarchive`)
}

// ── Project members ───────────────────────────────────────────────────────────

/** @param {string} projectId */
export function listProjectMembers(projectId) {
  return request('GET', `/projects/${projectId}/members`)
}

/** @param {string} projectId @param {{ user_id: string, role: string }} body */
export function addProjectMember(projectId, body) {
  return request('POST', `/projects/${projectId}/members`, body)
}

/** @param {string} projectId @param {string} userId @param {{ role: string }} body */
export function updateProjectMember(projectId, userId, body) {
  return request('PATCH', `/projects/${projectId}/members/${userId}`, body)
}

/** @param {string} projectId @param {string} userId */
export function removeProjectMember(projectId, userId) {
  return request('DELETE', `/projects/${projectId}/members/${userId}`)
}

// ── Project invitations ───────────────────────────────────────────────────────

/** @param {string} projectId @param {{ invited_email: string, role: string }} body */
export function createProjectInvitation(projectId, body) {
  return request('POST', `/projects/${projectId}/invitations`, body)
}

/** @param {string} projectId */
export function listProjectInvitations(projectId) {
  return request('GET', `/projects/${projectId}/invitations`)
}

/** @param {string} invitationId */
export function acceptInvitation(invitationId) {
  return request('POST', `/invitations/${invitationId}/accept`, {})
}

/** @param {string} invitationId — declines/revokes a pending invitation */
export function declineInvitation(invitationId) {
  return request('POST', `/invitations/${invitationId}/decline`, {})
}

// ── Comments (Phase 3) ─────────────────────────────────────────────────────────

/** @param {string} modelId */
export function listComments(modelId, opts = {}) {
  const params = new URLSearchParams()
  if (opts.entity_type) params.set('entity_type', opts.entity_type)
  if (opts.entity_id) params.set('entity_id', opts.entity_id)
  const qs = params.toString()
  return request('GET', `/models/${modelId}/comments${qs ? '?' + qs : ''}`)
}

export function getCommentCounts(modelId) {
  return request('GET', `/models/${modelId}/comments/counts`)
}

/** @param {string} modelId @param {{ body: string, parent_id?: string|null }} body */
export function createComment(modelId, body) {
  return request('POST', `/models/${modelId}/comments`, body)
}

/** @param {string} commentId @param {{ body: string }} body */
export function updateComment(commentId, body) {
  return request('PATCH', `/comments/${commentId}`, body)
}

/** @param {string} commentId */
export function deleteComment(commentId) {
  return request('DELETE', `/comments/${commentId}`)
}

// ── Assignees (Phase 3) ──────────────────────────────────────────────────────

/** @param {string} modelId */
export function listAssignees(modelId) {
  return request('GET', `/models/${modelId}/assignees`)
}

/** @param {string} modelId @param {{ user_id: string }} body */
export function addAssignee(modelId, body) {
  return request('POST', `/models/${modelId}/assignees`, body)
}

/** @param {string} modelId @param {string} userId */
export function removeAssignee(modelId, userId) {
  return request('DELETE', `/models/${modelId}/assignees/${userId}`)
}

// ── Admin: users ──────────────────────────────────────────────────────────────

/** Admin only. Returns all registered users. */
export function listAllUsers() {
  return request('GET', '/users')
}

// ── Notifications (Phase 5) ───────────────────────────────────────────────────

/** Returns the current user's notification list, newest first. */
export function listNotifications() {
  return request('GET', '/notifications')
}

/** @param {string} notificationId */
export function markNotificationRead(notificationId) {
  return request('PATCH', `/notifications/${notificationId}`)
}

/** Marks all of the current user's notifications read. */
export function markAllNotificationsRead() {
  return request('POST', '/notifications/mark-all-read', {})
}

// ── Activity log (Phase 5) ────────────────────────────────────────────────────

/** @param {string} projectId */
export function listProjectActivity(projectId) {
  return request('GET', `/projects/${projectId}/activity`)
}

// ── Dashboard (Phase 7) ───────────────────────────────────────────────────────

/** @param {string} projectId */
export function getProjectDashboard(projectId) {
  return request('GET', `/projects/${projectId}/dashboard`)
}

// ── Config & Health ───────────────────────────────────────────────────────────

export function getConfig() {
  return request('GET', '/config')
}

/**
 * Patch runtime settings. Non-key fields are in-memory (reset on restart);
 * API keys are persisted encrypted and survive restarts.
 *
 * For key fields (`anthropic_api_key`, `openai_api_key`):
 *   omit  → no change
 *   null  → clear
 *   "abc" → set
 *   ""    → 400 (use null to clear)
 *
 * Returns the parsed response body including the recomputed `first_run`.
 *
 * @param {object} body
 * @param {string} [secret] Value for X-Config-Secret header (required when CONFIG_SECRET env var is set on the backend)
 */
export function updateConfig(body, secret) {
  const headers = secret ? { 'X-Config-Secret': secret } : {}
  return request('PATCH', '/config', body, headers)
}

/**
 * Liveness probe for a provider. Body key overrides env/DB precedence.
 * Always resolves with { ok, latency_ms, provider, error, message } unless
 * the backend rate-limits (throws Error with retry-after detail).
 *
 * Testing an Ollama URL other than the configured one needs an instance admin
 * (with auth on) and, when CONFIG_SECRET is set, the secret; otherwise the
 * backend answers 403 and this throws with its message.
 *
 * @param {{ provider: 'anthropic'|'openai'|'ollama', api_key?: string, model?: string, ollama_base_url?: string }} body
 * @param {string} [secret] Value for X-Config-Secret header
 */
export function testProvider(body, secret) {
  const headers = secret ? { 'X-Config-Secret': secret } : {}
  return request('POST', '/config/test-provider', body, headers)
}

export function getHealth() {
  return fetch('/health')
    .then(r => { if (!r.ok) throw new Error(r.statusText); return r.json() })
    .catch(() => ({ status: 'unreachable' }))
}
