// Helpers for model versions (Phase 2 A4/A5): the read-only snapshots each
// completed run or extract saves. Pure functions, so pages stay thin.

import { relativeTime } from './utils.js'

/**
 * The picker label for a version row: "v4 · run · 2h ago".
 * @param {{ number: number, kind: string, created_at: string }} version
 * @returns {string}
 */
export function versionLabel(version) {
  return `v${version.number} · ${version.kind} · ${relativeTime(version.created_at)}`
}

/**
 * A positive whole version number from a query value, or null.
 * @param {string | null | undefined} raw
 * @returns {number | null}
 */
export function parseVersionNumber(raw) {
  if (raw == null || !/^\d+$/.test(String(raw).trim())) return null
  const n = Number(raw)
  return Number.isSafeInteger(n) && n >= 1 ? n : null
}

/**
 * The `?version=N` a Results URL asks for, or null for the current version.
 * @param {string} querystring svelte-spa-router's querystring (no leading '?')
 * @returns {number | null}
 */
export function versionFromQuery(querystring) {
  return parseVersionNumber(new URLSearchParams(querystring ?? '').get('version'))
}

/**
 * The Results path for a model at a version (null = current).
 * @param {string} modelId
 * @param {number | null} number
 * @returns {string}
 */
export function resultsPath(modelId, number) {
  return number == null ? `/models/${modelId}` : `/models/${modelId}?version=${number}`
}

/**
 * The diff page path comparing two versions (head: a number or 'current').
 * @param {string} modelId
 * @param {number} base
 * @param {number | 'current'} [head='current']
 * @param {string} [filter] a threat status filter: added / removed / changed / unchanged
 * @returns {string}
 */
export function versionDiffPath(modelId, base, head = 'current', filter = '') {
  const query = new URLSearchParams({ base_version: String(base), head_version: String(head) })
  if (filter) query.set('filter', filter)
  return `/models/${modelId}/diff?${query}`
}

const CONTEXT_KINDS = ['assets', 'flows', 'trust_boundaries']

/**
 * Totals of a version diff's context section across assets, flows and boundaries.
 * @param {Record<string, { added?: any[], removed?: any[], renamed?: any[], changed?: any[] }> | null | undefined} context
 * @returns {{ added: number, removed: number, renamed: number, changed: number, total: number }}
 */
export function contextChangeCounts(context) {
  const counts = { added: 0, removed: 0, renamed: 0, changed: 0, total: 0 }
  for (const kind of CONTEXT_KINDS) {
    const section = context?.[kind]
    if (!section) continue
    for (const key of ['added', 'removed', 'renamed', 'changed']) {
      const n = section[key]?.length ?? 0
      counts[key] += n
      counts.total += n
    }
  }
  return counts
}

/**
 * The version just below `number` in a newest-first list, or null.
 * Numbers can have gaps after retention pruning, so this isn't `number - 1`.
 * @param {Array<{ number: number }>} versions newest first
 * @param {number} number
 * @returns {{ number: number } | null}
 */
export function previousVersion(versions, number) {
  return versions.find((v) => v.number < number) ?? null
}
