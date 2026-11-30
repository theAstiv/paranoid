// Text for the polite live regions that announce status changes to screen
// readers (WCAG 4.1.3, BB-102). Pages render a <LiveRegion> and set its text;
// these helpers decide what that text says.

import { plural } from './utils.js'

/**
 * How long a burst of changes (typing in a range box, a replayed event log)
 * must settle before the result is announced. One announcement per burst.
 */
export const ANNOUNCE_DELAY_MS = 400

/**
 * The Review page's result count after a filter change.
 * @param {number} shown threats left by the filters
 * @param {number} total threats in the model
 * @returns {string}
 */
export function resultCountAnnouncement(shown, total) {
  return `Showing ${shown} of ${plural(total, 'threat')}`
}

/**
 * What to say for one pipeline event, or null for one that isn't announced.
 * Steps are announced (started, done, reused), and so are warnings, failures
 * and the end of the run; `info` events are progress detail and stay silent.
 * @param {{ step: string, status: string, message?: string, iteration?: number|null, data?: object|null }} evt
 * @param {{ label: string, totalIterations: number, stoppedLabel?: string }} opts
 *   label: the step's display name; stoppedLabel: why the run stopped, from
 *   the complete event's stopped_reason, when that is worth saying.
 * @returns {{ text: string, keep: boolean } | null} keep: a warning, failure
 *   or the run's end, which a later step must not replace before it is read.
 */
export function progressAnnouncement(evt, { label, totalIterations, stoppedLabel = '' }) {
  const message = trimEndPunctuation((evt.message ?? '').trim())
  if (evt.step === 'complete') {
    if (evt.status === 'completed') {
      const done = message || 'Pipeline complete'
      return { text: stoppedLabel ? `${done}. ${stoppedLabel}` : done, keep: true }
    }
    if (evt.status === 'failed') return { text: message || 'Pipeline failed', keep: true }
    return null
  }
  const iter = evt.iteration != null ? `, iteration ${evt.iteration} of ${totalIterations}` : ''
  switch (evt.status) {
    case 'started':
      return { text: `${label} started${iter}`, keep: false }
    case 'completed':
      return { text: `${label} done${iter}`, keep: false }
    case 'reused': {
      const from = evt.data?.from_version
      return { text: `${label} reused from ${from != null ? `version ${from}` : 'the previous version'}`, keep: false }
    }
    case 'warning':
      return { text: `Warning, ${label}: ${message}`, keep: true }
    case 'failed':
      return { text: `${label} failed${iter}: ${message}`, keep: true }
    default:
      return null
  }
}

/** Messages are joined with ". ", so their own final dots or ellipsis go. A
 * loop, not a regex: the message is server text of any length. */
function trimEndPunctuation(text) {
  let end = text.length
  while (end > 0 && (text[end - 1] === '.' || text[end - 1] === '…')) end -= 1
  return text.slice(0, end)
}
