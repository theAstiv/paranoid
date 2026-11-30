<script>
  // A visually hidden polite live region (WCAG 4.1.3, BB-102). Render it with
  // the page, empty, and change `message` later: most screen readers only
  // announce a change to a region that was already in the DOM.

  /** @type {string} the text to announce */
  export let message = ''
  /** @type {number} bump it to announce the same text again (it re-creates the text node) */
  export let seq = 0
  /** @type {string} */
  export let testId = 'live-region'
</script>

<div role="status" aria-live="polite" aria-atomic="true" class="sr-only" data-testid={testId}>
  {#key seq}{message}{/key}
</div>
