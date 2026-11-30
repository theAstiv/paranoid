/**
 * Whether a `focusout` event moves focus to an element outside the element
 * the listener is on. Menus close on it (BB-100).
 *
 * A null `relatedTarget` counts as staying: that is a click on something
 * that can't take focus (a menu's own heading, the page backdrop) or the
 * window losing focus. The backdrop's click handler deals with clicks
 * outside, so a click on a menu's label doesn't shut the menu under it.
 * @param {FocusEvent} event
 * @returns {boolean}
 */
export function focusLeft(event) {
  const next = event.relatedTarget
  const container = event.currentTarget
  return next instanceof Node && container instanceof Node && !container.contains(next)
}
