import { test, expect } from '@playwright/test'

import { FIXED_NOW, MODEL_ID as FIXTURE_MODEL_ID, responseFor } from './fixtures.js'

// VISUAL_PROXY=http://127.0.0.1:8130 (plus VISUAL_MODEL_ID=<a real model>)
// sends the API calls to a running backend instead and logs each one: the
// way to find what a page fetches when adding a fixture. Never commit
// baselines taken in this mode.
const PROXY = process.env.VISUAL_PROXY ?? ''
const MODEL_ID = (PROXY && process.env.VISUAL_MODEL_ID) || FIXTURE_MODEL_ID

// Kills what `animations: 'disabled'` can't reach: infinite CSS animations
// started before the shot (spinners, the pulsing dot), transitions, and the
// textarea caret.
const FREEZE_CSS = `
  *, *::before, *::after {
    animation: none !important;
    transition: none !important;
    caret-color: transparent !important;
  }
`

// Anything that renders a date or a relative time. The clock is frozen and
// the fixtures use fixed timestamps, so these are stable already; masking
// keeps a later change in date formatting from failing every page.
const TIMESTAMP = /\b(\d+\s?(s|m|h|d|min|mins|hours?|days?)\s+ago|just now|\d{4}-\d{2}-\d{2}|[A-Z][a-z]{2} \d{1,2}, \d{4})\b/

/**
 * Route every API call to the fixtures; record the ones they don't cover so
 * the test fails loudly instead of screenshotting an error state.
 * @param {import('@playwright/test').Page} page
 */
async function mockApi(page) {
  const unhandled = []
  await page.route(/\/(api\/|health$)/, async (route) => {
    const request = route.request()
    const url = new URL(request.url())
    if (PROXY) {
      // Discovery mode: answer from a real backend and list what was called.
      console.log(`[visual] ${request.method()} ${url.pathname}${url.search}`)
      const response = await route.fetch({ url: `${PROXY}${url.pathname}${url.search}` })
      await route.fulfill({ response })
      return
    }
    const hit = responseFor(request.method(), url.pathname)
    if (!hit) {
      unhandled.push(`${request.method()} ${url.pathname}${url.search}`)
      await route.fulfill({ status: 404, json: { detail: 'not in visual fixtures' } })
      return
    }
    await route.fulfill({ status: hit.status ?? 200, json: hit.body })
  })
  return unhandled
}

/**
 * @param {import('@playwright/test').Page} page
 * @param {string} hash
 * @param {() => Promise<void>} ready  waits for the page's own content
 */
async function open(page, hash, ready) {
  await page.clock.setFixedTime(FIXED_NOW)
  const unhandled = await mockApi(page)
  await page.goto(`/#${hash}`)
  await page.addStyleTag({ content: FREEZE_CSS })
  await ready()
  await page.evaluate(() => document.fonts.ready)
  // Let late responses (counts, health) settle before the shot.
  await page.waitForLoadState('networkidle')
  return unhandled
}

async function shoot(page, name, unhandled) {
  expect(unhandled, 'API calls missing from visual/fixtures.js').toEqual([])
  await expect(page).toHaveScreenshot(`${name}.png`, {
    fullPage: true,
    mask: [page.getByText(TIMESTAMP)],
  })
}

test('home: threat model list', async ({ page }) => {
  const unhandled = await open(page, '/', () =>
    expect(page.getByText('Payments Gateway')).toBeVisible())
  await shoot(page, 'home', unhandled)
})

test('new model wizard: first step', async ({ page }) => {
  const unhandled = await open(page, '/models/new', () =>
    expect(page.getByLabel('Model title')).toBeVisible())
  await page.getByLabel('Model title').fill('Payments Gateway')
  await page.getByLabel('Model title').blur()
  await shoot(page, 'new-model', unhandled)
})

test('results: model overview', async ({ page }) => {
  const unhandled = await open(page, `/models/${MODEL_ID}`, () =>
    expect(page.getByRole('heading', { name: 'Payments Gateway' })).toBeVisible())
  await shoot(page, 'results', unhandled)
})

test('review: threat list with a selected filter', async ({ page }) => {
  const unhandled = await open(page, `/models/${MODEL_ID}/review`, () =>
    expect(page.getByText('AWS IAM Root Account Active Access Keys')).toBeVisible())
  // A selected status filter is part of the baseline on purpose (BB-106).
  await page.getByRole('button', { name: /^pending/ }).click()
  await shoot(page, 'review', unhandled)
})

test('review context: assets, flows and boundaries', async ({ page }) => {
  const unhandled = await open(page, `/models/${MODEL_ID}/context`, () =>
    expect(page.getByText('Card Token Bucket (S3)').first()).toBeVisible())
  await shoot(page, 'review-context', unhandled)
})

test('settings: provider configuration', async ({ page }) => {
  const unhandled = await open(page, '/settings', () =>
    expect(page.getByRole('heading', { name: 'Settings' })).toBeVisible())
  await shoot(page, 'settings', unhandled)
})
