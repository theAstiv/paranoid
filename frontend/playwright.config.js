import { defineConfig, devices } from '@playwright/test'

// Visual baseline (Phase 2 D11): screenshots of six key pages, served by
// `vite preview` from a fresh build, with every /api call answered from
// visual/fixtures.js. No backend runs, so nothing in the data depends on the
// clock, an embedding model or a rule-engine run. See TESTING.md.
const PORT = 5180

export default defineConfig({
  testDir: './visual',
  testMatch: '**/*.pw.js',
  // Baselines carry the OS in their name (Chromium renders text a little
  // differently per platform); this repo commits Windows ones only.
  snapshotPathTemplate: '{testDir}/__screenshots__/{arg}-{platform}{ext}',
  fullyParallel: false,
  workers: 1,
  retries: 0,
  reporter: [['list']],
  expect: {
    toHaveScreenshot: {
      animations: 'disabled',
      caret: 'hide',
      scale: 'css',
      // Playwright's default per-pixel tolerance (0.2) let the whole BB-103
      // palette change (#5B6779 -> #738196, a delta of ~0.1 on this scale)
      // through unnoticed, and the gate exists to catch colour shifts that
      // small (Tailwind 4 moves to oklch). 0.05 still catches it; exact (0)
      // flaked on anti-aliased edges of the wizard's scrolling step rail.
      threshold: 0.05,
      maxDiffPixels: 0,
    },
  },
  use: {
    baseURL: `http://127.0.0.1:${PORT}`,
    ...devices['Desktop Chrome'],
    viewport: { width: 1440, height: 900 },
    deviceScaleFactor: 1,
    locale: 'en-US',
    timezoneId: 'UTC',
    colorScheme: 'dark',
    reducedMotion: 'reduce',
  },
  webServer: {
    command: `npm run build && npx vite preview --host 127.0.0.1 --port ${PORT} --strictPort`,
    url: `http://127.0.0.1:${PORT}`,
    reuseExistingServer: false,
    timeout: 180_000,
  },
})
