import { describe, it, expect } from 'vitest'
import tailwindConfig from '../../tailwind.config.js'

// WCAG 2.1 contrast for the low-emphasis tokens (BB-103). Reads the palette
// from tailwind.config.js itself, so a palette change that drops a token
// below its threshold fails here instead of shipping unreadable text.
const c = tailwindConfig.theme.extend.colors.c

function channels(hex) {
  return [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16) / 255)
}

function luminance(rgb) {
  const [r, g, b] = rgb.map((v) => (v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4))
  return 0.2126 * r + 0.7152 * g + 0.0722 * b
}

function contrastRatio(fgRgb, bgRgb) {
  const a = luminance(fgRgb)
  const b = luminance(bgRgb)
  return (Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05)
}

// Every opaque surface a faint label or icon sits on. Translucent tints
// (`bg-c-accent/10` over panel) are not checked: on a surface this dark even
// a 5% tint costs ~0.4 of ratio, and c-muted fails there too, so they need a
// palette decision of their own rather than a lighter c-faint.
const SURFACES = ['bg', 'sidebar', 'panel', 'panel2', 'input', 'well']

describe('contrastRatio', () => {
  it('matches the WCAG reference values', () => {
    expect(contrastRatio(channels('#FFFFFF'), channels('#000000'))).toBeCloseTo(21, 5)
    expect(contrastRatio(channels('#777777'), channels('#FFFFFF'))).toBeCloseTo(4.48, 2)
  })
})

describe('low-emphasis tokens meet WCAG AA (BB-103)', () => {
  it.each(SURFACES)('c-faint text is at least 4.5:1 on c-%s', (surface) => {
    expect(contrastRatio(channels(c.faint), channels(c[surface]))).toBeGreaterThanOrEqual(4.5)
  })

  it.each(SURFACES)('c-faint2 icons are at least 3:1 on c-%s', (surface) => {
    expect(contrastRatio(channels(c.faint2), channels(c[surface]))).toBeGreaterThanOrEqual(3)
  })

  it('c-muted stays at least as strong as c-faint (hierarchy is kept)', () => {
    expect(contrastRatio(channels(c.muted), channels(c.panel))).toBeGreaterThanOrEqual(
      contrastRatio(channels(c.faint), channels(c.panel)),
    )
  })
})
