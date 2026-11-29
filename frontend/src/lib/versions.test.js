import { describe, it, expect, vi, afterEach } from 'vitest'
import {
  versionLabel, parseVersionNumber, versionFromQuery, resultsPath, versionDiffPath,
  contextChangeCounts, previousVersion,
} from './versions.js'

afterEach(() => vi.useRealTimers())

describe('versionLabel', () => {
  it('names the number, the kind and how long ago', () => {
    vi.useFakeTimers()
    vi.setSystemTime(new Date('2026-11-29T12:00:00Z'))
    expect(versionLabel({ number: 4, kind: 'run', created_at: '2026-11-29T10:00:00Z' }))
      .toBe('v4 · run · 2h ago')
  })
})

describe('parseVersionNumber / versionFromQuery', () => {
  it('accepts positive whole numbers only', () => {
    expect(parseVersionNumber('3')).toBe(3)
    for (const bad of [null, undefined, '', '0', '-1', '2.5', 'abc', '3x', 'current']) {
      expect(parseVersionNumber(bad)).toBeNull()
    }
  })

  it('reads ?version= from the querystring', () => {
    expect(versionFromQuery('version=7')).toBe(7)
    expect(versionFromQuery('foo=1&version=2')).toBe(2)
    expect(versionFromQuery('')).toBeNull()
    expect(versionFromQuery('version=nope')).toBeNull()
  })
})

describe('paths', () => {
  it('builds the Results path for current and for a version', () => {
    expect(resultsPath('m1', null)).toBe('/models/m1')
    expect(resultsPath('m1', 3)).toBe('/models/m1?version=3')
  })

  it('builds the version diff path, with an optional filter', () => {
    expect(versionDiffPath('m1', 2, 4)).toBe('/models/m1/diff?base_version=2&head_version=4')
    expect(versionDiffPath('m1', 2)).toBe('/models/m1/diff?base_version=2&head_version=current')
    expect(versionDiffPath('m1', 2, 4, 'added')).toBe('/models/m1/diff?base_version=2&head_version=4&filter=added')
  })
})

describe('contextChangeCounts', () => {
  it('sums each change kind across assets, flows and trust boundaries', () => {
    const context = {
      assets: { added: [{}], removed: [], renamed: [{}], changed: [], unchanged: 3 },
      flows: { added: [{}, {}], removed: [{}], renamed: [], changed: [{}], unchanged: 0 },
      trust_boundaries: { added: [], removed: [], renamed: [], changed: [{}], unchanged: 1 },
    }
    expect(contextChangeCounts(context)).toEqual({ added: 3, removed: 1, renamed: 1, changed: 2, total: 7 })
  })

  it('is all zero for a missing context', () => {
    expect(contextChangeCounts(undefined).total).toBe(0)
  })
})

describe('previousVersion', () => {
  it('skips gaps left by pruning', () => {
    const versions = [{ number: 9 }, { number: 6 }, { number: 2 }]
    expect(previousVersion(versions, 9)).toEqual({ number: 6 })
    expect(previousVersion(versions, 6)).toEqual({ number: 2 })
    expect(previousVersion(versions, 2)).toBeNull()
  })
})
