import { describe, it, expect } from 'vitest'
import { buildForecast } from './forecast'

const DAY = 86_400_000
const noon = (daysAgo: number, now: number) => {
  const d = new Date(now - daysAgo * DAY)
  d.setHours(12, 0, 0, 0)
  return d.getTime()
}

describe('buildForecast', () => {
  const now = new Date(2026, 11, 9, 15, 0).getTime()
  it('produces 15 labelled daily buckets ending today', () => {
    const f = buildForecast([], now)
    expect(f).toHaveLength(15)
    expect(f.at(-1)!.d).toBe('9 Dec')
    expect(f[0]!.d).toBe('25 Nov')
    expect(f.every((p) => p.actual === 0 && p.predicted === 0)).toBe(true)
  })
  it('buckets events by their timestamp and ignores informational records', () => {
    const ev = [
      { ts: noon(0, now), rule: 'NEW_DEVICE' as const },
      { ts: noon(0, now), rule: 'NEW_FINDING' as const },
      { ts: noon(2, now), rule: 'DNS_CHANGE' as const },
      { ts: noon(2, now), rule: 'BASELINE' as const },
      { ts: noon(40, now), rule: 'NEW_DEVICE' as const }
    ]
    const f = buildForecast(ev, now)
    expect(f.at(-1)!.actual).toBe(2)
    expect(f.at(-3)!.actual).toBe(1)
    expect(f.reduce((a, p) => a + p.actual, 0)).toBe(3)
  })
  it('predicted is the trailing 7-day mean; confidence grows with history', () => {
    const ev = Array.from({ length: 7 }, (_, i) => ({ ts: noon(i + 1, now), rule: 'NEW_DEVICE' as const }))
    const f = buildForecast(ev, now)
    expect(f.at(-1)!.predicted).toBe(1)
    expect(f.at(-1)!.conf).toBe(1)
    expect(f.at(-7)!.conf).toBeLessThan(1)
  })
})
