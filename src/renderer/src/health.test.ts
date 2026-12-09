import { describe, it, expect } from 'vitest'
import { computeHealthScore } from './health'

const f = (severity: 'Critical' | 'High' | 'Medium' | 'Low') => ({ severity })

describe('computeHealthScore', () => {
  it('is 100 for a clean network', () => {
    expect(computeHealthScore([], { activeCount: 0 })).toBe(100)
  })
  it('penalises by band with caps', () => {
    expect(computeHealthScore([f('Critical')], { activeCount: 0 })).toBe(85)
    expect(computeHealthScore(Array(10).fill(f('Critical')), { activeCount: 0 })).toBe(55)
    expect(computeHealthScore([f('High'), f('Medium'), f('Low')], { activeCount: 0 })).toBe(88)
  })
  it('includes live alerts and untrusted devices, clamped to 0', () => {
    expect(computeHealthScore([], { activeCount: 5 })).toBe(80)
    const dev = { trusted: false, online: true, isSelf: false }
    expect(computeHealthScore([], { activeCount: 0 }, [dev, dev, { ...dev, isSelf: true }, { ...dev, online: false }])).toBe(96)
    const worst = [...Array(10).fill(f('Critical')), ...Array(10).fill(f('High')), ...Array(10).fill(f('Medium')), ...Array(10).fill(f('Low'))]
    expect(computeHealthScore(worst, { activeCount: 9 }, Array(20).fill(dev))).toBe(0)
  })
})
