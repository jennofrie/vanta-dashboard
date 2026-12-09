import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { Loop } from './scheduler'

describe('Loop', () => {
  beforeEach(() => vi.useFakeTimers())
  afterEach(() => vi.useRealTimers())

  it('runs immediately then on the (dynamic) interval', async () => {
    let n = 0
    let interval = 1000
    const loop = new Loop({ run: async () => { n++ }, intervalMs: () => interval })
    loop.start()
    await vi.advanceTimersByTimeAsync(0)
    expect(n).toBe(1)
    await vi.advanceTimersByTimeAsync(1000)
    expect(n).toBe(2)
    interval = 5000
    await vi.advanceTimersByTimeAsync(1000)
    expect(n).toBe(3) // already scheduled with old interval
    await vi.advanceTimersByTimeAsync(4999)
    expect(n).toBe(3)
    await vi.advanceTimersByTimeAsync(1)
    expect(n).toBe(4)
    loop.stop()
    await vi.advanceTimersByTimeAsync(20_000)
    expect(n).toBe(4)
  })

  it('never overlaps; trigger during a run queues exactly one follow-up', async () => {
    let active = 0
    let max = 0
    let n = 0
    const loop = new Loop({
      run: async () => { active++; n++; max = Math.max(max, active); await new Promise((r) => setTimeout(r, 500)); active-- },
      intervalMs: () => 10_000
    })
    loop.start()
    await vi.advanceTimersByTimeAsync(100)
    loop.trigger()
    loop.trigger()
    await vi.advanceTimersByTimeAsync(1200)
    expect(n).toBe(2)
    expect(max).toBe(1)
    loop.stop()
  })

  it('survives errors and pauses on non-finite interval', async () => {
    const errors: unknown[] = []
    let n = 0
    const loop = new Loop({ run: async () => { n++; throw new Error('boom') }, intervalMs: () => Infinity, onError: (e) => errors.push(e) })
    loop.start()
    await vi.advanceTimersByTimeAsync(100_000)
    expect(n).toBe(1)
    expect(errors).toHaveLength(1)
    expect(loop.nextAt).toBeNull()
    loop.trigger()
    await vi.advanceTimersByTimeAsync(0)
    expect(n).toBe(2)
    loop.stop()
  })
})
