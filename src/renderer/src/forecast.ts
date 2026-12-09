import type { ForecastPoint, ThreatEvent } from '@shared/types'

const DAY = 86_400_000
const LOOKBACK = 7
/** Informational records are not threats. */
const NOT_THREATS = new Set(['BASELINE', 'NETWORK_CHANGE', 'IP_CHANGED'])

function startOfDay(ts: number): number {
  const d = new Date(ts)
  d.setHours(0, 0, 0, 0)
  return d.getTime()
}

/**
 * 15 daily buckets ending today (local time).
 * actual    — threat events that day
 * predicted — the baseline: mean of the previous 7 days (what a "normal" day looks like)
 * conf      — share of that 7-day lookback actually covered by observed history (0–1)
 */
export function buildForecast(events: Pick<ThreatEvent, 'ts' | 'rule'>[], nowMs: number, days = 15): ForecastPoint[] {
  const today = startOfDay(nowMs)
  const first = today - (days - 1 + LOOKBACK) * DAY
  const counts = new Array<number>(days + LOOKBACK).fill(0)
  let earliest = Infinity
  for (const e of events) {
    if (NOT_THREATS.has(e.rule)) continue
    earliest = Math.min(earliest, e.ts)
    const i = Math.floor((startOfDay(e.ts) - first) / DAY)
    if (i >= 0 && i < counts.length) counts[i]!++
  }
  const historyStart = Number.isFinite(earliest) ? startOfDay(earliest) : today
  return Array.from({ length: days }, (_, k) => {
    const i = k + LOOKBACK
    const dayTs = first + i * DAY
    const prev = counts.slice(i - LOOKBACK, i)
    const predicted = Math.round((prev.reduce((a, b) => a + b, 0) / LOOKBACK) * 10) / 10
    const observed = prev.filter((_, j) => dayTs - (LOOKBACK - j) * DAY >= historyStart).length
    const d = new Date(dayTs)
    return {
      d: `${d.getDate()} ${d.toLocaleString('en', { month: 'short' })}`,
      ts: dayTs,
      actual: counts[i]!,
      predicted,
      conf: Math.round((observed / LOOKBACK) * 100) / 100
    }
  })
}
