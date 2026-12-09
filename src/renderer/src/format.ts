// Pure display formatting.

export function relTime(ts: number | null | undefined, now: number): string {
  if (!ts) return 'never'
  const s = Math.round((now - ts) / 1000)
  if (s < 0) return 'just now'
  if (s < 45) return 'just now'
  const m = Math.round(s / 60)
  if (m < 60) return `${m} min ago`
  const h = Math.round(m / 60)
  if (h < 24) return `${h} hr ago`
  const d = Math.round(h / 24)
  if (d < 30) return `${d} day${d === 1 ? '' : 's'} ago`
  return new Date(ts).toLocaleDateString('en-US', { month: 'short', day: 'numeric', year: 'numeric' })
}

/** Compact age: "4m", "3h", "2d". */
export function shortAge(ts: number | null | undefined, now: number): string {
  if (!ts) return '—'
  const m = Math.max(0, Math.floor((now - ts) / 60_000))
  if (m < 60) return `${Math.max(1, m)}m`
  const h = Math.floor(m / 60)
  if (h < 24) return `${h}h`
  return `${Math.floor(h / 24)}d`
}

export function fmtDuration(ms: number | null | undefined): string {
  if (ms === null || ms === undefined) return '—'
  if (ms < 1000) return `${ms} ms`
  const s = Math.round(ms / 1000)
  if (s < 60) return `${s}s`
  return `${Math.floor(s / 60)}m ${s % 60}s`
}

export function fmtDateTime(ts: number | null | undefined): string {
  if (!ts) return '—'
  return new Date(ts).toLocaleString('en-US', { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' })
}

/** Round up to a "nice" axis maximum (5, 10, 20, 25, 50, 100, …), minimum 5. */
export function niceMax(v: number): number {
  // Always even so the mid-axis label (max / 2) is a whole number that fits the chart gutter.
  if (!Number.isFinite(v) || v <= 4) return 4
  const exp = Math.pow(10, Math.floor(Math.log10(v)))
  for (const m of [1, 2, 4, 6, 8, 10]) if (v <= m * exp && (m * exp) % 2 === 0) return m * exp
  return 10 * exp
}

/** Stable 0..1 hash of a string (for deterministic layouts). */
export function hash01(s: string): number {
  let h = 2166136261
  for (let i = 0; i < s.length; i++) {
    h ^= s.charCodeAt(i)
    h = Math.imul(h, 16777619)
  }
  return ((h >>> 0) % 10_000) / 10_000
}
