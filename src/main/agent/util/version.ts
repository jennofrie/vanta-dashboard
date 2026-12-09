// Version comparison tuned for network-service banners: "9.6p1", "2016.74", "1.3.5a", "2.4.49".

type Token = number | string

export function tokenize(v: string): Token[] {
  const out: Token[] = []
  for (const m of v.toLowerCase().matchAll(/(\d+)|([a-z]+)/g)) {
    out.push(m[1] !== undefined ? Number(m[1]) : m[2]!)
  }
  return out
}

/** Returns <0 if a<b, 0 if equal, >0 if a>b. Missing trailing tokens sort lower ("1.3.5" < "1.3.5a"). */
export function compareVersions(a: string, b: string): number {
  const ta = tokenize(a)
  const tb = tokenize(b)
  const n = Math.max(ta.length, tb.length)
  for (let i = 0; i < n; i++) {
    const x = ta[i]
    const y = tb[i]
    if (x === undefined) return -1
    if (y === undefined) return 1
    if (typeof x === 'number' && typeof y === 'number') {
      if (x !== y) return x - y
    } else if (typeof x === 'string' && typeof y === 'string') {
      if (x !== y) return x < y ? -1 : 1
    } else {
      // numeric segment ranks above an alpha segment at the same position
      return typeof x === 'number' ? 1 : -1
    }
  }
  return 0
}

export interface VersionRange {
  /** inclusive lower bound */
  gte?: string
  /** exclusive upper bound */
  lt?: string
  /** exact match */
  eq?: string
}

export function inRange(version: string, r: VersionRange): boolean {
  if (r.eq !== undefined) return compareVersions(version, r.eq) === 0
  if (r.gte !== undefined && compareVersions(version, r.gte) < 0) return false
  if (r.lt !== undefined && compareVersions(version, r.lt) >= 0) return false
  return r.gte !== undefined || r.lt !== undefined
}
