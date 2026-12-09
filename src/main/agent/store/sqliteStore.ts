import { DatabaseSync } from 'node:sqlite'
import type {
  EventStatus, Finding, Host, HostScan, PresenceSession, ScanHistoryPoint, ThreatEvent
} from '@shared/types'
import type { Store } from './store'

type Row = Record<string, unknown>

const MIGRATIONS: string[] = [
  // v1
  `
  CREATE TABLE hosts (
    mac TEXT PRIMARY KEY,
    ip TEXT NOT NULL,
    online INTEGER NOT NULL,
    last_seen INTEGER NOT NULL,
    data TEXT NOT NULL
  );
  CREATE TABLE presence (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    mac TEXT NOT NULL,
    start INTEGER NOT NULL,
    end INTEGER
  );
  CREATE INDEX presence_mac ON presence(mac, start);
  CREATE TABLE events (
    id TEXT PRIMARY KEY,
    ts INTEGER NOT NULL,
    status TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    data TEXT NOT NULL
  );
  CREATE INDEX events_ts ON events(ts);
  CREATE INDEX events_fp ON events(fingerprint, ts);
  CREATE INDEX events_status ON events(status);
  CREATE TABLE findings (
    key TEXT PRIMARY KEY,
    mac TEXT NOT NULL,
    first_seen INTEGER NOT NULL,
    last_seen INTEGER NOT NULL,
    resolved_at INTEGER,
    data TEXT NOT NULL
  );
  CREATE INDEX findings_mac ON findings(mac);
  CREATE TABLE host_scans (
    mac TEXT PRIMARY KEY,
    data TEXT NOT NULL
  );
  CREATE TABLE scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts INTEGER NOT NULL,
    duration_ms INTEGER NOT NULL,
    counts TEXT NOT NULL
  );
  CREATE TABLE samples (
    ts INTEGER PRIMARY KEY,
    online INTEGER NOT NULL,
    total INTEGER NOT NULL
  );
  CREATE TABLE kv (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
  );
  `
]

function parse<T>(v: unknown): T {
  return JSON.parse(String(v)) as T
}

/** SQLite-backed store on Node's built-in `node:sqlite` (no native addon). */
export class SqliteStore implements Store {
  private db: DatabaseSync

  constructor(path: string) {
    this.db = new DatabaseSync(path)
    if (path !== ':memory:') {
      this.db.exec('PRAGMA journal_mode = WAL')
      this.db.exec('PRAGMA synchronous = NORMAL')
    }
    this.db.exec('PRAGMA foreign_keys = ON')
    this.migrate()
  }

  private migrate(): void {
    const row = this.db.prepare('PRAGMA user_version').get() as Row | undefined
    const current = Number(row?.user_version ?? 0)
    for (let v = current; v < MIGRATIONS.length; v++) {
      this.tx(() => {
        this.db.exec(MIGRATIONS[v]!)
        this.db.exec(`PRAGMA user_version = ${v + 1}`)
      })
    }
  }

  private tx<T>(fn: () => T): T {
    this.db.exec('BEGIN')
    try {
      const out = fn()
      this.db.exec('COMMIT')
      return out
    } catch (err) {
      this.db.exec('ROLLBACK')
      throw err
    }
  }

  // ---------------------------------------------------------------- hosts
  getHost(mac: string): Host | null {
    const r = this.db.prepare('SELECT data FROM hosts WHERE mac = ?').get(mac) as Row | undefined
    return r ? parse<Host>(r.data) : null
  }

  listHosts(): Host[] {
    return (this.db.prepare('SELECT data FROM hosts ORDER BY ip').all() as Row[]).map((r) => parse<Host>(r.data))
  }

  upsertHosts(hosts: Host[]): void {
    if (hosts.length === 0) return
    const stmt = this.db.prepare(
      `INSERT INTO hosts (mac, ip, online, last_seen, data) VALUES (?, ?, ?, ?, ?)
       ON CONFLICT(mac) DO UPDATE SET ip = excluded.ip, online = excluded.online,
         last_seen = excluded.last_seen, data = excluded.data`
    )
    this.tx(() => {
      for (const h of hosts) stmt.run(h.mac, h.ip, h.online ? 1 : 0, h.lastSeen, JSON.stringify(h))
    })
  }

  deleteHost(mac: string): void {
    this.tx(() => {
      this.db.prepare('DELETE FROM hosts WHERE mac = ?').run(mac)
      this.db.prepare('DELETE FROM presence WHERE mac = ?').run(mac)
      this.db.prepare('DELETE FROM host_scans WHERE mac = ?').run(mac)
      this.db.prepare('DELETE FROM findings WHERE mac = ?').run(mac)
    })
  }

  // ------------------------------------------------------------- presence
  openSession(mac: string, start: number): void {
    const open = this.db.prepare('SELECT id FROM presence WHERE mac = ? AND end IS NULL').get(mac)
    if (open) return
    this.db.prepare('INSERT INTO presence (mac, start, end) VALUES (?, ?, NULL)').run(mac, start)
  }

  closeSession(mac: string, end: number): void {
    this.db.prepare('UPDATE presence SET end = ? WHERE mac = ? AND end IS NULL').run(end, mac)
  }

  listSessions(mac: string, since: number): PresenceSession[] {
    const rows = this.db
      .prepare('SELECT start, end FROM presence WHERE mac = ? AND (end IS NULL OR end >= ?) ORDER BY start')
      .all(mac, since) as Row[]
    return rows.map((r) => ({ start: Number(r.start), end: r.end === null ? null : Number(r.end) }))
  }

  uptimeShares(now: number, windowMs: number): Map<string, number | null> {
    const since = now - windowMs
    const out = new Map<string, number | null>()
    const hosts = this.db.prepare('SELECT mac, data FROM hosts').all() as Row[]
    const rows = this.db
      .prepare('SELECT mac, start, end FROM presence WHERE end IS NULL OR end >= ?')
      .all(since) as Row[]
    const online = new Map<string, number>()
    for (const r of rows) {
      const s = Math.max(Number(r.start), since)
      const e = r.end === null ? now : Math.min(Number(r.end), now)
      if (e > s) online.set(String(r.mac), (online.get(String(r.mac)) ?? 0) + (e - s))
    }
    for (const h of hosts) {
      const mac = String(h.mac)
      const firstSeen = parse<Host>(h.data).firstSeen
      const observed = now - Math.max(firstSeen, since)
      if (observed < 10 * 60_000) {
        out.set(mac, null)
        continue
      }
      out.set(mac, Math.max(0, Math.min(100, Math.round(((online.get(mac) ?? 0) / observed) * 100))))
    }
    return out
  }

  // --------------------------------------------------------------- events
  insertEvents(events: ThreatEvent[]): void {
    if (events.length === 0) return
    const stmt = this.db.prepare('INSERT OR REPLACE INTO events (id, ts, status, fingerprint, data) VALUES (?, ?, ?, ?, ?)')
    this.tx(() => {
      for (const e of events) stmt.run(e.id, e.ts, e.status, e.fingerprint, JSON.stringify(e))
    })
  }

  setEventStatus(ids: string[], status: EventStatus, at: number): number {
    if (ids.length === 0) return 0
    const get = this.db.prepare('SELECT data FROM events WHERE id = ?')
    const put = this.db.prepare('UPDATE events SET status = ?, data = ? WHERE id = ?')
    let changed = 0
    this.tx(() => {
      for (const id of ids) {
        const r = get.get(id) as Row | undefined
        if (!r) continue
        const e = parse<ThreatEvent>(r.data)
        if (e.status === status || e.status === 'resolved') continue
        const next: ThreatEvent = { ...e, status, resolvedAt: status === 'resolved' ? at : e.resolvedAt }
        put.run(status, JSON.stringify(next), id)
        changed++
      }
    })
    return changed
  }

  listEvents(limit: number): ThreatEvent[] {
    return (this.db.prepare('SELECT data FROM events ORDER BY ts DESC, rowid DESC LIMIT ?').all(limit) as Row[])
      .map((r) => parse<ThreatEvent>(r.data))
  }

  listEventsByStatus(statuses: EventStatus[]): ThreatEvent[] {
    if (statuses.length === 0) return []
    const placeholders = statuses.map(() => '?').join(',')
    return (this.db
      .prepare(`SELECT data FROM events WHERE status IN (${placeholders}) ORDER BY ts DESC`)
      .all(...statuses) as Row[]).map((r) => parse<ThreatEvent>(r.data))
  }

  latestByFingerprint(fingerprint: string): ThreatEvent | null {
    const r = this.db
      .prepare('SELECT data FROM events WHERE fingerprint = ? ORDER BY ts DESC, rowid DESC LIMIT 1')
      .get(fingerprint) as Row | undefined
    return r ? parse<ThreatEvent>(r.data) : null
  }

  eventsPerHour(now: number, hours: number, filter?: (e: ThreatEvent) => boolean): number[] {
    const HOUR = 3_600_000
    const start = now - hours * HOUR
    const buckets = Array.from({ length: hours }, () => 0)
    const rows = this.db.prepare('SELECT ts, data FROM events WHERE ts > ? AND ts <= ?').all(start, now) as Row[]
    for (const r of rows) {
      if (filter && !filter(parse<ThreatEvent>(r.data))) continue
      const idx = Math.min(hours - 1, Math.floor((Number(r.ts) - start) / HOUR))
      if (idx >= 0) buckets[idx]!++
    }
    return buckets
  }

  // ------------------------------------------------------------- findings
  listFindings(): Finding[] {
    return (this.db
      .prepare('SELECT data FROM findings WHERE resolved_at IS NULL ORDER BY mac')
      .all() as Row[]).map((r) => parse<Finding>(r.data))
  }

  upsertFindings(findings: Finding[]): string[] {
    const get = this.db.prepare('SELECT first_seen, resolved_at FROM findings WHERE key = ?')
    const put = this.db.prepare(
      `INSERT INTO findings (key, mac, first_seen, last_seen, resolved_at, data) VALUES (?, ?, ?, ?, NULL, ?)
       ON CONFLICT(key) DO UPDATE SET first_seen = excluded.first_seen, last_seen = excluded.last_seen,
         resolved_at = NULL, data = excluded.data`
    )
    const fresh: string[] = []
    this.tx(() => {
      for (const f of findings) {
        const prev = get.get(f.key) as Row | undefined
        const stillActive = prev !== undefined && prev.resolved_at === null
        const firstSeen = stillActive ? Number(prev.first_seen) : f.firstSeen
        if (!stillActive) fresh.push(f.key)
        const row: Finding = { ...f, firstSeen }
        put.run(f.key, f.mac, firstSeen, f.lastSeen, JSON.stringify(row))
      }
    })
    return fresh
  }

  resolveFindings(keys: string[], at: number): void {
    if (keys.length === 0) return
    const stmt = this.db.prepare('UPDATE findings SET resolved_at = ? WHERE key = ? AND resolved_at IS NULL')
    this.tx(() => {
      for (const k of keys) stmt.run(at, k)
    })
  }

  // ---------------------------------------------------------------- scans
  listHostScans(): HostScan[] {
    return (this.db.prepare('SELECT data FROM host_scans').all() as Row[]).map((r) => parse<HostScan>(r.data))
  }

  putHostScans(scans: HostScan[]): void {
    if (scans.length === 0) return
    const stmt = this.db.prepare(
      'INSERT INTO host_scans (mac, data) VALUES (?, ?) ON CONFLICT(mac) DO UPDATE SET data = excluded.data'
    )
    this.tx(() => {
      for (const s of scans) stmt.run(s.mac, JSON.stringify(s))
    })
  }

  addScanHistory(point: ScanHistoryPoint, durationMs: number): void {
    this.db.prepare('INSERT INTO scans (ts, duration_ms, counts) VALUES (?, ?, ?)')
      .run(point.ts, Math.round(durationMs), JSON.stringify(point.counts))
  }

  listScanHistory(limit: number): ScanHistoryPoint[] {
    const rows = this.db.prepare('SELECT ts, counts FROM scans ORDER BY ts DESC LIMIT ?').all(limit) as Row[]
    return rows.reverse().map((r) => ({ ts: Number(r.ts), counts: parse(r.counts) }))
  }

  // -------------------------------------------------------------- samples
  addSample(ts: number, online: number, total: number): void {
    this.db.prepare('INSERT OR REPLACE INTO samples (ts, online, total) VALUES (?, ?, ?)').run(ts, online, total)
  }

  listSamples(limit: number): number[] {
    const rows = this.db.prepare('SELECT online FROM samples ORDER BY ts DESC LIMIT ?').all(limit) as Row[]
    return rows.reverse().map((r) => Number(r.online))
  }

  // ------------------------------------------------------------------- kv
  getKv<T>(key: string): T | null {
    const r = this.db.prepare('SELECT value FROM kv WHERE key = ?').get(key) as Row | undefined
    if (!r) return null
    try {
      return parse<T>(r.value)
    } catch {
      return null
    }
  }

  setKv(key: string, value: unknown): void {
    this.db.prepare('INSERT INTO kv (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value')
      .run(key, JSON.stringify(value))
  }

  // ------------------------------------------------------------ lifecycle
  prune(before: number): void {
    this.tx(() => {
      // Acknowledged events are still live (they de-duplicate repeats); only resolved ones age out.
      this.db.prepare('DELETE FROM events WHERE ts < ? AND status = ?').run(before, 'resolved')
      this.db.prepare('DELETE FROM presence WHERE end IS NOT NULL AND end < ?').run(before)
      this.db.prepare('DELETE FROM findings WHERE resolved_at IS NOT NULL AND resolved_at < ?').run(before)
      this.db.prepare('DELETE FROM scans WHERE ts < ?').run(before)
      this.db.prepare('DELETE FROM samples WHERE ts < ?').run(before)
    })
  }

  clearData(): void {
    this.tx(() => {
      for (const t of ['hosts', 'presence', 'events', 'findings', 'host_scans', 'scans', 'samples']) {
        this.db.exec(`DELETE FROM ${t}`)
      }
      this.db.prepare("DELETE FROM kv WHERE key NOT IN ('settings', 'intel.kev', 'intel.kevMeta')").run()
    })
  }

  close(): void {
    try {
      this.db.close()
    } catch {
      // already closed
    }
  }
}
