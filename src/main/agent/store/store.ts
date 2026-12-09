import type {
  EventStatus, Finding, Host, HostScan, PresenceSession, ScanHistoryPoint, Severity, ThreatEvent
} from '@shared/types'

/** Persistence contract for the agent. Synchronous by design (embedded SQLite). */
export interface Store {
  // hosts
  getHost(mac: string): Host | null
  listHosts(): Host[]
  upsertHosts(hosts: Host[]): void
  deleteHost(mac: string): void

  // presence sessions
  openSession(mac: string, start: number): void
  closeSession(mac: string, end: number): void
  listSessions(mac: string, since: number): PresenceSession[]
  /** Online share (0–100) per MAC over [now - windowMs, now]; null when observed < 10 min. */
  uptimeShares(now: number, windowMs: number): Map<string, number | null>

  // events
  insertEvents(events: ThreatEvent[]): void
  setEventStatus(ids: string[], status: EventStatus, at: number): number
  listEvents(limit: number): ThreatEvent[]
  listEventsByStatus(statuses: EventStatus[]): ThreatEvent[]
  /** Latest event with this fingerprint (any status), or null. */
  latestByFingerprint(fingerprint: string): ThreatEvent | null
  /** Hourly event counts for the trailing window (oldest first), optionally filtered. */
  eventsPerHour(now: number, hours: number, filter?: (e: ThreatEvent) => boolean): number[]

  // findings
  listFindings(): Finding[]
  /** Insert or refresh findings; firstSeen is preserved for still-active findings. Returns keys that are newly active. */
  upsertFindings(findings: Finding[]): string[]
  resolveFindings(keys: string[], at: number): void

  // scans
  listHostScans(): HostScan[]
  putHostScans(scans: HostScan[]): void
  addScanHistory(point: ScanHistoryPoint, durationMs: number): void
  listScanHistory(limit: number): ScanHistoryPoint[]

  // samples (per-sweep online device count)
  addSample(ts: number, online: number, total: number): void
  listSamples(limit: number): number[]

  // key/value
  getKv<T>(key: string): T | null
  setKv(key: string, value: unknown): void

  prune(before: number): void
  clearData(): void
  close(): void
}

export const ZERO_COUNTS = (): Record<Severity, number> => ({ Critical: 0, High: 0, Medium: 0, Low: 0 })
