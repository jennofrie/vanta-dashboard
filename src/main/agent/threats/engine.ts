import { randomUUID } from 'node:crypto'
import type { Severity, ThreatEvent, ThreatsState } from '@shared/types'
import { SEVERITY_RANK } from '@shared/types'
import type { Store } from '../store/store'
import type { EventCandidate, RuleOutput } from './rules'

export const COOLDOWN_MS = 30 * 60_000
const FEED_LIMIT = 250

/**
 * Event lifecycle: open → acknowledged → resolved.
 * - A fingerprint never has two live (open/acknowledged) events.
 * - After resolution the same fingerprint may fire again only once the cooldown has passed.
 */
export class ThreatEngine {
  constructor(
    private readonly store: Store,
    private readonly now: () => number = Date.now,
    private readonly newId: () => string = randomUUID
  ) {}

  /** Apply a rule output: resolve first, then insert deduplicated candidates. Returns the inserted events. */
  apply(out: RuleOutput): ThreatEvent[] {
    if (out.resolve.length) this.resolveFingerprints(out.resolve)
    return this.ingest(out.candidates)
  }

  ingest(candidates: EventCandidate[]): ThreatEvent[] {
    const now = this.now()
    const inserted: ThreatEvent[] = []
    const seen = new Set<string>()
    for (const c of candidates) {
      if (seen.has(c.fingerprint)) continue
      seen.add(c.fingerprint)
      const latest = this.store.latestByFingerprint(c.fingerprint)
      if (latest) {
        if (latest.status !== 'resolved') continue
        if (now - (latest.resolvedAt ?? latest.ts) < COOLDOWN_MS) continue
      }
      inserted.push({
        id: this.newId(),
        ts: now,
        rule: c.rule,
        fingerprint: c.fingerprint,
        sev: c.sev,
        source: c.source,
        title: c.title,
        desc: c.desc,
        region: c.region,
        hostMac: c.hostMac,
        status: c.informational ? 'resolved' : 'open',
        resolvedAt: c.informational ? now : null
      })
    }
    if (inserted.length) this.store.insertEvents(inserted)
    return inserted
  }

  resolveFingerprints(fps: string[]): number {
    const ids: string[] = []
    for (const fp of new Set(fps)) {
      const e = this.store.latestByFingerprint(fp)
      if (e && e.status !== 'resolved') ids.push(e.id)
    }
    return ids.length ? this.store.setEventStatus(ids, 'resolved', this.now()) : 0
  }

  /** Resolve every live event about a host (used when the user forgets a device). */
  resolveForHost(mac: string): number {
    const ids = this.store.listEventsByStatus(['open', 'acknowledged']).filter((e) => e.hostMac === mac).map((e) => e.id)
    return ids.length ? this.store.setEventStatus(ids, 'resolved', this.now()) : 0
  }

  acknowledge(ids: string[]): ThreatEvent[] {
    const live = this.store.listEventsByStatus(['open']).filter((e) => ids.includes(e.id))
    if (live.length) this.store.setEventStatus(live.map((e) => e.id), 'acknowledged', this.now())
    return live
  }

  acknowledgeAll(): ThreatEvent[] {
    const live = this.store.listEventsByStatus(['open'])
    if (live.length) this.store.setEventStatus(live.map((e) => e.id), 'acknowledged', this.now())
    return live
  }

  resolve(ids: string[]): number {
    return ids.length ? this.store.setEventStatus(ids, 'resolved', this.now()) : 0
  }

  state(): ThreatsState {
    const events = this.store.listEvents(FEED_LIMIT)
    const live = this.store.listEventsByStatus(['open', 'acknowledged'])
    const open = live.filter((e) => e.status === 'open')
    return {
      events,
      activeCount: open.filter((e) => e.sev === 'Critical' || e.sev === 'High').length,
      openCount: open.length,
      acknowledgedCount: live.length - open.length,
      lastUpdated: events[0]?.ts ?? null
    }
  }
}

/** Events worth a desktop notification, given the user's threshold. */
export function notifiable(events: ThreatEvent[], enabled: boolean, minSeverity: Severity): ThreatEvent[] {
  if (!enabled) return []
  return events.filter((e) => e.status === 'open' && SEVERITY_RANK[e.sev] >= SEVERITY_RANK[minSeverity])
}

/** One notification for a batch: the worst event, plus a count of the rest. */
export function summarizeForNotification(events: ThreatEvent[]): { title: string; body: string } | null {
  if (events.length === 0) return null
  const sorted = [...events].sort((a, b) => SEVERITY_RANK[b.sev] - SEVERITY_RANK[a.sev] || b.ts - a.ts)
  const top = sorted[0]!
  const more = events.length - 1
  return {
    title: `VANTA · ${top.sev}: ${top.title}`,
    body: `${top.source} — ${top.desc}`.slice(0, 200) + (more > 0 ? `\n+${more} more alert${more === 1 ? '' : 's'}` : '')
  }
}
