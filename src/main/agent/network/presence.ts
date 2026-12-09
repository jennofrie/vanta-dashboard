import type { Host } from '@shared/types'

export interface PresenceUpdate {
  online: boolean
  missedSweeps: number
  lastSeen: number
  latencyMs: number | null
}

/**
 * Presence with hysteresis. A host is online the moment it answers any probe; it only goes
 * offline after `offlineAfter` consecutive silent sweeps, so a single dropped probe (or an
 * ARP-cache expiry) never causes online/offline flapping. Pure.
 */
export function nextPresence(
  prev: Pick<Host, 'online' | 'missedSweeps' | 'lastSeen' | 'latencyMs'> | null,
  responded: boolean,
  rttMs: number | null,
  now: number,
  offlineAfter: number
): PresenceUpdate {
  if (responded) {
    return { online: true, missedSweeps: 0, lastSeen: now, latencyMs: rttMs ?? prev?.latencyMs ?? null }
  }
  const missed = (prev?.missedSweeps ?? 0) + 1
  return {
    online: prev ? prev.online && missed < offlineAfter : false,
    missedSweeps: missed,
    lastSeen: prev?.lastSeen ?? now,
    latencyMs: prev?.latencyMs ?? null
  }
}
