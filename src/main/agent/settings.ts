import { DEFAULT_SETTINGS, SCAN_PROFILES, SEVERITIES } from '@shared/types'
import type { DeepPartial, ScanProfile, Settings, Severity } from '@shared/types'

function clampInt(v: unknown, min: number, max: number, fallback: number): number {
  const n = typeof v === 'number' ? v : Number.NaN
  if (!Number.isFinite(n)) return fallback
  return Math.min(max, Math.max(min, Math.round(n)))
}

function bool(v: unknown, fallback: boolean): boolean {
  return typeof v === 'boolean' ? v : fallback
}

function oneOf<T extends string>(v: unknown, allowed: readonly T[], fallback: T): T {
  return typeof v === 'string' && (allowed as readonly string[]).includes(v) ? (v as T) : fallback
}

function isObj(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v)
}

/**
 * Merge an untrusted patch (from IPC or a stored blob) onto a base, clamping every value
 * to its legal range. Unknown keys are dropped. Never throws.
 */
export function mergeSettings(base: Settings, patch: unknown): Settings {
  const p: DeepPartial<Settings> & Record<string, unknown> = isObj(patch) ? patch : {}
  const disc = isObj(p.discovery) ? p.discovery : {}
  const notif = isObj(p.notifications) ? p.notifications : {}
  const autoScan = clampInt(p.autoScanIntervalMin, 0, 1440, base.autoScanIntervalMin)
  return {
    sweepIntervalSec: clampInt(p.sweepIntervalSec, 20, 3600, base.sweepIntervalSec),
    offlineAfterMissedSweeps: clampInt(p.offlineAfterMissedSweeps, 1, 10, base.offlineAfterMissedSweeps),
    // 0 = off; otherwise at least every 15 minutes
    autoScanIntervalMin: autoScan > 0 && autoScan < 15 ? 15 : autoScan,
    scanNewDevices: bool(p.scanNewDevices, base.scanNewDevices),
    scanProfile: oneOf<ScanProfile>(p.scanProfile, SCAN_PROFILES, base.scanProfile),
    useNmap: bool(p.useNmap, base.useNmap),
    serviceProbes: bool(p.serviceProbes, base.serviceProbes),
    tlsChecks: bool(p.tlsChecks, base.tlsChecks),
    discovery: {
      netbios: bool(disc.netbios, base.discovery.netbios),
      mdns: bool(disc.mdns, base.discovery.mdns),
      ssdp: bool(disc.ssdp, base.discovery.ssdp),
      reverseDns: bool(disc.reverseDns, base.discovery.reverseDns)
    },
    notifications: {
      enabled: bool(notif.enabled, base.notifications.enabled),
      minSeverity: oneOf<Severity>(notif.minSeverity, SEVERITIES, base.notifications.minSeverity)
    },
    retentionDays: clampInt(p.retentionDays, 7, 3650, base.retentionDays)
  }
}

export function sanitizeSettings(raw: unknown): Settings {
  return mergeSettings(DEFAULT_SETTINGS, raw)
}
