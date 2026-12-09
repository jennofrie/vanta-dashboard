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

/** http(s) URL up to 500 characters, or '' to disable. Anything else keeps the previous value. */
export function urlSetting(v: unknown, fallback: string): string {
  if (typeof v !== 'string') return fallback
  const t = v.trim()
  if (t === '') return ''
  if (t.length > 500) return fallback
  try {
    const u = new URL(t)
    return (u.protocol === 'https:' || u.protocol === 'http:') && u.hostname !== '' && !u.username && !u.password ? u.toString() : fallback
  } catch {
    return fallback
  }
}

/** Canary ports: unprivileged (1024–65535), unique, at most 16. */
export function portList(v: unknown, fallback: number[]): number[] {
  if (!Array.isArray(v)) return fallback
  const ports = [...new Set(v.filter((x): x is number => Number.isInteger(x) && x >= 1024 && x <= 65535))].slice(0, 16)
  return ports.length > 0 ? ports.sort((a, b) => a - b) : fallback
}

/** MACs are stored upper-case (see util/ip normalizeMac). */
const MAC_RE = /^[0-9A-F]{2}(:[0-9A-F]{2}){5}$/

function macList(v: unknown, fallback: string[]): string[] {
  if (!Array.isArray(v)) return fallback
  return [...new Set(v.filter((x): x is string => typeof x === 'string').map((x) => x.trim().toUpperCase().replace(/-/g, ':')).filter((x) => MAC_RE.test(x)))].slice(0, 64)
}

/**
 * Merge an untrusted patch (from IPC or a stored blob) onto a base, clamping every value
 * to its legal range. Unknown keys are dropped. Never throws.
 */
export function mergeSettings(base: Settings, patch: unknown): Settings {
  const p: DeepPartial<Settings> & Record<string, unknown> = isObj(patch) ? patch : {}
  const disc = isObj(p.discovery) ? p.discovery : {}
  const notif = isObj(p.notifications) ? p.notifications : {}
  const edge = isObj(p.edge) ? p.edge : {}
  const canary = isObj(p.canary) ? p.canary : {}
  const integ = isObj(p.integrations) ? p.integrations : {}
  const bg = isObj(p.background) ? p.background : {}
  const secret = typeof integ.webhookSecret === 'string' && integ.webhookSecret.length <= 200 ? integ.webhookSecret : base.integrations.webhookSecret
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
    retentionDays: clampInt(p.retentionDays, 7, 3650, base.retentionDays),
    edge: {
      enabled: bool(edge.enabled, base.edge.enabled),
      intervalMin: clampInt(edge.intervalMin, 5, 1440, base.edge.intervalMin)
    },
    canary: {
      enabled: bool(canary.enabled, base.canary.enabled),
      ports: portList(canary.ports, base.canary.ports),
      ignoreMacs: macList(canary.ignoreMacs, base.canary.ignoreMacs)
    },
    integrations: {
      webhookUrl: urlSetting(integ.webhookUrl, base.integrations.webhookUrl),
      webhookSecret: secret,
      ntfyUrl: urlSetting(integ.ntfyUrl, base.integrations.ntfyUrl),
      minSeverity: oneOf<Severity>(integ.minSeverity, SEVERITIES, base.integrations.minSeverity)
    },
    background: {
      runInBackground: bool(bg.runInBackground, base.background.runInBackground),
      launchAtLogin: bool(bg.launchAtLogin, base.background.launchAtLogin)
    }
  }
}

export function sanitizeSettings(raw: unknown): Settings {
  return mergeSettings(DEFAULT_SETTINGS, raw)
}
