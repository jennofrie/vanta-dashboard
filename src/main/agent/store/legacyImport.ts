import { existsSync, readFileSync, renameSync, statSync } from 'node:fs'
import type { DeviceClass, Host, Severity, ThreatEvent, ThreatRule } from '@shared/types'
import { DEVICE_CLASSES, SEVERITIES } from '@shared/types'
import { isPrivateMac, normalizeMac } from '../util/ip'
import type { Store } from './store'

interface LegacyHost {
  ip?: string
  mac?: string
  hostname?: string | null
  vendor?: string | null
  online?: boolean
  deviceClass?: string
  services?: string[]
  firstSeen?: number
  lastSeen?: number
}

interface LegacyEvent {
  sev?: string
  source?: string
  title?: string
  desc?: string
  region?: string
}

interface LegacyState {
  hosts?: Record<string, LegacyHost>
  events?: LegacyEvent[]
  gatewayIp?: string | null
}

function ruleFromTitle(title: string): ThreatRule {
  const t = title.toLowerCase()
  if (t.includes('new device')) return 'NEW_DEVICE'
  if (t.includes('offline')) return 'DEVICE_OFFLINE'
  if (t.includes('gateway')) return 'GATEWAY_CHANGE'
  if (t.includes('port')) return 'NEW_OPEN_PORT'
  return 'NEW_FINDING'
}

/** Convert the pre-1.0 JSON state into v1 records. Pure. */
export function convertLegacyState(state: LegacyState, mtime: number): { hosts: Host[]; events: ThreatEvent[] } {
  const hosts: Host[] = []
  for (const raw of Object.values(state.hosts ?? {})) {
    const mac = raw.mac ? normalizeMac(raw.mac) : null
    if (!mac || !raw.ip) continue
    const cls = (DEVICE_CLASSES as readonly string[]).includes(raw.deviceClass ?? '')
      ? (raw.deviceClass as DeviceClass)
      : raw.deviceClass === 'laptop' ? 'computer' : 'unknown'
    hosts.push({
      mac,
      ip: raw.ip,
      hostname: raw.hostname ?? null,
      hostnameSource: raw.hostname ? 'mdns' : null,
      customName: null,
      vendor: raw.vendor ?? null,
      privateMac: isPrivateMac(mac),
      deviceClass: cls,
      classConfidence: cls === 'unknown' ? 0 : 0.5,
      classEvidence: ['imported from previous version'],
      model: null,
      os: null,
      services: Array.isArray(raw.services) ? raw.services.filter((s) => typeof s === 'string') : [],
      online: false,
      latencyMs: null,
      missedSweeps: 0,
      firstSeen: raw.firstSeen ?? mtime,
      lastSeen: raw.lastSeen ?? mtime,
      trusted: true, // devices the user already had are considered known
      notes: '',
      isGateway: !!state.gatewayIp && raw.ip === state.gatewayIp,
      isSelf: false,
      networkId: null
    })
  }
  const events: ThreatEvent[] = (state.events ?? []).map((e, i) => {
    const rule = ruleFromTitle(e.title ?? '')
    const sev: Severity = (SEVERITIES as readonly string[]).includes(e.sev ?? '') ? (e.sev as Severity) : 'Low'
    return {
      id: `legacy-${i}`,
      ts: mtime - (state.events!.length - i), // keep original order
      rule,
      fingerprint: `LEGACY|${i}`,
      sev,
      source: e.source ?? '—',
      title: e.title ?? 'Imported event',
      desc: e.desc ?? '',
      region: e.region ?? 'LAN',
      hostMac: null,
      status: 'acknowledged',
      resolvedAt: null
    }
  })
  return { hosts, events }
}

/** Import `vanta-state.json` once, then rename it so it is never imported twice. */
export function importLegacyJson(path: string, store: Store): boolean {
  if (!existsSync(path)) return false
  try {
    const state = JSON.parse(readFileSync(path, 'utf8')) as LegacyState
    const { hosts, events } = convertLegacyState(state, statSync(path).mtimeMs)
    store.upsertHosts(hosts)
    store.insertEvents(events)
    if (state.gatewayIp) store.setKv('gatewayIp', state.gatewayIp)
    if (hosts.length > 0) store.setKv('baselineDone', true)
  } catch {
    // corrupt legacy file: nothing to import
  }
  try {
    renameSync(path, `${path}.migrated`)
  } catch {
    // read-only location; harmless
  }
  return true
}
