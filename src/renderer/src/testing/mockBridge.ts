import type { CanaryState, Device, EdgeState, Finding, IntelState, ThreatEvent, VantaBridge } from '@shared/types'
import { DEFAULT_SETTINGS } from '@shared/types'
import { EMPTY_CANARY, EMPTY_EDGE, EMPTY_INTEL, EMPTY_NETWORK, EMPTY_SCAN, EMPTY_STATS, EMPTY_STATUS, EMPTY_THREATS } from '../context'

export function device(mac: string, over: Partial<Device> = {}): Device {
  return {
    name: mac, type: 'Computer', ico: 'device', mac, ip: '192.168.1.10', online: true, signal: 90, role: 'Endpoint',
    deviceClass: 'computer', hostname: null, customName: null, privateMac: false, model: null, os: null, classConfidence: 0.8,
    classEvidence: [], services: [], latencyMs: 3, firstSeen: 0, lastSeen: Date.now(), trusted: true, notes: '', isGateway: false,
    isSelf: false, uptime24h: null, securityScore: null, worstSeverity: null, openFindings: 0, ...over
  }
}

export function finding(mac: string, id: string, over: Partial<Finding> = {}): Finding {
  return {
    key: `${mac}|${id}|${over.port ?? '-'}`, id, category: 'exposure', title: id, severity: 'High', score: 8, system: 'host', patch: 'Harden',
    mac, ip: '192.168.1.10', port: null, description: 'desc', remediation: 'fix it', evidence: 'ev', references: [], firstSeen: Date.now() - 3_600_000, lastSeen: Date.now(), ...over
  }
}

export function event(id: string, over: Partial<ThreatEvent> = {}): ThreatEvent {
  return {
    id, ts: Date.now() - 60_000, rule: 'NEW_DEVICE', fingerprint: `NEW_DEVICE|${id}`, sev: 'Medium', source: '192.168.1.10', title: `Event ${id}`,
    desc: 'd', region: 'LAN', hostMac: null, status: 'open', resolvedAt: null, ...over
  }
}

export interface MockData {
  devices?: Device[]
  findings?: Finding[]
  events?: ThreatEvent[]
  edge?: EdgeState
  canary?: CanaryState
  intel?: IntelState
}

/** In-memory bridge; records calls so tests can assert on actions. */
export function installMockBridge(data: MockData = {}): { calls: Array<[string, unknown[]]> } {
  const calls: Array<[string, unknown[]]> = []
  const rec = <T,>(name: string, value: T) => (...args: unknown[]) => { calls.push([name, args]); return Promise.resolve(value) }
  const sub = () => () => {}
  const events = data.events ?? []
  const open = events.filter((e) => e.status === 'open')
  const api: VantaBridge = {
    ping: rec('ping', 'pong' as const),
    app: { info: rec('app.info', { version: '1.0.0', platform: 'linux', username: 'alex', hostname: 'box', dataDir: '/tmp/vanta' }), quit: rec('app.quit', undefined) },
    network: { current: rec('network.current', { ...EMPTY_NETWORK, cidr: '192.168.1.0/24', ssid: 'Home', gatewayIp: '192.168.1.1', iface: 'en0' }), subscribe: sub },
    status: { current: rec('status.current', { ...EMPTY_STATUS, monitoring: true }), subscribe: sub },
    devices: {
      list: rec('devices.list', data.devices ?? []), subscribe: sub, rescan: rec('devices.rescan', undefined),
      update: rec('devices.update', null), forget: rec('devices.forget', undefined), history: rec('devices.history', [])
    },
    stats: { current: rec('stats.current', EMPTY_STATS), subscribe: sub },
    scan: { run: rec('scan.run', undefined), cancel: rec('scan.cancel', undefined), current: rec('scan.current', { ...EMPTY_SCAN, findings: data.findings ?? [] }), subscribe: sub },
    threats: {
      current: rec('threats.current', { ...EMPTY_THREATS, events, openCount: open.length, activeCount: open.filter((e) => e.sev === 'Critical' || e.sev === 'High').length, acknowledgedCount: events.filter((e) => e.status === 'acknowledged').length }),
      subscribe: sub, acknowledge: rec('threats.acknowledge', undefined), resolve: rec('threats.resolve', undefined), acknowledgeAll: rec('threats.acknowledgeAll', undefined)
    },
    settings: { get: rec('settings.get', DEFAULT_SETTINGS), update: rec('settings.update', DEFAULT_SETTINGS), subscribe: sub },
    report: { export: rec('report.export', { saved: false, path: null }) },
    data: { clear: rec('data.clear', undefined) },
    edge: { current: rec('edge.current', data.edge ?? EMPTY_EDGE), subscribe: sub, audit: rec('edge.audit', undefined) },
    canary: { current: rec('canary.current', data.canary ?? EMPTY_CANARY), subscribe: sub },
    intel: { current: rec('intel.current', data.intel ?? EMPTY_INTEL), subscribe: sub, updateKev: rec('intel.updateKev', undefined) },
    integrations: { test: rec('integrations.test', { ok: true, detail: 'hooks.example: HTTP 204' }) },
    onNavigate: sub
  }
  ;(window as unknown as { vanta: VantaBridge }).vanta = api
  return { calls }
}
