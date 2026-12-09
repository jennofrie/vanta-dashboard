import { describe, it, expect, beforeEach, afterEach } from 'vitest'
import type { Host } from '@shared/types'
import { SqliteStore } from '../store/sqliteStore'
import { makeFinding, makeHost, makeHostScan } from '../testing/fixtures'
import type { SweepContext } from '../network/sweep'
import { EMPTY_REGISTRY, observeNetwork, resolveNetworkId, acceptGatewayMac, type NetworkMemory } from '../network/registry'
import { evaluateSweep, evaluateScan, displayName, type SweepEvalInput } from './rules'
import { ThreatEngine, COOLDOWN_MS, notifiable, summarizeForNotification } from './engine'
import type { ScanReport } from '../scan/scanner'

const GW = '9C:4F:02:EE:11:01'
const ctx = (over: Partial<SweepContext> = {}): SweepContext => ({
  iface: { name: 'en0', ip: '192.168.1.23', mac: 'A4:00:00:00:00:01', netmask: '255.255.255.0' } as SweepContext['iface'],
  cidr: '192.168.1.0/24', targets: [], gatewayIp: '192.168.1.1', gatewayMac: GW, dnsServers: ['192.168.1.1'], dhcpServer: '192.168.1.1', ssid: 'Home', networkId: GW,
  ...over
})
const memory = (over: Partial<NetworkMemory> = {}): NetworkMemory => ({
  networkId: GW, ssid: 'Home', cidr: '192.168.1.0/24', gatewayIp: '192.168.1.1', gatewayMac: GW, dnsServers: ['192.168.1.1'], baselineAt: 1, lastSeen: 1, ...over
})
const h = (mac: string, over: Partial<Host> = {}) => makeHost(mac, { networkId: GW, ...over })
const input = (over: Partial<SweepEvalInput> = {}): SweepEvalInput => ({
  ctx: ctx(), known: memory(), lastNetworkId: GW, prevHosts: [], hosts: [], transitions: [], multiIp: new Map(), ...over
})
const rules = (o: { candidates: { rule: string }[] }) => o.candidates.map((c) => c.rule)

describe('network registry', () => {
  it('resolves stable ids by signature, then by gateway MAC', () => {
    let reg = EMPTY_REGISTRY()
    expect(resolveNetworkId(reg, 'Home|192.168.1.0/24|192.168.1.1', GW)).toBe(GW)
    reg = observeNetwork(reg, ctx(), 10)
    // gateway MAC swapped (spoof or new router) on the same signature → same network
    expect(resolveNetworkId(reg, 'Home|192.168.1.0/24|192.168.1.1', 'EE:EE:EE:EE:EE:EE')).toBe(GW)
    // re-addressed subnet, same router
    expect(resolveNetworkId(reg, 'Home|10.0.0.0/24|10.0.0.1', GW)).toBe(GW)
    expect(resolveNetworkId(reg, 'Cafe|172.16.0.0/24|172.16.0.1', null)).toBe('Cafe|172.16.0.0/24|172.16.0.1')
    // observing a different gateway MAC does NOT silently adopt it
    reg = observeNetwork(reg, ctx({ gatewayMac: 'EE:EE:EE:EE:EE:EE' }), 20)
    expect(reg.networks[GW]!.gatewayMac).toBe(GW)
    expect(reg.networks[GW]!.baselineAt).toBe(10)
    reg = acceptGatewayMac(reg, GW, 'EE:EE:EE:EE:EE:EE')
    expect(reg.networks[GW]!.gatewayMac).toBe('EE:EE:EE:EE:EE:EE')
  })
})

describe('evaluateSweep', () => {
  it('baselines an unknown network without NEW_DEVICE storms', () => {
    const out = evaluateSweep(input({ known: null, lastNetworkId: null, hosts: [h('AA:00:00:00:00:01'), h('AA:00:00:00:00:02')] }))
    expect(rules(out)).toEqual(['BASELINE'])
    expect(out.candidates[0]!.informational).toBe(true)
    expect(out.candidates[0]!.desc).toMatch(/2 devices/)
  })

  it('flags new devices on a known network, but not self or other-network hosts', () => {
    const out = evaluateSweep(input({
      prevHosts: [h('AA:00:00:00:00:01')],
      hosts: [h('AA:00:00:00:00:01'), h('AA:00:00:00:00:02', { vendor: 'Espressif' }), h('AA:00:00:00:00:03', { isSelf: true }), h('AA:00:00:00:00:04', { networkId: 'OTHER' })]
    }))
    expect(out.candidates.map((c) => c.fingerprint)).toEqual(['NEW_DEVICE|AA:00:00:00:00:02'])
    expect(out.candidates[0]!.desc).toMatch(/Espressif/)
  })

  it('announces a switch to a known network', () => {
    expect(rules(evaluateSweep(input({ lastNetworkId: 'OFFICE' })))).toEqual(['NETWORK_CHANGE'])
  })

  it('detects gateway IP / MAC changes, proxy-ARP and DNS hijack', () => {
    const out = evaluateSweep(input({
      ctx: ctx({ gatewayIp: '192.168.1.254', gatewayMac: 'EE:EE:EE:EE:EE:EE', dnsServers: ['203.0.113.53'] }),
      multiIp: new Map([['EE:EE:EE:EE:EE:EE', ['192.168.1.254', '192.168.1.77']]])
    }))
    expect(rules(out)).toEqual(['GATEWAY_CHANGE', 'GATEWAY_MAC_CHANGE', 'GATEWAY_MAC_CHANGE', 'DNS_CHANGE'])
    expect(out.candidates.find((c) => c.rule === 'DNS_CHANGE')!.sev).toBe('High')
    expect(out.candidates[1]!.sev).toBe('Critical')
    const lan = evaluateSweep(input({ ctx: ctx({ dnsServers: ['192.168.1.2'] }) }))
    expect(lan.candidates[0]!.sev).toBe('Medium')
  })

  it('offline only for stationary devices; back online resolves', () => {
    const cam = h('AA:00:00:00:00:05', { deviceClass: 'camera', online: false })
    const phone = h('AA:00:00:00:00:06', { deviceClass: 'phone', online: false })
    const nas = h('AA:00:00:00:00:07', { deviceClass: 'nas', online: true })
    const out = evaluateSweep(input({
      prevHosts: [cam, phone, nas], hosts: [cam, phone, nas],
      transitions: [{ mac: cam.mac, online: false }, { mac: phone.mac, online: false }, { mac: nas.mac, online: true }]
    }))
    expect(out.candidates.map((c) => `${c.rule}:${c.sev}`)).toEqual(['DEVICE_OFFLINE:Medium'])
    expect(out.resolve).toEqual([`DEVICE_OFFLINE|${nas.mac}`])
  })

  it('reports IP changes for infrastructure only', () => {
    const out = evaluateSweep(input({
      prevHosts: [h('AA:00:00:00:00:08', { deviceClass: 'printer', ip: '192.168.1.50' }), h('AA:00:00:00:00:09', { deviceClass: 'phone', ip: '192.168.1.60' })],
      hosts: [h('AA:00:00:00:00:08', { deviceClass: 'printer', ip: '192.168.1.51' }), h('AA:00:00:00:00:09', { deviceClass: 'phone', ip: '192.168.1.61' })]
    }))
    expect(out.candidates.map((c) => c.fingerprint)).toEqual(['IP_CHANGED|AA:00:00:00:00:08|192.168.1.51'])
  })

  it('display name priority', () => {
    expect(displayName(h('AA:00:00:00:00:01', { customName: 'Mine', hostname: 'x' }))).toBe('Mine')
    expect(displayName(h('AA:00:00:00:00:01', { vendor: 'Sonos', ip: '192.168.1.44' }))).toBe('Sonos ·44')
  })
})

describe('evaluateScan', () => {
  const report = (over: Partial<ScanReport>): ScanReport => ({
    cancelled: false, scanned: [], newFindings: [], newPorts: [], firstScanMacs: new Set(), resolvedKeys: [], ...over
  })
  it('summarises first scans, alerts individually afterwards, resolves fixed findings', () => {
    const a = makeFinding('AA:00:00:00:00:01', 'EXPOSURE-23', { port: 23, severity: 'High' })
    const b = makeFinding('AA:00:00:00:00:01', 'CVE-2024-6387', { port: 22, severity: 'High', category: 'cve' })
    const c = makeFinding('AA:00:00:00:00:02', 'VANTA-REDIS-NOAUTH', { port: 6379, severity: 'Critical', category: 'misconfig' })
    const out = evaluateScan(report({
      scanned: [
        { scan: makeHostScan('AA:00:00:00:00:01'), findings: [a, b] },
        { scan: makeHostScan('AA:00:00:00:00:02'), findings: [c] },
        { scan: makeHostScan('AA:00:00:00:00:03'), findings: [] }
      ],
      newFindings: [a, b, c],
      firstScanMacs: new Set(['AA:00:00:00:00:01']),
      newPorts: [{ mac: 'AA:00:00:00:00:02', ip: '192.168.1.10', port: 6379, service: 'redis' }],
      resolvedKeys: ['K1']
    }), [h('AA:00:00:00:00:02', { deviceClass: 'server' })])
    expect(out.candidates.map((x) => `${x.rule}:${x.sev}`)).toEqual(['NEW_OPEN_PORT:Medium', 'NEW_FINDING:Critical', 'HOST_FINDINGS:High'])
    expect(out.candidates[2]!.title).toMatch(/^2 issues/)
    expect(out.resolve).toEqual(['NEW_FINDING|K1', 'HOST_FINDINGS|AA:00:00:00:00:03'])
    expect(out.candidates[1]!.region).toBe('Servers')
  })
})

describe('ThreatEngine', () => {
  let store: SqliteStore
  let t: number
  let n: number
  let engine: ThreatEngine
  beforeEach(() => {
    store = new SqliteStore(':memory:')
    t = 1_000_000
    n = 0
    engine = new ThreatEngine(store, () => t, () => `e${++n}`)
  })
  afterEach(() => store.close())
  const cand = (fp: string, over = {}) => ({ rule: 'NEW_DEVICE' as const, fingerprint: fp, sev: 'High' as const, source: 's', title: 't', desc: 'd', region: 'LAN', hostMac: 'M', ...over })

  it('dedupes live fingerprints and honours the cooldown after resolution', () => {
    expect(engine.ingest([cand('A'), cand('A'), cand('B')])).toHaveLength(2)
    expect(engine.ingest([cand('A')])).toHaveLength(0) // still open
    engine.acknowledge(['e1'])
    expect(engine.ingest([cand('A')])).toHaveLength(0) // acknowledged is still live
    engine.resolveFingerprints(['A'])
    t += COOLDOWN_MS - 1
    expect(engine.ingest([cand('A')])).toHaveLength(0)
    t += 2
    expect(engine.ingest([cand('A')])).toHaveLength(1)
  })

  it('records informational events as resolved and computes counts', () => {
    engine.ingest([cand('I', { informational: true, sev: 'Low' }), cand('H'), cand('M', { sev: 'Medium' })])
    let s = engine.state()
    expect(s.events).toHaveLength(3)
    expect(s).toMatchObject({ activeCount: 1, openCount: 2, acknowledgedCount: 0 })
    engine.acknowledgeAll()
    s = engine.state()
    expect(s).toMatchObject({ activeCount: 0, openCount: 0, acknowledgedCount: 2 })
    expect(engine.resolveForHost('M')).toBe(2)
    expect(engine.state().acknowledgedCount).toBe(0)
  })

  it('apply resolves before inserting', () => {
    engine.ingest([cand('DEVICE_OFFLINE|X')])
    engine.apply({ candidates: [], resolve: ['DEVICE_OFFLINE|X'] })
    expect(engine.state().openCount).toBe(0)
  })

  it('notification filtering and batching', () => {
    const evs = engine.ingest([cand('a', { sev: 'Critical', title: 'Gateway changed' }), cand('b', { sev: 'Medium' }), cand('c', { sev: 'High' })])
    expect(notifiable(evs, true, 'High')).toHaveLength(2)
    expect(notifiable(evs, false, 'Low')).toHaveLength(0)
    const msg = summarizeForNotification(notifiable(evs, true, 'High'))!
    expect(msg.title).toBe('VANTA · Critical: Gateway changed')
    expect(msg.body).toMatch(/\+1 more alert$/)
    expect(summarizeForNotification([])).toBeNull()
  })
})

describe('evaluateSweep: DHCP and ARP integrity (1.1)', () => {
  it('flags a different DHCP server on a known network and remembers servers per network', () => {
    const out = evaluateSweep(input({ known: memory({ dhcpServer: '192.168.1.1' }), ctx: ctx({ dhcpServer: '192.168.1.66' }), hosts: [h('AA:00:00:00:00:66', { ip: '192.168.1.66' })] }))
    const c = out.candidates.find((x) => x.rule === 'DHCP_SERVER_CHANGE')!
    expect(c.sev).toBe('High')
    expect(c.hostMac).toBe('AA:00:00:00:00:66')
    expect(rules(evaluateSweep(input({ known: memory({ dhcpServer: '192.168.1.1' }) })))).not.toContain('DHCP_SERVER_CHANGE')
    expect(rules(evaluateSweep(input({ known: memory(), ctx: ctx({ dhcpServer: '192.168.1.66' }) })))).not.toContain('DHCP_SERVER_CHANGE')
    expect(observeNetwork(EMPTY_REGISTRY(), ctx({ dhcpServer: '192.168.1.1' }), 1).networks[GW]!.dhcpServer).toBe('192.168.1.1')
  })

  it('flags a device answering for another known device, but not routers, and resolves live conflicts', () => {
    const nas = h('AA:00:00:00:00:10', { ip: '192.168.1.10', customName: 'NAS' })
    const evil = h('AA:00:00:00:00:66', { ip: '192.168.1.66' })
    const mesh = h('AA:00:00:00:00:77', { ip: '192.168.1.77', deviceClass: 'router' })
    const out = evaluateSweep(input({
      prevHosts: [nas, evil, mesh], hosts: [nas, evil, mesh],
      multiIp: new Map([[evil.mac, ['192.168.1.66', '192.168.1.10']], [mesh.mac, ['192.168.1.77', '192.168.1.10']]]),
      liveArpConflicts: [evil.mac, 'AA:00:00:00:00:99']
    }))
    const arp = out.candidates.filter((c) => c.rule === 'ARP_CONFLICT')
    expect(arp).toHaveLength(1)
    expect(arp[0]!.desc).toContain('192.168.1.10 (NAS)')
    expect(out.resolve).toContain(`ARP_CONFLICT|${GW}|AA:00:00:00:00:99`)
    expect(out.resolve).not.toContain(`ARP_CONFLICT|${GW}|${evil.mac}`)
  })
})
