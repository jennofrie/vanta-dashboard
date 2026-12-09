import { describe, it, expect } from 'vitest'
import type os from 'node:os'
import { SqliteStore } from './store/sqliteStore'
import { Agent, gatewayMacEventNetwork, type AgentDeps } from './agent'
import type { Neighbor } from './network/neighbors'
import type { SweepDeps } from './network/sweep'
import type { ScannerDeps } from './scan/scanner'
import { nullLogger } from '../logger'
import { makePort } from './testing/fixtures'

/** Regression tests for races between sweeps, scans, clearData/forget and network changes. */

const SELF = 'A4:B1:C2:00:00:01'
const GW = '9C:4F:02:EE:11:01'
const NAS = 'AA:00:00:00:00:40'
const nb = (ip: string, mac: string): Neighbor => ({ ip, mac, iface: 'en0', state: 'reachable' }) as Neighbor
const tick = () => new Promise((r) => setTimeout(r, 10))

interface World {
  iface: { address: string; netmask: string }
  neighbors: Neighbor[]
  gate?: Promise<void>
  scanGate?: Promise<void>
  scanned: string[]
}

function harness(w: World) {
  let t = Date.UTC(2026, 11, 9, 12)
  const store = new SqliteStore(':memory:')
  const sweep: SweepDeps = {
    now: () => t, hostname: () => 'laptop',
    getInterfaces: () => ({ en0: [{ address: w.iface.address, netmask: w.iface.netmask, family: 'IPv4', mac: SELF.toLowerCase(), internal: false, cidr: null }] }) as NodeJS.Dict<os.NetworkInterfaceInfo[]>,
    getGatewayIp: async () => w.neighbors[0]?.ip ?? null,
    getDnsServers: async () => [], getSsid: async () => null,
    primeSweep: async () => new Map(), mdnsScan: async () => new Map(), ssdpDiscover: async () => new Map(),
    readNeighbors: async () => { if (w.gate) await w.gate; return w.neighbors },
    tcpPing: async () => ({ alive: true, rttMs: 1 }), icmpPing: async () => ({ alive: false, rttMs: null }),
    reverseDns: async () => new Map(), fetchDescription: async () => null, lookupVendor: () => null
  }
  const scanner: ScannerDeps = {
    now: () => t,
    scanPorts: async (ip) => { w.scanned.push(ip); if (w.scanGate && ip !== '192.168.1.40') await w.scanGate; return [23] },
    probe: async (_ip, port) => ({ port: makePort(port), flags: {} }),
    inspectTls: async () => null, detectNmap: async () => ({ available: false, version: null }), runNmap: async () => null
  }
  const deps: AgentDeps = { store, sweep, scanner, now: () => t, log: nullLogger, netStats: async () => ({ rxMbps: 0, txMbps: 0 }), host: { broadcast() {}, notify() {} } }
  return { agent: new Agent(deps), store, advance: (ms: number) => { t += ms } }
}

const home = (): World => ({
  iface: { address: '192.168.1.23', netmask: '255.255.255.0' },
  neighbors: [nb('192.168.1.1', GW), nb('192.168.1.40', NAS)],
  scanned: []
})

describe('agent races', () => {
  it('never scans the previous network after the machine moves', async () => {
    const w = home()
    const h = harness(w)
    await h.agent.sweep()
    // Same private range, different network (café): only the gateway MAC tells them apart.
    w.neighbors = [nb('192.168.1.1', '9C:00:00:00:00:99'), nb('192.168.1.40', NAS)]
    await h.agent.scan({})
    expect(w.scanned).toEqual([])
    // Different range entirely.
    w.iface = { address: '10.0.0.5', netmask: '255.255.255.0' }
    w.neighbors = [nb('10.0.0.1', 'BB:00:00:00:00:01')]
    await h.agent.scan({})
    expect(w.scanned).toEqual([])
    expect(h.agent.agentStatus().lastError).toMatch(/Network changed/)
  })

  it('stops a running scan when the interface goes away mid-scan', async () => {
    const w = home()
    w.neighbors.push(nb('192.168.1.41', 'AA:00:00:00:00:41'), nb('192.168.1.42', 'AA:00:00:00:00:42'), nb('192.168.1.43', 'AA:00:00:00:00:43'), nb('192.168.1.44', 'AA:00:00:00:00:44'))
    const h = harness(w)
    await h.agent.sweep()
    let release!: () => void
    w.scanGate = new Promise<void>((r) => (release = r))
    const p = h.agent.scan({})
    await tick()
    const before = w.scanned.length
    w.iface = { address: '10.0.0.5', netmask: '255.255.255.0' }
    release()
    await p
    // the 4 hosts already in flight may finish; nothing queued after the change is touched
    expect(w.scanned.length).toBe(before)
    expect(w.scanned.every((ip) => ip.startsWith('192.168.1.'))).toBe(true)
  })

  it('clearData during a sweep does not resurrect hosts or their metadata', async () => {
    const w = home()
    const h = harness(w)
    await h.agent.sweep()
    h.agent.updateDevice(NAS, { customName: 'Secret', notes: 'private' })
    let release!: () => void
    w.gate = new Promise<void>((r) => (release = r))
    const p = h.agent.sweep()
    await tick()
    h.agent.clearData()
    release()
    await p
    expect(h.store.listHosts().find((x) => x.mac === NAS)?.customName ?? null).toBeNull()
    expect(h.store.listHosts().some((x) => x.notes === 'private')).toBe(false)
  })

  it('forget during a sweep keeps the device forgotten', async () => {
    const w = home()
    const h = harness(w)
    await h.agent.sweep()
    h.agent.updateDevice(NAS, { notes: 'old notes' })
    let release!: () => void
    w.gate = new Promise<void>((r) => (release = r))
    const p = h.agent.sweep()
    await tick()
    h.agent.forgetDevice(NAS)
    release()
    await p
    expect(h.store.getHost(NAS)).toBeNull()
  })

  it('clearData during a scan leaves no orphan findings or alerts', async () => {
    const w = home()
    const h = harness(w)
    await h.agent.sweep()
    let release!: () => void
    w.scanGate = new Promise<void>((r) => (release = r))
    const p = h.agent.scan({})
    await tick()
    h.agent.clearData()
    release()
    await p
    expect(h.store.listFindings()).toEqual([])
    expect(h.store.listEvents(50).filter((e) => e.status !== 'resolved')).toEqual([])
  })

  it('forget during a scan does not bring the device findings back', async () => {
    const w = home()
    const h = harness(w)
    await h.agent.sweep()
    let release!: () => void
    w.scanGate = new Promise<void>((r) => (release = r))
    const p = h.agent.scan({})
    await tick()
    h.agent.forgetDevice(NAS) // NAS (.40) already finished: its findings must not be persisted
    release()
    await p
    expect(h.store.listFindings().filter((f) => f.mac === NAS)).toEqual([])
    expect(h.store.listHostScans().some((s) => s.mac === NAS)).toBe(false)
    expect(h.store.listFindings().length).toBeGreaterThan(0) // other hosts still saved
  })

  it('acknowledging a gateway MAC change accepts the new MAC even when the networkId contains "|"', async () => {
    const w = home()
    w.neighbors = [nb('192.168.1.1', '01:00:5E:00:00:01'), nb('192.168.1.40', NAS)] // gateway MAC unusable on first sight
    const h = harness(w)
    const reg = () => h.store.getKv('network.registry') as { current: string; networks: Record<string, { gatewayMac: string | null }> }
    await h.agent.sweep(); h.advance(60_000)
    expect(reg().current).toContain('|')
    w.neighbors = [nb('192.168.1.1', GW), nb('192.168.1.40', NAS)]
    await h.agent.sweep(); h.advance(60_000)
    w.neighbors = [nb('192.168.1.1', '9C:4F:02:EE:11:99'), nb('192.168.1.40', NAS)]
    await h.agent.sweep(); h.advance(60_000)
    const ev = h.agent.threats().events.find((e) => e.rule === 'GATEWAY_MAC_CHANGE')
    expect(ev).toBeDefined()
    h.agent.acknowledge([ev!.id])
    expect(reg().networks[reg().current]!.gatewayMac).toBe('9C:4F:02:EE:11:99')
  })

  it('gatewayMacEventNetwork keeps every part of the network id', () => {
    expect(gatewayMacEventNetwork('GATEWAY_MAC_CHANGE|9C:4F:02:EE:11:01|AA:BB:CC:DD:EE:FF')).toBe('9C:4F:02:EE:11:01')
    expect(gatewayMacEventNetwork('GATEWAY_MAC_CHANGE|Home|192.168.1.0/24|192.168.1.1|AA:BB:CC:DD:EE:FF')).toBe('Home|192.168.1.0/24|192.168.1.1')
  })
})
