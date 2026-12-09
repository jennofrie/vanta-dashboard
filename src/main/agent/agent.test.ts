import { describe, it, expect, beforeEach, afterEach } from 'vitest'
import type os from 'node:os'
import { SqliteStore } from './store/sqliteStore'
import { Agent, type AgentDeps, type Channel } from './agent'
import type { SweepDeps } from './network/sweep'
import type { ScannerDeps } from './scan/scanner'
import type { Neighbor } from './network/neighbors'
import { nullLogger } from '../logger'
import { makePort } from './testing/fixtures'

const SELF = 'A4:B1:C2:00:00:01'
const GW = '9C:4F:02:EE:11:01'

interface World {
  neighbors: Neighbor[]
  alive: Set<string>
  open: Record<string, number[]>
  gatewayIp: string
  dns: string[]
}

interface Extras {
  edge?: AgentDeps['edge']
  canary?: AgentDeps['canary']
  fetchJson?: AgentDeps['fetchJson']
  post?: AgentDeps['post']
}

function harness(world: World, extras: Extras = {}) {
  let t = Date.UTC(2026, 11, 9, 12)
  const pushes: Array<[Channel, unknown]> = []
  const notes: string[] = []
  const store = new SqliteStore(':memory:')
  const sweep: SweepDeps = {
    now: () => t,
    hostname: () => 'laptop',
    getInterfaces: () => ({ en0: [{ address: '192.168.1.23', netmask: '255.255.255.0', family: 'IPv4', mac: SELF.toLowerCase(), internal: false, cidr: null }] }) as NodeJS.Dict<os.NetworkInterfaceInfo[]>,
    getGatewayIp: async () => world.gatewayIp,
    getDnsServers: async () => world.dns,
    getSsid: async () => 'Home',
    primeSweep: async () => new Map(),
    mdnsScan: async () => new Map(),
    ssdpDiscover: async () => new Map(),
    readNeighbors: async () => world.neighbors,
    tcpPing: async (ip) => (world.alive.has(ip) ? { alive: true, rttMs: 2 } : { alive: false, rttMs: null }),
    icmpPing: async () => ({ alive: false, rttMs: null }),
    reverseDns: async () => new Map(),
    fetchDescription: async () => null,
    lookupVendor: () => null
  }
  const scanner: ScannerDeps = {
    now: () => t,
    scanPorts: async (ip) => world.open[ip] ?? [],
    probe: async (_ip, port) => ({ port: makePort(port), flags: {} }),
    inspectTls: async () => null,
    detectNmap: async () => ({ available: false, version: null }),
    runNmap: async () => null
  }
  const deps: AgentDeps = {
    store, sweep, scanner, now: () => t, log: nullLogger,
    netStats: async () => ({ rxMbps: 1, txMbps: 2 }),
    host: { broadcast: (c, p) => pushes.push([c, p]), notify: (title) => notes.push(title) },
    ...extras
  }
  const agent = new Agent(deps)
  return { agent, store, pushes, notes, advance: (ms: number) => { t += ms } }
}

const nb = (ip: string, mac: string): Neighbor => ({ ip, mac, iface: 'en0', state: 'reachable' })

describe('Agent (end-to-end with fakes)', () => {
  let world: World
  let h: ReturnType<typeof harness>
  beforeEach(() => {
    world = {
      neighbors: [nb('192.168.1.1', GW), nb('192.168.1.40', 'AA:00:00:00:00:40')],
      alive: new Set(['192.168.1.1', '192.168.1.40']),
      open: { '192.168.1.40': [22, 23] },
      gatewayIp: '192.168.1.1',
      dns: ['192.168.1.1']
    }
    h = harness(world)
  })
  afterEach(() => {
    h.agent.stop()
    h.store.close()
  })

  it('baseline → new device alert → scan → ack trusts device', async () => {
    await h.agent.sweep()
    let threats = h.agent.threats()
    expect(threats.events.map((e) => e.rule)).toEqual(['BASELINE'])
    expect(threats.openCount).toBe(0)
    const devs = h.agent.devices()
    expect(devs.map((d) => d.ip)).toEqual(['192.168.1.1', '192.168.1.23', '192.168.1.40'])
    expect(devs[0]!.isGateway).toBe(true)
    expect(devs[1]!.isSelf).toBe(true)
    expect(h.agent.networkInfo()).toMatchObject({ cidr: '192.168.1.0/24', gatewayMac: GW, ssid: 'Home', scopeSize: 253 })

    // a device joins
    world.neighbors.push(nb('192.168.1.77', 'AA:00:00:00:00:77'))
    world.alive.add('192.168.1.77')
    world.open['192.168.1.77'] = [6379]
    h.advance(60_000)
    await h.agent.sweep()
    // new-device quick scan runs in the background; let it finish
    await new Promise((r) => setTimeout(r, 20))
    threats = h.agent.threats()
    const nd = threats.events.find((e) => e.rule === 'NEW_DEVICE')!
    expect(nd).toMatchObject({ status: 'open', hostMac: 'AA:00:00:00:00:77' })
    expect(threats.events.some((e) => e.rule === 'HOST_FINDINGS' && e.hostMac === 'AA:00:00:00:00:77')).toBe(true)

    h.agent.acknowledge([nd.id])
    expect(h.agent.devices().find((d) => d.mac === 'AA:00:00:00:00:77')!.trusted).toBe(true)
    expect(h.agent.threats().events.find((e) => e.id === nd.id)!.status).toBe('acknowledged')
  })

  it('full scan → findings on devices; fixing a port resolves its finding and alert', async () => {
    await h.agent.sweep()
    await h.agent.scan({})
    let dev = h.agent.devices().find((d) => d.ip === '192.168.1.40')!
    expect(dev.openFindings).toBe(1) // telnet
    expect(dev.worstSeverity).toBe('High')
    expect(dev.securityScore).toBe(80)
    expect(h.agent.scanState().findings[0]!.id).toBe('EXPOSURE-23')

    world.open['192.168.1.40'] = [22, 5555]
    h.advance(3_600_000)
    await h.agent.scan({})
    const s = h.agent.scanState()
    expect(s.findings.map((f) => f.id)).toEqual(['EXPOSURE-5555'])
    const t = h.agent.threats()
    expect(t.events.find((e) => e.rule === 'NEW_FINDING')!.sev).toBe('Critical')
    expect(t.events.find((e) => e.rule === 'NEW_OPEN_PORT')!.source).toBe('192.168.1.40:5555')
    expect(h.notes.some((n) => n.includes('Critical'))).toBe(true)
    dev = h.agent.devices().find((d) => d.ip === '192.168.1.40')!
    expect(dev.securityScore).toBe(60)
  })

  it('detects a spoofed gateway MAC on the same network and accepts it on ack', async () => {
    await h.agent.sweep()
    world.neighbors = [nb('192.168.1.1', 'EE:EE:EE:EE:EE:EE'), nb('192.168.1.40', 'AA:00:00:00:00:40')]
    h.advance(60_000)
    await h.agent.sweep()
    const ev = h.agent.threats().events.find((e) => e.rule === 'GATEWAY_MAC_CHANGE')!
    expect(ev.sev).toBe('Critical')
    expect(h.agent.networkInfo().networkId).toBe(GW) // same network identity, not a fresh baseline
    h.agent.acknowledge([ev.id])
    h.advance(60_000)
    await h.agent.sweep()
    expect(h.agent.threats().events.filter((e) => e.rule === 'GATEWAY_MAC_CHANGE')).toHaveLength(1)
  })

  it('validates settings and device updates from IPC', async () => {
    await h.agent.sweep()
    const s = h.agent.updateSettings({ sweepIntervalSec: 1, scanProfile: 'nope', notifications: { minSeverity: 'Low' }, evil: true })
    expect(s.sweepIntervalSec).toBe(20)
    expect(s.scanProfile).toBe('standard')
    expect(s.notifications.minSeverity).toBe('Low')
    expect('evil' in s).toBe(false)
    expect(h.agent.updateDevice(42, {})).toBeNull()
    const d = h.agent.updateDevice('AA:00:00:00:00:40', { customName: '  Office NAS  '.padEnd(200, 'x'), notes: 'n' })!
    expect(d.name.length).toBeLessThanOrEqual(64)
    expect(d.customName!.startsWith('Office NAS')).toBe(true)
    h.agent.forgetDevice('AA:00:00:00:00:40')
    expect(h.agent.devices().some((x) => x.mac === 'AA:00:00:00:00:40')).toBe(false)
    h.agent.forgetDevice(SELF) // self can't be forgotten
    expect(h.agent.devices().some((x) => x.isSelf)).toBe(true)
  })

  it('stats include device and event history; clearData resets to a fresh baseline', async () => {
    await h.agent.sweep()
    const st = h.agent.stats()
    expect(st.deviceHistory.at(-1)).toBe(3)
    expect(st.eventHistory).toHaveLength(12)
    h.agent.clearData()
    expect(h.agent.devices()).toEqual([])
    await h.agent.sweep()
    expect(h.agent.threats().events.map((e) => e.rule)).toEqual(['BASELINE'])
  })

  it('reports a missing interface instead of throwing', async () => {
    const hh = harness({ ...world })
    ;(hh.agent as unknown as { d: AgentDeps }).d.sweep.getInterfaces = () => ({})
    await hh.agent.sweep()
    expect(hh.agent.agentStatus().lastError).toMatch(/No active network/)
    hh.store.close()
  })
})
