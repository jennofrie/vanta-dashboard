import { describe, it, expect } from 'vitest'
import type os from 'node:os'
import { DEFAULT_SETTINGS } from '@shared/types'
import type { Host } from '@shared/types'
import { runSweep, isOpaqueName, type SweepDeps, type SweepInput } from './sweep'
import { nextPresence } from './presence'
import type { Neighbor } from './neighbors'
import { makeHost } from '../testing/fixtures'

const SELF_MAC = 'A4:B1:C2:00:00:01'
const GW_MAC = '9C:4F:02:EE:11:01'

function iface(ip = '192.168.1.23'): NodeJS.Dict<os.NetworkInterfaceInfo[]> {
  return { en0: [{ address: ip, netmask: '255.255.255.0', family: 'IPv4', mac: SELF_MAC.toLowerCase(), internal: false, cidr: null }] }
}

function deps(over: Partial<SweepDeps> & { neighbors?: Neighbor[]; alive?: Set<string> } = {}): SweepDeps {
  const alive = over.alive ?? new Set<string>()
  return {
    now: () => 10_000,
    hostname: () => 'my-laptop',
    getInterfaces: () => iface(),
    getGatewayIp: async () => '192.168.1.1',
    getDnsServers: async () => ['192.168.1.1'],
    getSsid: async () => 'HomeNet',
    primeSweep: async () => new Map(),
    mdnsScan: async () => new Map(),
    ssdpDiscover: async () => new Map(),
    readNeighbors: async () => over.neighbors ?? [],
    tcpPing: async (ip) => (alive.has(ip) ? { alive: true, rttMs: 2 } : { alive: false, rttMs: null }),
    icmpPing: async () => ({ alive: false, rttMs: null }),
    reverseDns: async () => new Map(),
    fetchDescription: async () => null,
    lookupVendor: () => null,
    ...over
  }
}

const input = (prevHosts: Host[] = []): SweepInput => ({
  prevHosts, settings: DEFAULT_SETTINGS, openPorts: new Map(), ssdpCache: new Map()
})

const nb = (ip: string, mac: string, state: Neighbor['state'] = 'unknown'): Neighbor => ({ ip, mac, iface: 'en0', state })

describe('nextPresence (hysteresis)', () => {
  it('goes online immediately and offline only after N misses', () => {
    let p = nextPresence(null, true, 3, 1, 2)
    expect(p).toEqual({ online: true, missedSweeps: 0, lastSeen: 1, latencyMs: 3 })
    p = nextPresence({ ...p }, false, null, 2, 2)
    expect(p.online).toBe(true)
    p = nextPresence({ ...p }, false, null, 3, 2)
    expect(p.online).toBe(false)
    expect(p.lastSeen).toBe(1)
  })
})

describe('runSweep', () => {
  it('builds the inventory: gateway, devices, self; scope-locked', async () => {
    const out = (await runSweep(input(), deps({
      neighbors: [nb('192.168.1.1', GW_MAC), nb('192.168.1.40', '00:11:32:AA:BB:CC'), nb('172.17.0.2', '02:42:AC:11:00:02')],
      alive: new Set(['192.168.1.1', '192.168.1.40']),
      lookupVendor: (mac) => (mac.startsWith('00:11:32') ? 'Synology' : null)
    })))!
    expect(out.context).toMatchObject({ cidr: '192.168.1.0/24', gatewayMac: GW_MAC, networkId: GW_MAC, ssid: 'HomeNet' })
    expect(out.context.targets).toHaveLength(253)
    const byIp = new Map(out.hosts.map((h) => [h.ip, h]))
    expect(byIp.has('172.17.0.2')).toBe(false) // docker bridge is out of scope
    expect(byIp.get('192.168.1.1')).toMatchObject({ isGateway: true, deviceClass: 'router', online: true })
    expect(byIp.get('192.168.1.40')).toMatchObject({ vendor: 'Synology', deviceClass: 'nas', latencyMs: 2 })
    expect(byIp.get('192.168.1.23')).toMatchObject({ isSelf: true, mac: SELF_MAC, hostname: 'my-laptop', online: true })
  })

  it('merges names by priority and skips opaque names', async () => {
    const out = (await runSweep(input(), deps({
      neighbors: [nb('192.168.1.50', 'AA:00:00:00:00:50')],
      alive: new Set(['192.168.1.50']),
      mdnsScan: async () => new Map([['192.168.1.50', {
        hostname: 'a1b2c3d4-e5f6-7788-99aa-bbccddeeff00', services: ['_googlecast._tcp'],
        models: ['Chromecast Ultra'], friendlyNames: ['Living Room TV']
      }]]),
      reverseDns: async () => new Map([['192.168.1.50', 'chromecast-lr']])
    })))!
    const h = out.hosts.find((x) => x.ip === '192.168.1.50')!
    expect(h.hostname).toBe('Living Room TV')
    expect(h.hostnameSource).toBe('mdns')
    expect(h.deviceClass).toBe('tv')
    expect(h.model).toBe('Chromecast Ultra')
  })

  it('treats any probe response as liveness and keeps custom metadata', async () => {
    const prev = makeHost('AA:00:00:00:00:60', { ip: '192.168.1.60', customName: 'Office NAS', trusted: true, notes: 'n', firstSeen: 5, networkId: GW_MAC })
    const out = (await runSweep(input([prev]), deps({
      neighbors: [nb('192.168.1.1', GW_MAC), nb('192.168.1.60', prev.mac)],
      primeSweep: async () => new Map([['192.168.1.60', { name: 'NAS', workgroup: null, mac: null }]])
    })))!
    const h = out.hosts.find((x) => x.mac === prev.mac)!
    expect(h).toMatchObject({ online: true, customName: 'Office NAS', trusted: true, notes: 'n', firstSeen: 5, hostname: 'NAS', hostnameSource: 'netbios' })
  })

  it('applies hysteresis and reports transitions for vanished hosts', async () => {
    const prev = makeHost('AA:00:00:00:00:70', { ip: '192.168.1.70', online: true, networkId: GW_MAC })
    const d = deps({ neighbors: [nb('192.168.1.1', GW_MAC, 'reachable')] })
    const first = (await runSweep(input([prev]), d))!
    const h1 = first.hosts.find((x) => x.mac === prev.mac)!
    expect(h1).toMatchObject({ online: true, missedSweeps: 1 })
    expect(first.transitions).toEqual([])
    const second = (await runSweep(input([h1]), d))!
    expect(second.hosts.find((x) => x.mac === prev.mac)!.online).toBe(false)
    expect(second.transitions).toEqual([{ mac: prev.mac, online: false }])
  })

  it('silently offlines hosts from another network (laptop moved, no alert storm)', async () => {
    const away = makeHost('AA:00:00:00:00:80', { ip: '10.0.0.80', online: true, networkId: 'OFFICE-GW' })
    const out = (await runSweep(input([away]), deps({ neighbors: [nb('192.168.1.1', GW_MAC, 'reachable')] })))!
    expect(out.hosts.find((x) => x.mac === away.mac)!.online).toBe(false)
    expect(out.transitions).toEqual([])
  })

  it('reports MACs answering for multiple IPs and keeps the gateway IP for the gateway MAC', async () => {
    const out = (await runSweep(input(), deps({
      neighbors: [nb('192.168.1.1', GW_MAC), nb('192.168.1.66', GW_MAC)],
      alive: new Set(['192.168.1.1'])
    })))!
    expect(out.multiIp.get(GW_MAC)).toEqual(['192.168.1.1', '192.168.1.66'])
    expect(out.hosts.filter((h) => h.mac === GW_MAC)).toHaveLength(1)
    expect(out.hosts.find((h) => h.mac === GW_MAC)!.ip).toBe('192.168.1.1')
  })

  it('only queries reverse DNS through a LAN resolver', async () => {
    let called = false
    await runSweep(input(), deps({
      getDnsServers: async () => ['8.8.8.8'],
      neighbors: [nb('192.168.1.5', 'AA:00:00:00:00:05')],
      reverseDns: async () => { called = true; return new Map() }
    }))
    expect(called).toBe(false)
  })

  it('returns null without a usable interface', async () => {
    expect(await runSweep(input(), deps({ getInterfaces: () => ({}) }))).toBeNull()
  })

  it('detects opaque names', () => {
    expect(isOpaqueName('a1b2c3d4-e5f6-7788-99aa-bbccddeeff00')).toBe(true)
    expect(isOpaqueName('Living-Room')).toBe(false)
  })
})
