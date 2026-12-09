// Agent integration for 1.1: edge audit, tripwires, KEV and integrations, with fakes for all I/O.
import { describe, it, expect, afterEach } from 'vitest'
import type os from 'node:os'
import { SqliteStore } from './store/sqliteStore'
import { Agent, type AgentDeps } from './agent'
import type { Neighbor } from './network/neighbors'
import type { EdgeState } from '@shared/types'
import { EMPTY_EDGE } from './edge/audit'
import { nullLogger } from '../logger'
import { makeFinding } from './testing/fixtures'

const SELF = 'A4:B1:C2:00:00:01'
const GW = '9C:4F:02:EE:11:01'
const nb = (ip: string, mac: string): Neighbor => ({ ip, mac, iface: 'en0', state: 'reachable' })

function build(over: Partial<AgentDeps> = {}) {
  const t = Date.UTC(2026, 11, 10, 12)
  const store = new SqliteStore(':memory:')
  const notes: string[] = []
  const posts: Array<{ url: string; body: string; headers: Record<string, string> }> = []
  let edgeState: EdgeState = { ...EMPTY_EDGE(), checkedAt: t, gatewayIp: '192.168.1.1', upnp: 'available', externalIp: '81.2.69.142', nat: 'public' }
  let onHit: ((ip: string, port: number) => void) | null = null
  const closed: string[] = []
  const deps: AgentDeps = {
    store, now: () => t, log: nullLogger, appVersion: '1.1.0',
    netStats: async () => ({ rxMbps: 0, txMbps: 0 }),
    host: { broadcast: () => {}, notify: (title) => notes.push(title) },
    sweep: {
      now: () => t, hostname: () => 'laptop',
      getInterfaces: () => ({ en0: [{ address: '192.168.1.23', netmask: '255.255.255.0', family: 'IPv4', mac: SELF.toLowerCase(), internal: false, cidr: null }] }) as NodeJS.Dict<os.NetworkInterfaceInfo[]>,
      getGatewayIp: async () => '192.168.1.1', getDnsServers: async () => ['192.168.1.1'], getSsid: async () => 'Home',
      getDhcpServer: async () => '192.168.1.1',
      primeSweep: async () => new Map(), mdnsScan: async () => new Map(), ssdpDiscover: async () => new Map(),
      readNeighbors: async () => [nb('192.168.1.1', GW), nb('192.168.1.50', 'AA:00:00:00:00:50')],
      tcpPing: async () => ({ alive: true, rttMs: 1 }), icmpPing: async () => ({ alive: false, rttMs: null }),
      reverseDns: async () => new Map(), fetchDescription: async () => null, lookupVendor: () => null
    },
    scanner: {
      now: () => t, scanPorts: async (_ip, ports) => [...ports].filter((p) => p === 1433 || p === 22),
      probe: async (_ip, port) => ({ port: { port, service: null, product: null, version: null, banner: null, cpe: [], tls: null }, flags: {} }),
      inspectTls: async () => null, detectNmap: async () => ({ available: false, version: null }), runNmap: async () => null
    },
    edge: {
      now: () => t,
      ssdpDiscover: async () => new Map(),
      httpGet: async () => null,
      soapPost: async () => null,
      natPmp: async () => null
    },
    canary: {
      listen: async (_ip, ports, cb) => {
        onHit = cb
        return { listening: ports, failed: [], close: async () => { closed.push(ports.join()) } }
      }
    },
    post: async (url, body, headers) => {
      posts.push({ url, body, headers })
      return { status: 204 }
    },
    ...over
  }
  const agent = new Agent(deps)
  return {
    agent, store, notes, posts, closed,
    hit: (ip: string, port: number) => onHit?.(ip, port),
    setEdge: (s: EdgeState) => { edgeState = s },
    edgeState: () => edgeState
  }
}

const settle = () => new Promise((r) => setTimeout(r, 10))

describe('Agent 1.1 features', () => {
  let env: ReturnType<typeof build>
  afterEach(() => {
    env.agent.stop()
    env.store.close()
  })

  it('exposes the DHCP server and arms tripwires on the active interface, skipping them in self-scans', async () => {
    env = build()
    await env.agent.sweep()
    expect(env.agent.networkInfo().dhcpServer).toBe('192.168.1.1')
    env.agent.updateSettings({ canary: { enabled: true, ports: [1433, 2323] } })
    await settle()
    expect(env.agent.canaryStatus()).toMatchObject({ enabled: true, boundIp: '192.168.1.23', listening: [1433, 2323] })
    await env.agent.scan({ profile: 'standard' })
    const self = env.agent.scanState().hosts.find((x) => x.ip === '192.168.1.23')
    expect(self?.openPorts.map((p) => p.port)).not.toContain(1433)
    env.agent.updateSettings({ canary: { enabled: false } })
    await settle()
    expect(env.closed).toEqual(['1433,2323'])
    expect(env.agent.canaryStatus().listening).toEqual([])
  })

  it('turns tripwire hits into alerts, ignores self and ignored devices, and forwards to integrations', async () => {
    env = build()
    await env.agent.sweep()
    env.agent.updateSettings({ canary: { enabled: true }, integrations: { webhookUrl: 'https://hooks.example/vanta', webhookSecret: 'k', minSeverity: 'High' } })
    await settle()
    env.hit('192.168.1.23', 1433) // self
    expect(env.agent.threats().events.filter((e) => e.rule.startsWith('CANARY'))).toHaveLength(0)
    env.hit('192.168.1.50', 1433)
    env.hit('192.168.1.50', 2323)
    env.hit('192.168.1.50', 3389)
    const rules = env.agent.threats().events.map((e) => e.rule)
    expect(rules).toContain('CANARY_TOUCH')
    expect(rules).toContain('CANARY_SCAN')
    expect(env.agent.canaryStatus().hits).toHaveLength(3)
    await settle()
    expect(env.posts.length).toBeGreaterThanOrEqual(2)
    expect(env.posts[0]!.headers['X-Vanta-Signature']).toMatch(/^sha256=/)
    env.agent.updateSettings({ canary: { ignoreMacs: ['aa:00:00:00:00:50'] } })
    const before = env.agent.canaryStatus().hits.length
    env.hit('192.168.1.50', 9200)
    expect(env.agent.canaryStatus().hits.length).toBe(before) // ignored: matched case-insensitively
  })

  it('downloads KEV only on request, flags findings and keeps the catalog through Clear data', async () => {
    let fetched = 0
    env = build({
      fetchJson: async () => {
        fetched++
        return { catalogVersion: 'v1', vulnerabilities: [{ cveID: 'CVE-2021-41773', vendorProject: 'Apache', product: 'HTTP Server', vulnerabilityName: 'Path traversal', dateAdded: '2021-11-03', dueDate: '2021-11-17', knownRansomwareCampaignUse: 'Known', requiredAction: 'Patch' }] }
      }
    })
    await env.agent.sweep()
    expect(fetched).toBe(0)
    env.store.upsertFindings([makeFinding('AA:00:00:00:00:50', 'CVE-2021-41773', { category: 'cve' })])
    await env.agent.updateKev()
    expect(fetched).toBe(1)
    expect(env.agent.intelState()).toMatchObject({ kevCount: 1, kevCatalogVersion: 'v1', updating: false, error: null })
    env.agent.clearData()
    expect(env.store.getKv('intel.kev')).not.toBeNull()
  })

  it('reports a failed KEV download without losing the previous state', async () => {
    env = build({ fetchJson: async () => ({ not: 'kev' }) })
    await expect(env.agent.updateKev()).rejects.toThrow()
    expect(env.agent.intelState()).toMatchObject({ kevCount: 0, updating: false })
    expect(env.agent.intelState().error).toMatch(/not a KEV catalog/)
  })

  it('runs the edge audit after the first sweep and records new mappings as alerts', async () => {
    const soapOk = (a: string, b: string) => `<s:Envelope><s:Body><u:${a}Response>${b}</u:${a}Response></s:Body></s:Envelope>`
    const desc = '<root><device><manufacturer>ACME</manufacturer><modelName>X1</modelName><serviceList><service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType><controlURL>/ctl</controlURL></service></serviceList></device></root>'
    let mapping = false
    env = build({
      edge: {
        now: () => 1,
        ssdpDiscover: async () => new Map([['192.168.1.1', { server: null, locations: ['http://192.168.1.1:1900/d.xml'], types: [] }]]),
        httpGet: async () => desc,
        soapPost: async (_u, action, body) => {
          if (action.includes('GetExternalIPAddress')) return { status: 200, body: soapOk('GetExternalIPAddress', '<NewExternalIPAddress>81.2.69.142</NewExternalIPAddress>') }
          const idx = Number(body.match(/<NewPortMappingIndex>(\d+)/)![1])
          if (mapping && idx === 0) return { status: 200, body: soapOk('GetGenericPortMappingEntry', '<NewExternalPort>3389</NewExternalPort><NewProtocol>TCP</NewProtocol><NewInternalPort>3389</NewInternalPort><NewInternalClient>192.168.1.50</NewInternalClient><NewEnabled>1</NewEnabled><NewPortMappingDescription>rdp</NewPortMappingDescription><NewLeaseDuration>0</NewLeaseDuration>') }
          return { status: 500, body: '<s:Envelope><s:Body><s:Fault><detail><errorCode>713</errorCode></detail></s:Fault></s:Body></s:Envelope>' }
        },
        natPmp: async () => null
      }
    })
    await env.agent.sweep()
    await env.agent.auditEdge()
    expect(env.agent.edgeState()).toMatchObject({ upnp: 'available', externalIp: '81.2.69.142', nat: 'public', mappings: [] })
    mapping = true
    await env.agent.auditEdge()
    const ev = env.agent.threats().events.find((e) => e.rule === 'UPNP_MAPPING')
    expect(ev?.sev).toBe('High')
    expect(env.agent.edgeState().mappings[0]!.internalMac).toBe('AA:00:00:00:00:50')
  })
})
