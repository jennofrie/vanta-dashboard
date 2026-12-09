import { describe, it, expect } from 'vitest'
import type { EdgeState } from '@shared/types'
import { isSafeControlUrl, parseIgdServices, parseRouterIdentity, parseSoapResponse, soapEnvelope, toMapping } from './igd'
import { parseNatPmpResponse } from './natpmp'
import { classifyNat, EMPTY_EDGE, isRiskyExposure, runEdgeAudit, type EdgeDeps } from './audit'
import { evaluateEdge, mappingFingerprint } from './rules'
import type { SsdpInfo } from '../identify/ssdp'
import { makeHost } from '../testing/fixtures'

const GW = '192.168.1.1'
const DESC_URL = `http://${GW}:5000/rootDesc.xml`

const DESCRIPTION = `<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0">
  <device>
    <deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType>
    <friendlyName>Home Router</friendlyName>
    <manufacturer>NETGEAR, Inc.</manufacturer>
    <modelName>R7000</modelName>
    <modelNumber>R7000</modelNumber>
    <deviceList>
      <device>
        <deviceType>urn:schemas-upnp-org:device:WANDevice:1</deviceType>
        <friendlyName>WANDevice</friendlyName>
        <deviceList><device>
          <serviceList>
            <service><serviceType>urn:schemas-upnp-org:service:WANPPPConnection:1</serviceType><controlURL>/ctl/PPP</controlURL></service>
            <service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType><controlURL>/ctl/IPConn</controlURL></service>
            <service><serviceType>urn:schemas-upnp-org:service:Layer3Forwarding:1</serviceType><controlURL>/ctl/L3F</controlURL></service>
          </serviceList>
        </device></deviceList>
      </device>
    </deviceList>
  </device>
</root>`

const soapOk = (action: string, body: string) =>
  `<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><u:${action}Response xmlns:u="urn:schemas-upnp-org:service:WANIPConnection:1">${body}</u:${action}Response></s:Body></s:Envelope>`
const soapFault = (code: number) =>
  `<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><s:Fault><faultcode>s:Client</faultcode><faultstring>UPnPError</faultstring><detail><UPnPError xmlns="urn:schemas-upnp-org:control-1-0"><errorCode>${code}</errorCode><errorDescription>x</errorDescription></UPnPError></detail></s:Fault></s:Body></s:Envelope>`
const entry = (proto: string, ext: number, client: string, int: number, desc: string, lease = 0) =>
  soapOk('GetGenericPortMappingEntry', `<NewRemoteHost></NewRemoteHost><NewExternalPort>${ext}</NewExternalPort><NewProtocol>${proto}</NewProtocol><NewInternalPort>${int}</NewInternalPort><NewInternalClient>${client}</NewInternalClient><NewEnabled>1</NewEnabled><NewPortMappingDescription>${desc}</NewPortMappingDescription><NewLeaseDuration>${lease}</NewLeaseDuration>`)

describe('IGD parsing', () => {
  it('finds WAN connection services with absolute control URLs, IP first', () => {
    const s = parseIgdServices(DESCRIPTION, DESC_URL)
    expect(s.map((x) => x.controlUrl)).toEqual([`http://${GW}:5000/ctl/IPConn`, `http://${GW}:5000/ctl/PPP`])
    expect(parseIgdServices('<root><URLBase>http://10.0.0.1:80/</URLBase><service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:2</serviceType><controlURL>c</controlURL></service></root>', 'http://x/')[0]!.controlUrl).toBe('http://10.0.0.1/c')
  })

  it('reads the root device identity, not a sub-device', () => {
    expect(parseRouterIdentity(DESCRIPTION)).toEqual({ friendlyName: 'Home Router', manufacturer: 'NETGEAR, Inc.', modelName: 'R7000', modelNumber: 'R7000' })
    expect(parseRouterIdentity('<html/>')).toBeNull()
  })

  it('builds escaped read-only envelopes', () => {
    const env = soapEnvelope('GetGenericPortMappingEntry', 'urn:schemas-upnp-org:service:WANIPConnection:1', { NewPortMappingIndex: 3 })
    expect(env).toContain('<u:GetGenericPortMappingEntry xmlns:u="urn:schemas-upnp-org:service:WANIPConnection:1"><NewPortMappingIndex>3</NewPortMappingIndex>')
    expect(soapEnvelope('GetExternalIPAddress', 'a"<b')).toContain('xmlns:u="a&quot;&lt;b"')
  })

  it('parses responses and faults', () => {
    expect(parseSoapResponse(soapOk('GetExternalIPAddress', '<NewExternalIPAddress>81.2.69.142</NewExternalIPAddress>'))).toEqual({ ok: true, values: { NewExternalIPAddress: '81.2.69.142' } })
    expect(parseSoapResponse(soapFault(713))).toEqual({ ok: false, errorCode: 713 })
    expect(parseSoapResponse('garbage')).toEqual({ ok: false, errorCode: null })
    const r = parseSoapResponse(entry('UDP', 3074, '192.168.1.44', 3074, 'Xbox &amp; friends'))
    expect(r.ok && toMapping(r.values)).toMatchObject({ protocol: 'UDP', externalPort: 3074, internalClient: '192.168.1.44', description: 'Xbox & friends', enabled: true, leaseSec: 0 })
  })

  it('rejects malformed mappings and unsafe control URLs', () => {
    expect(toMapping({ NewProtocol: 'ICMP', NewExternalPort: '1', NewInternalPort: '1', NewInternalClient: 'x' })).toBeNull()
    expect(toMapping({ NewProtocol: 'TCP', NewExternalPort: '99999', NewInternalPort: '1', NewInternalClient: 'x' })).toBeNull()
    expect(isSafeControlUrl(`http://${GW}:49000/ctl`, GW)).toBe(true)
    expect(isSafeControlUrl('http://evil.example/ctl', GW)).toBe(false)
    expect(isSafeControlUrl(`https://${GW}/ctl`, GW)).toBe(false)
  })
})

describe('NAT-PMP and NAT classification', () => {
  it('parses the public address response', () => {
    const ok = Buffer.from([0, 128, 0, 0, 0, 0, 0, 10, 81, 2, 69, 142])
    expect(parseNatPmpResponse(ok)).toEqual({ resultCode: 0, externalIp: '81.2.69.142' })
    expect(parseNatPmpResponse(Buffer.from([0, 128, 0, 3, 0, 0, 0, 1, 0, 0, 0, 0]))).toEqual({ resultCode: 3, externalIp: null })
    expect(parseNatPmpResponse(Buffer.from([0, 129, 0, 0]))).toBeNull()
  })

  it('classifies the external address', () => {
    expect(classifyNat('81.2.69.142')).toBe('public')
    expect(classifyNat('100.72.1.9')).toBe('cgnat')
    expect(classifyNat('192.168.0.2')).toBe('double-nat')
    expect(classifyNat(null)).toBe('unknown')
    expect(isRiskyExposure(3389)).toBe(true)
    expect(isRiskyExposure(3074)).toBe(false)
  })
})

function fakeDeps(opts: { mappings?: string[]; locked?: boolean; loop?: boolean; location?: string; pmp?: string | null } = {}) {
  const calls: string[] = []
  const deps: EdgeDeps = {
    now: () => 1_000,
    ssdpDiscover: async () => new Map<string, SsdpInfo>([[GW, { server: 'Linux UPnP/1.1', locations: [opts.location ?? DESC_URL], types: ['urn:schemas-upnp-org:device:InternetGatewayDevice:1'] }]]),
    httpGet: async (url) => (url === DESC_URL ? DESCRIPTION : null),
    soapPost: async (url, action, body) => {
      calls.push(action)
      expect(url).toBe(`http://${GW}:5000/ctl/IPConn`)
      expect(action).not.toMatch(/AddPortMapping|DeletePortMapping/)
      if (opts.locked) return { status: 500, body: soapFault(606) }
      if (action.endsWith('#GetExternalIPAddress"')) return { status: 200, body: soapOk('GetExternalIPAddress', '<NewExternalIPAddress>81.2.69.142</NewExternalIPAddress>') }
      const idx = Number(body.match(/<NewPortMappingIndex>(\d+)</)![1])
      const list = opts.mappings ?? []
      if (opts.loop) return { status: 200, body: list[0]! }
      return idx < list.length ? { status: 200, body: list[idx]! } : { status: 500, body: soapFault(713) }
    },
    natPmp: async () => (opts.pmp === undefined ? null : { resultCode: 0, externalIp: opts.pmp })
  }
  return { deps, calls }
}

const hosts = [makeHost('AA:00:00:00:00:44', { ip: '192.168.1.44', customName: 'Xbox', networkId: 'NET', trusted: true }), makeHost('AA:00:00:00:00:50', { ip: '192.168.1.50', customName: 'Office PC', networkId: 'NET' })]
const input = { gatewayIp: GW, cidr: '192.168.1.0/24', bindIp: '192.168.1.23', hosts }

describe('runEdgeAudit', () => {
  it('lists mappings, the external address and NAT type, attaching devices', async () => {
    const { deps } = fakeDeps({ mappings: [entry('UDP', 3074, '192.168.1.44', 3074, 'Xbox'), entry('TCP', 3389, '192.168.1.50', 3389, 'rdp')] })
    const s = await runEdgeAudit(input, deps)
    expect(s.upnp).toBe('available')
    expect(s.externalIp).toBe('81.2.69.142')
    expect(s.externalIpSource).toBe('upnp')
    expect(s.nat).toBe('public')
    expect(s.router?.modelName).toBe('R7000')
    expect(s.mappings.map((m) => [m.externalPort, m.device, m.risky])).toEqual([[3389, 'Office PC', true], [3074, 'Xbox', false]])
  })

  it('stops when a router repeats entry 0 for every index', async () => {
    const { deps, calls } = fakeDeps({ loop: true, mappings: [entry('UDP', 1, '192.168.1.44', 1, 'x')] })
    const s = await runEdgeAudit(input, deps)
    expect(s.mappings).toHaveLength(1)
    expect(calls.length).toBeLessThan(5)
  })

  it('treats a locked-down router as UPnP unavailable and falls back to NAT-PMP', async () => {
    const { deps } = fakeDeps({ locked: true, pmp: '100.70.0.5' })
    const s = await runEdgeAudit(input, deps)
    expect(s.upnp).toBe('unavailable')
    expect(s.natPmp).toBe(true)
    expect(s.externalIp).toBe('100.70.0.5')
    expect(s.nat).toBe('cgnat')
  })

  it('ignores description URLs that do not point at the gateway', async () => {
    const { deps, calls } = fakeDeps({ location: 'http://203.0.113.5/desc.xml' })
    const s = await runEdgeAudit(input, deps)
    expect(calls).toHaveLength(0)
    expect(s.upnp).toBe('unavailable')
    expect(s.nat).toBe('unknown')
  })
})

describe('evaluateEdge', () => {
  const mk = (over: Partial<EdgeState>): EdgeState => ({ ...EMPTY_EDGE(), checkedAt: 1, gatewayIp: GW, upnp: 'available', ...over })
  const xbox = { protocol: 'UDP' as const, externalPort: 3074, internalClient: '192.168.1.44', internalPort: 3074, description: 'Xbox', enabled: true, leaseSec: 0, remoteHost: '', internalMac: 'AA:00:00:00:00:44', device: 'Xbox', risky: false }
  const rdp = { ...xbox, protocol: 'TCP' as const, externalPort: 3389, internalPort: 3389, internalClient: '192.168.1.50', internalMac: 'AA:00:00:00:00:50', device: 'Office PC', description: 'rdp', risky: true }

  it('baseline: only risky exposures alert', () => {
    const out = evaluateEdge(null, mk({ mappings: [xbox, rdp] }), 'NET', hosts)
    expect(out.candidates.map((c) => `${c.rule}:${c.sev}`)).toEqual(['UPNP_MAPPING:High'])
    expect(out.candidates[0]!.title).toContain('Office PC')
  })

  it('later audits alert on every new mapping and resolve removed ones', () => {
    const prev = mk({ mappings: [rdp] })
    const out = evaluateEdge(prev, mk({ mappings: [xbox] }), 'NET', hosts)
    expect(out.candidates.map((c) => `${c.rule}:${c.sev}`)).toEqual(['UPNP_MAPPING:Low']) // trusted device, harmless port
    expect(out.resolve).toEqual([mappingFingerprint('NET', rdp)])
  })

  it('reports a public address change and router advisories', () => {
    const adv = { cve: 'CVE-2017-5521', name: 'NETGEAR auth bypass', vendorProject: 'NETGEAR', product: 'R7000', dateAdded: '2022-01-01', dueDate: '2022-07-01', ransomware: false, requiredAction: 'Update' }
    const out = evaluateEdge(mk({ externalIp: '81.2.69.142' }), mk({ externalIp: '81.2.69.200', advisories: [adv] }), 'NET', hosts)
    expect(out.candidates.map((c) => `${c.rule}:${c.sev}:${!!c.informational}`)).toEqual(['WAN_IP_CHANGE:Low:true', 'ROUTER_ADVISORY:Medium:false'])
    expect(evaluateEdge(mk({}), mk({ upnp: 'not-checked' }), 'NET', hosts)).toEqual({ candidates: [], resolve: [] })
  })
})
