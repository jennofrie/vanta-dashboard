// Router edge audit: what the router exposes to the internet, read-only.
import type { EdgeState, Host, NatKind, PortMapping, RouterIdentity } from '@shared/types'
import type { SsdpInfo } from '../identify/ssdp'
import { isSafeDescriptionUrl } from '../identify/ssdp'
import { inSubnet, isIPv4 } from '../util/ip'
import { PORT_RISKS } from '../scan/ports'
import { displayName } from '../threats/rules'
import { isSafeControlUrl, parseIgdServices, parseRouterIdentity, parseSoapResponse, soapEnvelope, toMapping, type IgdService, type RawMapping } from './igd'
import type { NatPmpAnswer } from './natpmp'

export interface EdgeDeps {
  ssdpDiscover(bindIp: string): Promise<Map<string, SsdpInfo>>
  /** GET a URL (≤256 KB). Null on any failure. */
  httpGet(url: string): Promise<string | null>
  /** POST a SOAP request. Null on network failure; any HTTP status is returned. */
  soapPost(url: string, soapAction: string, body: string): Promise<{ status: number; body: string } | null>
  natPmp(gatewayIp: string): Promise<NatPmpAnswer | null>
  now(): number
}

export interface EdgeInput {
  gatewayIp: string
  cidr: string
  bindIp: string
  hosts: Host[]
}

/** Exposed services that are dangerous to reach from the internet, beyond the LAN risk table. */
const INTERNET_RISKY = new Set([21, 22, 23, 135, 137, 139, 445, 1433, 1521, 1883, 2323, 2375, 3306, 3389, 5432, 5555, 5900, 5901, 6379, 7547, 8291, 9200, 11211, 27017])

export function isRiskyExposure(port: number): boolean {
  return INTERNET_RISKY.has(port) || (PORT_RISKS[port] !== undefined && PORT_RISKS[port]!.severity !== 'Low')
}

/** NAT situation from the router's "external" address. Pure. */
export function classifyNat(externalIp: string | null): NatKind {
  if (!externalIp || !isIPv4(externalIp) || externalIp === '0.0.0.0') return 'unknown'
  if (inSubnet(externalIp, '100.64.0.0/10')) return 'cgnat'
  if (inSubnet(externalIp, '10.0.0.0/8') || inSubnet(externalIp, '172.16.0.0/12') || inSubnet(externalIp, '192.168.0.0/16')) return 'double-nat'
  return 'public'
}

export const EMPTY_EDGE = (): EdgeState => ({
  checkedAt: null, checking: false, gatewayIp: null, upnp: 'not-checked', natPmp: false, router: null,
  externalIp: null, externalIpSource: null, nat: 'unknown', mappings: [], advisories: [], error: null
})

const MAX_MAPPINGS = 512

async function soap(deps: EdgeDeps, svc: IgdService, action: 'GetExternalIPAddress' | 'GetGenericPortMappingEntry', args: Record<string, number> = {}) {
  const res = await deps.soapPost(svc.controlUrl, `"${svc.serviceType}#${action}"`, soapEnvelope(action, svc.serviceType, args))
  if (!res) return null
  return parseSoapResponse(res.body)
}

/** Enumerate mappings by index until the router reports an error (713 = end), a duplicate, or the cap. */
export async function listMappings(deps: EdgeDeps, svc: IgdService): Promise<RawMapping[]> {
  const out: RawMapping[] = []
  const seen = new Set<string>()
  for (let i = 0; i < MAX_MAPPINGS; i++) {
    const r = await soap(deps, svc, 'GetGenericPortMappingEntry', { NewPortMappingIndex: i })
    if (!r || !r.ok) break
    const m = toMapping(r.values)
    if (!m) break
    const key = `${m.protocol}|${m.externalPort}|${m.remoteHost}`
    if (seen.has(key)) break // some routers ignore the index and repeat entry 0
    seen.add(key)
    out.push(m)
  }
  return out
}

function attach(m: RawMapping, hosts: Host[]): PortMapping {
  const h = hosts.find((x) => x.ip === m.internalClient)
  return { ...m, internalMac: h?.mac ?? null, device: h ? displayName(h) : null, risky: isRiskyExposure(m.internalPort) || isRiskyExposure(m.externalPort) }
}

/** Run the audit. Never throws; failures become `error` with whatever was learned. */
export async function runEdgeAudit(input: EdgeInput, deps: EdgeDeps): Promise<EdgeState> {
  const state: EdgeState = { ...EMPTY_EDGE(), gatewayIp: input.gatewayIp, upnp: 'unavailable', checkedAt: deps.now() }
  const pmp = deps.natPmp(input.gatewayIp).catch(() => null)
  try {
    const ssdp = await deps.ssdpDiscover(input.bindIp)
    const gw = ssdp.get(input.gatewayIp)
    const locations = (gw?.locations ?? []).filter((u) => isSafeDescriptionUrl(u, input.gatewayIp, input.cidr))
    let router: RouterIdentity | null = null
    let service: IgdService | null = null
    for (const loc of locations) {
      const xml = await deps.httpGet(loc)
      if (!xml) continue
      router ??= parseRouterIdentity(xml)
      service = parseIgdServices(xml, loc).find((s) => isSafeControlUrl(s.controlUrl, input.gatewayIp)) ?? null
      if (service) break
    }
    state.router = router
    if (service) {
      const ext = await soap(deps, service, 'GetExternalIPAddress')
      if (ext?.ok) {
        state.upnp = 'available'
        const ip = ext.values.NewExternalIPAddress ?? ''
        if (isIPv4(ip) && ip !== '0.0.0.0') {
          state.externalIp = ip
          state.externalIpSource = 'upnp'
        }
        state.mappings = (await listMappings(deps, service)).map((m) => attach(m, input.hosts))
      } else if (ext && !ext.ok) {
        // 401/606 "action not authorized": UPnP control is locked down, which is the safer configuration.
        state.upnp = 'unavailable'
      }
    }
  } catch (e) {
    state.error = e instanceof Error ? e.message : String(e)
  }
  const pmpAnswer = await pmp
  if (pmpAnswer) {
    state.natPmp = true
    if (!state.externalIp && pmpAnswer.externalIp && pmpAnswer.externalIp !== '0.0.0.0') {
      state.externalIp = pmpAnswer.externalIp
      state.externalIpSource = 'nat-pmp'
    }
  }
  state.nat = classifyNat(state.externalIp)
  state.mappings.sort((a, b) => Number(b.risky) - Number(a.risky) || a.externalPort - b.externalPort)
  return state
}
