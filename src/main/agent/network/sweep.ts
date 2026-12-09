import type { Host, Settings } from '@shared/types'
import type os from 'node:os'
import { scopeTargets, inSubnet, isPrivateMac } from '../util/ip'
import { mapLimit } from '../util/pool'
import { selectInterface, type IfaceInfo } from './iface'
import { filterNeighbors, type Neighbor } from './neighbors'
import { nextPresence } from './presence'
import type { PingResult } from './liveness'
import type { NetbiosInfo } from '../identify/netbios'
import type { MdnsInfo } from '../identify/mdns'
import { isSafeDescriptionUrl, type SsdpDescription, type SsdpInfo } from '../identify/ssdp'
import { pickLanResolver } from '../identify/rdns'
import { fingerprint } from '../identify/fingerprint'

export interface SweepContext {
  iface: IfaceInfo
  cidr: string
  targets: string[]
  gatewayIp: string | null
  gatewayMac: string | null
  dnsServers: string[]
  /** DHCP server of this computer's lease (null when static or unknown). */
  dhcpServer: string | null
  ssid: string | null
  networkId: string
}

export interface SweepDeps {
  now(): number
  hostname(): string
  getInterfaces(): NodeJS.Dict<os.NetworkInterfaceInfo[]>
  getGatewayIp(): Promise<string | null>
  getDnsServers(): Promise<string[]>
  getSsid(): Promise<string | null>
  /** DHCP server for the interface (optional: absent in older test doubles). */
  getDhcpServer?(iface: string, ip: string): Promise<string | null>
  /** UDP to every target. With names=true it is a NetBIOS NBSTAT query; otherwise a bare prime. */
  primeSweep(targets: string[], names: boolean): Promise<Map<string, NetbiosInfo>>
  mdnsScan(): Promise<Map<string, MdnsInfo>>
  ssdpDiscover(bindIp: string): Promise<Map<string, SsdpInfo>>
  readNeighbors(): Promise<Neighbor[]>
  tcpPing(ip: string): Promise<PingResult>
  icmpPing(ip: string): Promise<PingResult>
  reverseDns(ips: string[], server: string): Promise<Map<string, string>>
  fetchDescription(url: string): Promise<SsdpDescription | null>
  lookupVendor(mac: string): string | null
}

export interface SweepInput {
  prevHosts: Host[]
  settings: Settings
  /** Open ports per MAC from the latest scan (fingerprint evidence). */
  openPorts: Map<string, number[]>
  /** UPnP description cache, keyed by MAC; mutated in place. */
  ssdpCache: Map<string, { at: number; desc: SsdpDescription | null }>
  /**
   * Stable network identity for a subnet signature (`ssid|cidr|gatewayIp`). Lets a changed gateway MAC
   * (router swap or ARP spoofing) be reported on the SAME network instead of looking like a new one.
   */
  resolveNetworkId?: (signature: string, gatewayMac: string | null) => string
}

export function networkSignature(ctx: Pick<SweepContext, 'ssid' | 'cidr' | 'gatewayIp'>): string {
  return `${ctx.ssid ?? ''}|${ctx.cidr}|${ctx.gatewayIp ?? '-'}`
}

export interface SweepOutput {
  context: SweepContext
  hosts: Host[]
  /** MACs that answered this sweep. */
  seen: Set<string>
  /** MACs whose online state flipped this sweep (current network only). */
  transitions: Array<{ mac: string; online: boolean }>
  /** MACs seen answering for more than one IP (ARP-spoof evidence for the gateway). */
  multiIp: Map<string, string[]>
}

const SSDP_TTL_MS = 6 * 3_600_000

/** UUID-ish / serial-ish names that make poor display names. */
export function isOpaqueName(name: string): boolean {
  return /^[0-9a-f]{8}-?[0-9a-f]{4}-?[0-9a-f]{4}/i.test(name) || /^[0-9a-f]{16,}$/i.test(name.replace(/[-_]/g, ''))
}

function firstGood(cands: Array<[string | null | undefined, Host['hostnameSource']]>): [string | null, Host['hostnameSource']] {
  for (const [n, src] of cands) {
    if (n && n.trim() && !isOpaqueName(n.trim())) return [n.trim().slice(0, 64), src]
  }
  return [null, null]
}

export async function resolveContext(deps: SweepDeps): Promise<SweepContext | null> {
  const gatewayIp = await deps.getGatewayIp()
  const iface = selectInterface(deps.getInterfaces(), gatewayIp)
  if (!iface) return null
  const scope = scopeTargets(iface.cidr, iface.ip)
  const [dnsServers, ssid, dhcpServer] = await Promise.all([
    deps.getDnsServers(),
    deps.getSsid(),
    deps.getDhcpServer ? deps.getDhcpServer(iface.name, iface.ip).catch(() => null) : Promise.resolve(null)
  ])
  return {
    iface,
    cidr: scope.cidr,
    targets: scope.targets,
    gatewayIp,
    gatewayMac: null,
    dnsServers,
    dhcpServer,
    ssid,
    networkId: ''
  }
}

/** One full discovery sweep. All OS access goes through `deps`; the merge logic is deterministic. */
export async function runSweep(input: SweepInput, deps: SweepDeps): Promise<SweepOutput | null> {
  const ctx = await resolveContext(deps)
  if (!ctx) return null
  const { settings } = input
  const d = settings.discovery

  // 1) prime the ARP cache (+ NetBIOS names) and listen for mDNS / SSDP in parallel
  const [nb, mdns, ssdp] = await Promise.all([
    deps.primeSweep(ctx.targets, d.netbios).catch(() => new Map<string, NetbiosInfo>()),
    d.mdns ? deps.mdnsScan().catch(() => new Map<string, MdnsInfo>()) : Promise.resolve(new Map<string, MdnsInfo>()),
    d.ssdp ? deps.ssdpDiscover(ctx.iface.ip).catch(() => new Map<string, SsdpInfo>()) : Promise.resolve(new Map<string, SsdpInfo>())
  ])

  // 2) neighbor table, scope-locked
  const rawNeighbors = filterNeighbors(await deps.readNeighbors(), ctx.cidr)
  const multiIp = new Map<string, string[]>()
  for (const n of rawNeighbors) multiIp.set(n.mac, [...(multiIp.get(n.mac) ?? []), n.ip])
  for (const [mac, ips] of [...multiIp]) if (ips.length < 2) multiIp.delete(mac)

  ctx.gatewayMac = ctx.gatewayIp ? rawNeighbors.find((n) => n.ip === ctx.gatewayIp)?.mac ?? null : null
  const fallbackId = ctx.gatewayMac ?? `${ctx.cidr}|${ctx.gatewayIp ?? '-'}`
  ctx.networkId = input.resolveNetworkId ? input.resolveNetworkId(networkSignature(ctx), ctx.gatewayMac) : fallbackId

  const prevByMac = new Map(input.prevHosts.map((h) => [h.mac, h]))
  // one IP per MAC: keep the previously-known IP when a MAC answers for several
  const neighbors: Neighbor[] = []
  const usedMac = new Set<string>()
  for (const n of rawNeighbors) {
    if (usedMac.has(n.mac)) continue
    const ips = multiIp.get(n.mac)
    if (ips) {
      const prevIp = prevByMac.get(n.mac)?.ip
      const chosen = ips.includes(ctx.gatewayIp ?? '') && n.mac === ctx.gatewayMac ? ctx.gatewayIp! : prevIp && ips.includes(prevIp) ? prevIp : ips[0]!
      neighbors.push({ ...n, ip: chosen })
    } else {
      neighbors.push(n)
    }
    usedMac.add(n.mac)
  }

  // 3) liveness + latency
  const pings = await mapLimit(neighbors, 24, async (n) => {
    const tcp = await deps.tcpPing(n.ip).catch(() => ({ alive: false, rttMs: null }))
    if (tcp.alive) return tcp
    return deps.icmpPing(n.ip).catch(() => ({ alive: false, rttMs: null }))
  })

  // 4) reverse DNS (LAN resolver only) and UPnP descriptions (cached, safe URLs only)
  let rdns = new Map<string, string>()
  const resolver = d.reverseDns ? pickLanResolver(ctx.dnsServers, ctx.cidr) : null
  if (resolver && neighbors.length > 0) {
    rdns = await deps.reverseDns(neighbors.map((n) => n.ip), resolver).catch(() => new Map())
  }
  const now = deps.now()
  const toFetch = neighbors.filter((n) => {
    const info = ssdp.get(n.ip)
    const cached = input.ssdpCache.get(n.mac)
    return info && info.locations.length > 0 && (!cached || now - cached.at > SSDP_TTL_MS)
  })
  await mapLimit(toFetch, 4, async (n) => {
    const url = ssdp.get(n.ip)!.locations.find((u) => isSafeDescriptionUrl(u, n.ip, ctx.cidr))
    const desc = url ? await deps.fetchDescription(url).catch(() => null) : null
    input.ssdpCache.set(n.mac, { at: now, desc })
  })

  // 5) merge into host records
  const hosts: Host[] = []
  const seen = new Set<string>()
  const transitions: SweepOutput['transitions'] = []
  const offlineAfter = settings.offlineAfterMissedSweeps

  neighbors.forEach((n, i) => {
    const prev = prevByMac.get(n.mac) ?? null
    const m = mdns.get(n.ip)
    const nbi = nb.get(n.ip)
    const sInfo = ssdp.get(n.ip)
    const desc = input.ssdpCache.get(n.mac)?.desc ?? null
    const ping = pings[i]!
    const responded = ping.alive || !!m || !!nbi || !!sInfo || n.state === 'reachable'
    if (responded) seen.add(n.mac)
    const presence = nextPresence(prev, responded, ping.alive ? ping.rttMs : null, now, offlineAfter)
    const privateMac = isPrivateMac(n.mac)
    const vendor = privateMac ? null : deps.lookupVendor(n.mac) ?? desc?.manufacturer ?? prev?.vendor ?? null

    const [hostname, hostnameSource] = firstGood([
      [m?.hostname, 'mdns'],
      [nbi?.name, 'netbios'],
      [desc?.friendlyName, 'ssdp'],
      [m?.friendlyNames[0], 'mdns'],
      [rdns.get(n.ip), 'dns'],
      [prev?.hostname, prev?.hostnameSource ?? null]
    ])
    const services = [...new Set([...(prev?.services ?? []), ...(m?.services ?? [])])].slice(0, 24)
    const models = [...(m?.models ?? []), ...(desc?.modelName ? [desc.modelName] : [])]
    const isGateway = n.ip === ctx.gatewayIp
    const fpr = fingerprint({
      isGateway,
      isSelf: false,
      vendor,
      privateMac,
      hostname,
      netbiosName: nbi?.name ?? null,
      mdnsServices: services,
      models,
      ssdp: sInfo || desc ? {
        server: sInfo?.server ?? null,
        deviceType: desc?.deviceType ?? null,
        manufacturer: desc?.manufacturer ?? null,
        types: sInfo?.types ?? []
      } : null,
      openPorts: input.openPorts.get(n.mac) ?? []
    })
    const host: Host = {
      mac: n.mac,
      ip: n.ip,
      hostname,
      hostnameSource,
      customName: prev?.customName ?? null,
      vendor,
      privateMac,
      deviceClass: fpr.deviceClass,
      classConfidence: fpr.confidence,
      classEvidence: fpr.evidence,
      model: models[0] ?? prev?.model ?? null,
      os: fpr.os ?? prev?.os ?? null,
      services,
      online: presence.online,
      latencyMs: presence.latencyMs,
      missedSweeps: presence.missedSweeps,
      firstSeen: prev?.firstSeen ?? now,
      lastSeen: presence.lastSeen,
      trusted: prev?.trusted ?? false,
      notes: prev?.notes ?? '',
      isGateway,
      isSelf: false,
      networkId: ctx.networkId
    }
    if (prev && prev.online !== host.online && prev.networkId === ctx.networkId) transitions.push({ mac: n.mac, online: host.online })
    hosts.push(host)
  })

  // 6) this machine (never in its own ARP table)
  if (ctx.iface.mac && !seen.has(ctx.iface.mac)) {
    const prev = prevByMac.get(ctx.iface.mac) ?? null
    const fpr = fingerprint({
      isGateway: false, isSelf: true, vendor: null, privateMac: false, hostname: null, netbiosName: null,
      mdnsServices: [], models: [], ssdp: null, openPorts: []
    })
    hosts.push({
      mac: ctx.iface.mac,
      ip: ctx.iface.ip,
      hostname: deps.hostname(),
      hostnameSource: 'self',
      customName: prev?.customName ?? null,
      vendor: deps.lookupVendor(ctx.iface.mac),
      privateMac: isPrivateMac(ctx.iface.mac),
      deviceClass: fpr.deviceClass,
      classConfidence: fpr.confidence,
      classEvidence: fpr.evidence,
      model: prev?.model ?? null,
      os: prev?.os ?? null,
      services: prev?.services ?? [],
      online: true,
      latencyMs: 0.1,
      missedSweeps: 0,
      firstSeen: prev?.firstSeen ?? now,
      lastSeen: now,
      trusted: prev?.trusted ?? true,
      notes: prev?.notes ?? '',
      isGateway: false,
      isSelf: true,
      networkId: ctx.networkId
    })
    seen.add(ctx.iface.mac)
    if (prev && !prev.online && prev.networkId === ctx.networkId) transitions.push({ mac: ctx.iface.mac, online: true })
  }

  // 7) known hosts that did not show up this sweep
  const present = new Set(hosts.map((h) => h.mac))
  for (const prev of input.prevHosts) {
    if (present.has(prev.mac)) continue
    const sameNetwork = prev.networkId === ctx.networkId || (prev.networkId === null && inSubnet(prev.ip, ctx.cidr))
    if (sameNetwork) {
      const p = nextPresence(prev, false, null, now, offlineAfter)
      const next: Host = { ...prev, ...p, isGateway: prev.ip === ctx.gatewayIp && prev.mac === ctx.gatewayMac, networkId: ctx.networkId }
      if (prev.online && !next.online) transitions.push({ mac: prev.mac, online: false })
      hosts.push(next)
    } else if (prev.online) {
      // left that network: mark offline silently (no alert storm when the laptop moves)
      hosts.push({ ...prev, online: false, missedSweeps: offlineAfter })
    }
  }

  return { context: ctx, hosts, seen, transitions, multiIp }
}
