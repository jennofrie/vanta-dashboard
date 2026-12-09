import os from 'node:os'
import dns from 'node:dns'
import { readFile } from 'node:fs/promises'
import si from 'systeminformation'
import { deriveSubnet, inSubnet, isIPv4, normalizeMac } from '../util/ip'

export interface IfaceInfo {
  name: string
  ip: string
  netmask: string
  mac: string | null
  cidr: string
}

type IfaceMap = NodeJS.Dict<os.NetworkInterfaceInfo[]>

const VIRTUAL = /^(docker|br-|veth|virbr|vmnet|vboxnet|utun|tun|tap|zt|tailscale|wg|lo|llw|awdl|bridge|ham|cni|flannel)/i

/**
 * Pick the interface VANTA monitors: the non-internal IPv4 interface whose subnet contains
 * the default gateway; otherwise the first physical-looking non-internal IPv4. Pure.
 */
export function selectInterface(ifaces: IfaceMap, gatewayIp: string | null): IfaceInfo | null {
  const candidates: IfaceInfo[] = []
  for (const [name, addrs] of Object.entries(ifaces)) {
    for (const a of addrs ?? []) {
      const family = a.family as string | number
      if (a.internal || (family !== 'IPv4' && family !== 4) || !isIPv4(a.address)) continue
      if (a.address.startsWith('169.254.')) continue
      let cidr: string
      try {
        cidr = deriveSubnet(a.address, a.netmask)
      } catch {
        continue
      }
      candidates.push({ name, ip: a.address, netmask: a.netmask, mac: normalizeMac(a.mac ?? ''), cidr })
    }
  }
  if (gatewayIp) {
    const viaGateway = candidates.find((c) => inSubnet(gatewayIp, c.cidr))
    if (viaGateway) return viaGateway
  }
  return candidates.find((c) => !VIRTUAL.test(c.name)) ?? candidates[0] ?? null
}

/** Parse nameserver lines from a resolv.conf. Pure. */
export function parseResolvConf(text: string): string[] {
  const out: string[] = []
  for (const line of text.split('\n')) {
    const m = line.trim().match(/^nameserver\s+(\S+)/)
    if (m && isIPv4(m[1]!)) out.push(m[1]!)
  }
  return out
}

/** System DNS resolvers (IPv4). Resolves the systemd-resolved stub to its real upstreams. */
export async function getDnsServers(platform: NodeJS.Platform = process.platform): Promise<string[]> {
  let servers = dns.getServers().map((s) => s.replace(/^\[|\]:\d+$/g, '').replace(/:\d+$/, '')).filter(isIPv4)
  if (platform === 'linux' && servers.every((s) => s.startsWith('127.'))) {
    try {
      const upstream = parseResolvConf(await readFile('/run/systemd/resolve/resolv.conf', 'utf8'))
      if (upstream.length > 0) servers = upstream
    } catch {
      // not systemd-resolved
    }
  }
  return [...new Set(servers)]
}

export async function getGatewayIp(): Promise<string | null> {
  try {
    const gw = await si.networkGatewayDefault()
    return gw && isIPv4(gw) ? gw : null
  } catch {
    return null
  }
}

let ssidCache: { at: number; ssid: string | null } | null = null

/** Current Wi-Fi SSID (cached 5 min; null on wired / when the OS withholds it). */
export async function getSsid(now = Date.now()): Promise<string | null> {
  if (ssidCache && now - ssidCache.at < 300_000) return ssidCache.ssid
  let ssid: string | null = null
  try {
    const conns = await Promise.race([
      si.wifiConnections(),
      new Promise<never[]>((r) => setTimeout(() => r([]), 4000))
    ])
    ssid = conns.find((c) => c.ssid)?.ssid ?? null
  } catch {
    ssid = null
  }
  ssidCache = { at: now, ssid }
  return ssid
}

export function getInterfaces(): IfaceMap {
  return os.networkInterfaces()
}
