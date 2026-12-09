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

const VIRTUAL = /^(docker|br-|veth|virbr|vmnet|vboxnet|utun|tun|tap|ppp|ipsec|zt|tailscale|wg|lo(?:\d|:|$)|llw|awdl|bridge|ham|cni|flannel)/i
/** Windows adapter names describe the driver rather than using a short prefix. */
const VIRTUAL_ANYWHERE = /(wireguard|openvpn|tap-windows|wintun|nordlynx|tailscale|zerotier|vethernet|hyper-v|virtualbox|vmware|vpn)/i

export const isVirtualInterface = (name: string): boolean => VIRTUAL.test(name) || VIRTUAL_ANYWHERE.test(name)

/**
 * Pick the interface VANTA monitors: the physical, non-internal IPv4 interface whose subnet
 * contains the default gateway; otherwise the first physical one. Tunnels, VPNs, container
 * bridges and VM adapters are never eligible: with a full-tunnel VPN the default gateway sits
 * inside the tunnel's subnet, and sweeping it would reach a remote network, not the LAN.
 * Returns null when only virtual interfaces exist. Pure.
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
      if (isVirtualInterface(name)) continue
      candidates.push({ name, ip: a.address, netmask: a.netmask, mac: normalizeMac(a.mac ?? ''), cidr })
    }
  }
  if (gatewayIp) {
    const viaGateway = candidates.find((c) => inSubnet(gatewayIp, c.cidr))
    if (viaGateway) return viaGateway
  }
  return candidates[0] ?? null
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

/**
 * Default IPv4 gateway from Linux's /proc/net/route (no `ip` binary needed). Columns are hex, little-endian;
 * picks the lowest-metric default route that has RTF_GATEWAY set. Pure.
 */
export function parseProcNetRoute(text: string): string | null {
  let best: { gw: string; metric: number } | null = null
  for (const line of text.split('\n').slice(1)) {
    const c = line.trim().split(/\s+/)
    if (c.length < 8 || c[1] !== '00000000') continue
    const flags = parseInt(c[3]!, 16)
    const hex = c[2]!
    if (!(flags & 0x1) || !(flags & 0x2) || !/^[0-9A-Fa-f]{8}$/.test(hex) || hex === '00000000') continue
    const n = parseInt(hex, 16)
    const gw = [n & 255, (n >>> 8) & 255, (n >>> 16) & 255, n >>> 24].join('.')
    const metric = parseInt(c[6]!, 10) || 0
    if (!best || metric < best.metric) best = { gw, metric }
  }
  return best?.gw ?? null
}

export async function getGatewayIp(): Promise<string | null> {
  try {
    const gw = await si.networkGatewayDefault()
    if (gw && isIPv4(gw)) return gw
  } catch {
    // fall through
  }
  // systeminformation shells out to `ip route` on Linux, which minimal distros and containers lack.
  if (process.platform === 'linux') {
    try {
      return parseProcNetRoute(await readFile('/proc/net/route', 'utf8'))
    } catch {
      return null
    }
  }
  return null
}

let ssidCache: { at: number; ssid: string | null } | null = null

/** Current Wi-Fi SSID (cached 5 min; null on wired / when the OS withholds it). */
export async function getSsid(now = Date.now()): Promise<string | null> {
  if (ssidCache && now - ssidCache.at < 300_000) return ssidCache.ssid
  let ssid: string | null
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

/** True while an up, non-internal IPv4 interface still holds `ip` with the same netmask. Pure. */
export function interfaceStillActive(ifaces: IfaceMap, ip: string, netmask: string): boolean {
  return Object.values(ifaces).some((list) =>
    (list ?? []).some((a) => a.family === 'IPv4' && !a.internal && a.address === ip && a.netmask === netmask))
}

export function getInterfaces(): IfaceMap {
  return os.networkInterfaces()
}
